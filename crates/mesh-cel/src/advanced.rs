//! Advanced CEL trigger runtime (`advanced` feature).
//!
//! Supports stateful multi-rule [`Runner`] programs, local `assign` variable bindings,
//! monotonic `after_ms` delays, active [`AsyncMeshCaller`] calls, and lightweight
//! execution/call metrics registered onto [`mesh::hooks::HookRegistry`] via [`CelHookEngine`].

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::prelude::v1::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use std::{format, vec};

use fval::envelope::Name;
use micro_cel::program::async_runtime::{SendAsyncHost, run_async_send};
use micro_cel::program::{Event, Program, ProgramLimits, Rule, RuleList, Runner};
use micro_cel::{
    Code, Limits, check, check_policy,
    host::translate::{CallTable, Schema, translate_with_calls},
};
use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use mesh::component::ComponentDirectory;
use mesh::hooks::{
    ChainExecutionReport, HookError, HookEvent, HookHandler, HookLimits, HookMetricsRecorder,
    HookPolicy, HookResult, HookVerdict, RuleVerdict, SLOW_CALL_WARN_US, TriggerCompiler,
    TriggerConfig, TriggerRuleSpec, TriggerSpec, cel_cbor_to_json,
    encode_tagged_context_with_extras, hook_error_report, json_to_cel_cbor_sanitized,
};
use parking_lot::RwLock;
use serde_json::Value;
use tracing::{debug, warn};

use crate::code_to_hook_error;

/// Built-in virtual component ID for host-local logging/trace active calls.
pub const VIRTUAL_COMPONENT_TRACE: i32 = -1;
/// Built-in method ID for `trace.emit` / `log(...)`.
pub const VIRTUAL_METHOD_TRACE_EMIT: i32 = 1;

fn sanitize_cbor_for_cel(raw: &[u8]) -> std::result::Result<Vec<u8>, HookError> {
    if raw.is_empty() {
        return Ok(vec![fval::wire::op::NONE]);
    }
    if micro_cel::validate_data(raw, 32).is_ok() {
        return Ok(raw.to_vec());
    }
    let json = cel_cbor_to_json(raw)?;
    json_to_cel_cbor_sanitized(&json)
}

/// Metadata describing an active async mesh call exposed to CEL hook expressions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshCallDescriptor {
    /// Component name (for example `"mesh-init"` or `"node"`).
    pub component: String,
    /// Method name (for example `"status"` or `"routes"`).
    pub method: String,
    /// Optional top-level CEL function alias (for example `"log"`).
    pub alias: Option<String>,
    /// Compact numeric component ID (negative IDs identify host virtual calls).
    pub component_id: i32,
    /// Compact numeric method ID.
    pub method_id: i32,
    /// Host per-call timeout ceiling in milliseconds.
    pub max_timeout_ms: u64,
}

/// Asynchronous, non-blocking dispatcher for active calls invoked by hook expressions.
#[async_trait]
pub trait AsyncMeshCaller: Send + Sync {
    /// Return descriptors for all active methods served by this caller.
    fn descriptors(&self) -> Vec<MeshCallDescriptor>;

    /// Invoke `(component_id, method_id)` asynchronously with CBOR parameters within `timeout`.
    async fn call(
        &self,
        component_id: i32,
        method_id: i32,
        params_cbor: &[u8],
        timeout: Duration,
    ) -> std::result::Result<Vec<u8>, HookError>;
}

/// Registry mapping `(component_id, method_id)` and symbolic names to [`AsyncMeshCaller`] impls.
#[derive(Clone, Default)]
pub struct MethodCatalog {
    entries: HashMap<(i32, i32), (MeshCallDescriptor, Arc<dyn AsyncMeshCaller>)>,
}

impl std::fmt::Debug for MethodCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MethodCatalog")
            .field("count", &self.entries.len())
            .finish()
    }
}

impl MethodCatalog {
    /// Create a catalog pre-populated with built-in safe host calls (`trace.emit` / `log`).
    pub fn with_builtins() -> Self {
        let mut catalog = Self::default();
        catalog.register_caller(Arc::new(BuiltinTraceCaller));
        catalog
    }

    /// Register every descriptor offered by `caller`.
    pub fn register_caller(&mut self, caller: Arc<dyn AsyncMeshCaller>) {
        for desc in caller.descriptors() {
            self.entries
                .insert((desc.component_id, desc.method_id), (desc, caller.clone()));
        }
    }

    /// Look up descriptor metadata and caller for `(component_id, method_id)`.
    pub fn get(
        &self,
        component_id: i32,
        method_id: i32,
    ) -> Option<&(MeshCallDescriptor, Arc<dyn AsyncMeshCaller>)> {
        self.entries.get(&(component_id, method_id))
    }

    /// Iterate over all registered call descriptors.
    pub fn descriptors(&self) -> impl Iterator<Item = &MeshCallDescriptor> {
        self.entries.values().map(|(desc, _)| desc)
    }

    fn to_call_table(&self) -> CallTable {
        let mut table = CallTable::new();
        for (desc, _) in self.entries.values() {
            table.register_method(
                &desc.component,
                &desc.method,
                desc.component_id,
                desc.method_id,
            );
            if let Some(alias) = &desc.alias {
                table.register_function(alias, desc.component_id, desc.method_id);
            }
        }
        table
    }
}

struct BuiltinTraceCaller;

#[async_trait]
impl AsyncMeshCaller for BuiltinTraceCaller {
    fn descriptors(&self) -> Vec<MeshCallDescriptor> {
        vec![MeshCallDescriptor {
            component: "trace".to_owned(),
            method: "emit".to_owned(),
            alias: Some("log".to_owned()),
            component_id: VIRTUAL_COMPONENT_TRACE,
            method_id: VIRTUAL_METHOD_TRACE_EMIT,
            max_timeout_ms: 50,
        }]
    }

    async fn call(
        &self,
        component_id: i32,
        method_id: i32,
        params_cbor: &[u8],
        _timeout: Duration,
    ) -> std::result::Result<Vec<u8>, HookError> {
        if component_id != VIRTUAL_COMPONENT_TRACE || method_id != VIRTUAL_METHOD_TRACE_EMIT {
            return Err(HookError::NotFound);
        }
        let payload = cel_cbor_to_json(params_cbor).unwrap_or(Value::Null);
        debug!(target: "mesh::hooks::trace", payload = %payload, "CEL hook log event");
        Ok(vec![fval::wire::op::TRUE])
    }
}

/// [`AsyncMeshCaller`] backed by a [`ComponentDirectory`], invoking unary component
/// methods asynchronously via `call_cbor_with_timeout`.
pub struct ComponentDirectoryCaller {
    directory: Arc<ComponentDirectory>,
    max_timeout_ms: u64,
}

impl ComponentDirectoryCaller {
    /// Wrap a [`ComponentDirectory`] for async active CEL calls.
    pub fn new(directory: Arc<ComponentDirectory>) -> Self {
        Self {
            directory,
            max_timeout_ms: 500,
        }
    }

    /// Set the maximum timeout per directory invocation in milliseconds.
    pub fn with_max_timeout_ms(mut self, max_timeout_ms: u64) -> Self {
        self.max_timeout_ms = max_timeout_ms.max(1);
        self
    }
}

#[async_trait]
impl AsyncMeshCaller for ComponentDirectoryCaller {
    fn descriptors(&self) -> Vec<MeshCallDescriptor> {
        self.directory
            .catalog_rows()
            .into_iter()
            .filter_map(|(cid, mid, full_name)| {
                let (component, method) = full_name.split_once('.')?;
                let cid_i32 = i32::try_from(cid).ok()?;
                let mid_i32 = i32::try_from(mid).ok()?;
                Some(MeshCallDescriptor {
                    component: component.to_owned(),
                    method: method.to_owned(),
                    alias: None,
                    component_id: cid_i32,
                    method_id: mid_i32,
                    max_timeout_ms: self.max_timeout_ms,
                })
            })
            .collect()
    }

    async fn call(
        &self,
        component_id: i32,
        method_id: i32,
        params_cbor: &[u8],
        timeout: Duration,
    ) -> std::result::Result<Vec<u8>, HookError> {
        let Ok(cid) = u64::try_from(component_id) else {
            return Err(HookError::NotFound);
        };
        let Ok(mid) = u64::try_from(method_id) else {
            return Err(HookError::NotFound);
        };
        let timeout_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let raw = self
            .directory
            .call_cbor_with_timeout(
                Name::Tag(cid),
                Name::Tag(mid),
                params_cbor,
                Some(timeout_ms),
            )
            .await
            .map_err(|err| {
                warn!(
                    component_id,
                    method_id,
                    error = %err,
                    "ComponentDirectory active hook call failed"
                );
                HookError::Invoke(-1)
            })?;
        sanitize_cbor_for_cel(&raw)
    }
}

type AsyncHookFn = Arc<
    dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = std::result::Result<Vec<u8>, HookError>> + Send>>
        + Send
        + Sync,
>;

struct SingleAsyncFnCaller {
    desc: MeshCallDescriptor,
    func: AsyncHookFn,
}

#[async_trait]
impl AsyncMeshCaller for SingleAsyncFnCaller {
    fn descriptors(&self) -> Vec<MeshCallDescriptor> {
        vec![self.desc.clone()]
    }

    async fn call(
        &self,
        component_id: i32,
        method_id: i32,
        params_cbor: &[u8],
        _timeout: Duration,
    ) -> std::result::Result<Vec<u8>, HookError> {
        if component_id != self.desc.component_id || method_id != self.desc.method_id {
            return Err(HookError::NotFound);
        }
        (self.func)(params_cbor.to_vec()).await
    }
}

#[derive(Clone, Debug)]
struct CompiledRuleMeta {
    name: Option<String>,
    match_tag: Option<u64>,
    set_rule_idx: Option<usize>,
    is_assign_only: bool,
    assign_tag: Option<u64>,
    explicit_verdict: Option<RuleVerdict>,
    code: Option<i32>,
    reason: Option<String>,
    mutations: BTreeMap<String, Value>,
}

#[derive(Clone)]
struct CelCompiledProgram {
    policy: HookPolicy,
    program_template: Program,
    extra_null_tags: Vec<u64>,
    rules_meta: Vec<CompiledRuleMeta>,
}

/// Pluggable CEL hook engine holding active method callers and compiling triggers
/// into async [`CompiledCelHook`] handlers for [`mesh::hooks::HookRegistry`].
pub struct CelHookEngine {
    catalog: RwLock<Arc<MethodCatalog>>,
}

impl std::fmt::Debug for CelHookEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CelHookEngine")
            .field("catalog", &*self.catalog.read())
            .finish()
    }
}

impl CelHookEngine {
    /// Construct a new [`CelHookEngine`] pre-populated with built-in trace helpers (`log`/`trace.emit`).
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            catalog: RwLock::new(Arc::new(MethodCatalog::with_builtins())),
        })
    }

    /// Register an [`AsyncMeshCaller`] adapter for active CEL function invocations.
    pub fn register_caller(&self, caller: Arc<dyn AsyncMeshCaller>) {
        let mut guard = self.catalog.write();
        Arc::make_mut(&mut *guard).register_caller(caller);
    }

    /// Convenience adapter registering all unary methods in a [`ComponentDirectory`].
    pub fn register_directory(&self, dir: Arc<ComponentDirectory>) {
        self.register_caller(Arc::new(ComponentDirectoryCaller::new(dir)));
    }

    /// Convenience helper registering a single lightweight async host function.
    pub fn register_async_fn<F, Fut>(&self, desc: MeshCallDescriptor, func: F)
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::result::Result<Vec<u8>, HookError>> + Send + 'static,
    {
        let boxed: AsyncHookFn = Arc::new(move |params| Box::pin(func(params)));
        self.register_caller(Arc::new(SingleAsyncFnCaller { desc, func: boxed }));
    }
}

impl TriggerCompiler for CelHookEngine {
    fn compile(
        &self,
        spec: &TriggerSpec,
        config: &TriggerConfig,
        limits: &HookLimits,
        metrics: &HookMetricsRecorder,
    ) -> Result<Arc<dyn HookHandler>> {
        let catalog = Arc::clone(&self.catalog.read());
        let compiled = CelHookEvaluator::compile(spec, config, &catalog, limits, metrics.clone())?;
        Ok(Arc::new(compiled))
    }
}

/// Compiled stateful async CEL hook implementing [`HookHandler`].
#[derive(Clone)]
pub struct CompiledCelHook {
    /// Configured trigger chain name.
    pub name: String,
    /// Clamped structural execution limits.
    pub limits: HookLimits,
    /// Effective fail-closed behavior (`config.fail_closed.unwrap_or(spec.fail_closed)`).
    pub fail_closed: bool,
    prog_data: CelCompiledProgram,
    catalog: Arc<MethodCatalog>,
    metrics: HookMetricsRecorder,
}

impl CompiledCelHook {
    /// Asynchronously evaluate this compiled hook against `spec` and `fields`.
    pub async fn execute_fields(
        &self,
        spec: &TriggerSpec,
        fields: &BTreeMap<String, Value>,
    ) -> ChainExecutionReport {
        CelHookEvaluator::execute_with_fail_closed(self, spec, fields, self.fail_closed).await
    }
}

#[async_trait]
impl HookHandler for CompiledCelHook {
    fn name(&self) -> &str {
        &self.name
    }

    async fn handle(&self, event: HookEvent) -> std::result::Result<HookResult, HookError> {
        let report = CelHookEvaluator::execute_with_fail_closed(
            self,
            &event.spec,
            &event.fields,
            self.fail_closed,
        )
        .await;
        if let Some(err) = report.error {
            return Err(err);
        }
        Ok(HookResult {
            verdict: report.verdict,
            output: report.output,
            mutations: report.mutations,
        })
    }

    async fn execute(&self, event: HookEvent, fail_closed: bool) -> ChainExecutionReport {
        CelHookEvaluator::execute_with_fail_closed(self, &event.spec, &event.fields, fail_closed)
            .await
    }
}

/// Compiler and evaluator powered by the bounded, `#![no_std]` `micro-cel` cooperative `Runner`.
#[derive(Clone, Default)]
pub struct CelHookEvaluator;

impl CelHookEvaluator {
    fn is_valid_ident(name: &str) -> bool {
        !name.is_empty()
            && !name.starts_with("__hook_")
            && name
                .bytes()
                .enumerate()
                .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
    }

    fn map_translate_err(context: &str, err: String) -> anyhow::Error {
        anyhow!("hook compile error ({context}): {err}")
    }

    /// Compile and validate one CEL trigger chain into a [`CompiledCelHook`].
    pub fn compile(
        spec: &TriggerSpec,
        config: &TriggerConfig,
        catalog: &Arc<MethodCatalog>,
        limits: &HookLimits,
        metrics: HookMetricsRecorder,
    ) -> Result<CompiledCelHook> {
        if config.name.trim().is_empty() {
            bail!("trigger chain name must not be empty");
        }
        if config.rules.len() > limits.max_rules {
            bail!(
                "trigger `{}` has {} rules exceeding max_rules={}",
                config.name,
                config.rules.len(),
                limits.max_rules
            );
        }

        let base_tag = spec
            .fields
            .iter()
            .map(|(_, tag)| *tag)
            .max()
            .unwrap_or(0)
            .max(10_000);

        let mut schema_entries: Vec<(String, u64)> = spec
            .fields
            .iter()
            .map(|(k, v)| ((*k).to_owned(), *v))
            .collect();
        let mut extra_null_tags: Vec<u64> = Vec::new();
        let mut assign_tags: HashMap<String, u64> = HashMap::new();
        let mut next_assign_tag = base_tag + 100;
        let match_base_tag = base_tag + 1_000;

        let normalized_rules: Vec<TriggerRuleSpec> =
            config.rules.iter().map(|r| r.as_spec()).collect();

        // First pass: validate assign names and populate Schema tags.
        for (idx, rule) in normalized_rules.iter().enumerate() {
            if let Some(assign) = &rule.assign {
                if !Self::is_valid_ident(assign) {
                    bail!(
                        "trigger `{}` rule {idx}: invalid assign identifier `{assign}`",
                        config.name
                    );
                }
                if spec.fields.iter().any(|(f, _)| f == assign) {
                    bail!(
                        "trigger `{}` rule {idx}: assign `{assign}` shadows trigger field",
                        config.name
                    );
                }
                if rule.when.is_none() {
                    bail!(
                        "trigger `{}` rule {idx}: `assign = \"{assign}\"` requires `when` expression",
                        config.name
                    );
                }
                if !assign_tags.contains_key(assign) {
                    let tag = next_assign_tag;
                    next_assign_tag += 1;
                    assign_tags.insert(assign.clone(), tag);
                    schema_entries.push((assign.clone(), tag));
                    extra_null_tags.push(tag);
                }
            }
            for v in rule.mutations.values() {
                mesh::hooks::json_to_cel_cbor(v).map_err(|err| {
                    anyhow!(
                        "trigger `{}` rule {idx}: invalid static mutation value: {err}",
                        config.name
                    )
                })?;
            }
            let match_tag = match_base_tag + idx as u64;
            let match_name = format!("__hook_m_{idx}");
            schema_entries.push((match_name, match_tag));
        }

        let schema = Schema(schema_entries);
        let call_table = catalog.to_call_table();
        let ast_limits = Limits {
            max_depth: limits.max_depth,
            max_nodes: limits.max_nodes,
        };

        let mut rules_meta = Vec::with_capacity(normalized_rules.len());
        let mut sequential_rules = Vec::with_capacity(normalized_rules.len() * 2);
        let mut encoded_bytes = 0usize;

        for (idx, rule) in normalized_rules.iter().enumerate() {
            let match_tag = match_base_tag + idx as u64;
            let match_name = format!("__hook_m_{idx}");

            if let Some(delay_ms) = rule.after_ms {
                sequential_rules.push(Rule::After { delay_ms });
            }

            let is_assign_only = rule.assign.is_some() && rule.verdict.is_none();
            let assign_tag = rule
                .assign
                .as_ref()
                .and_then(|name| assign_tags.get(name).copied());

            let when_ast = match &rule.when {
                Some(src) => {
                    if src.len() > limits.max_input_bytes {
                        return Err(anyhow!(
                            "{}: trigger `{}` rule {idx} expression exceeds max_input_bytes={}",
                            HookError::Size,
                            config.name,
                            limits.max_input_bytes
                        ));
                    }
                    let encoded =
                        translate_with_calls(src, &schema, &call_table).map_err(|err| {
                            Self::map_translate_err(
                                &format!("trigger `{}` rule {idx}", config.name),
                                err,
                            )
                        })?;
                    if encoded.len() > limits.max_input_bytes {
                        return Err(anyhow!("{}", HookError::Size));
                    }
                    encoded_bytes = encoded_bytes.saturating_add(encoded.len());
                    if encoded_bytes > limits.max_input_bytes {
                        return Err(anyhow!("{}", HookError::Size));
                    }
                    if !spec.allow_active_calls {
                        check_policy(&encoded, &ast_limits).map_err(|code| {
                            if code == Code::Unsupported {
                                anyhow!(
                                    "{}: trigger `{}` disallows active calls",
                                    HookError::ActiveCallDisallowed,
                                    spec.name
                                )
                            } else {
                                anyhow!("{}", code_to_hook_error(code))
                            }
                        })?;
                    } else {
                        check(&encoded, &ast_limits)
                            .map_err(|code| anyhow!("{}", code_to_hook_error(code)))?;
                    }
                    Some(encoded)
                }
                None => None,
            };

            let (recorded_match_tag, set_rule_idx) = match (when_ast, rule.verdict, is_assign_only)
            {
                (Some(expr), _, true) => {
                    let set_idx = sequential_rules.len();
                    let target = assign_tag.unwrap_or(match_tag);
                    sequential_rules.push(Rule::Set { tag: target, expr });
                    (None, Some(set_idx))
                }
                (Some(expr), explicit_verdict, false) => {
                    let set_idx = sequential_rules.len();
                    let target = assign_tag.unwrap_or(match_tag);
                    let cond_name = rule.assign.as_deref().unwrap_or(&match_name);
                    sequential_rules.push(Rule::Set { tag: target, expr });

                    let break_src = match explicit_verdict {
                        Some(RuleVerdict::Accept | RuleVerdict::Deny | RuleVerdict::Return) => {
                            Some(format!("{cond_name} == true"))
                        }
                        Some(RuleVerdict::Continue) => None,
                        None => match config.policy {
                            HookPolicy::Accept => Some(format!("{cond_name} == false")),
                            HookPolicy::Deny => Some(format!("{cond_name} == true")),
                            HookPolicy::Continue => None,
                        },
                    };
                    if let Some(bsrc) = break_src {
                        let bexpr = translate_with_calls(&bsrc, &schema, &call_table)
                            .map_err(|e| Self::map_translate_err("internal break condition", e))?;
                        sequential_rules.push(Rule::BreakIf { expr: bexpr });
                    }
                    (Some(target), Some(set_idx))
                }
                (None, Some(v), _) => {
                    let set_idx = sequential_rules.len();
                    let true_ast = translate_with_calls("true", &schema, &call_table)
                        .map_err(|e| Self::map_translate_err("unconditional literal", e))?;
                    sequential_rules.push(Rule::Set {
                        tag: match_tag,
                        expr: true_ast,
                    });
                    if matches!(
                        v,
                        RuleVerdict::Accept | RuleVerdict::Deny | RuleVerdict::Return
                    ) {
                        let break_ast = translate_with_calls("true", &schema, &call_table)
                            .map_err(|e| Self::map_translate_err("unconditional break", e))?;
                        sequential_rules.push(Rule::BreakIf { expr: break_ast });
                    }
                    (Some(match_tag), Some(set_idx))
                }
                (None, None, _) => {
                    if rule.after_ms.is_none() {
                        bail!(
                            "trigger `{}` rule {idx}: rule must specify at least one of `when`, `verdict`, or `after_ms`",
                            config.name
                        );
                    }
                    (None, None)
                }
            };

            rules_meta.push(CompiledRuleMeta {
                name: rule.name.clone(),
                match_tag: recorded_match_tag,
                set_rule_idx,
                is_assign_only,
                assign_tag,
                explicit_verdict: rule.verdict,
                code: rule.code,
                reason: rule.reason.clone(),
                mutations: rule.mutations.clone(),
            });
        }

        let program_template = Program {
            lists: vec![RuleList {
                name: config.name.clone(),
                context: vec![fval::wire::op::TAGGED, fval::wire::op::BREAK],
                rules: sequential_rules,
            }],
        };

        let prog_data = CelCompiledProgram {
            policy: config.policy,
            program_template,
            extra_null_tags,
            rules_meta,
        };

        Ok(CompiledCelHook {
            name: config.name.clone(),
            limits: *limits,
            fail_closed: config.fail_closed.unwrap_or(spec.fail_closed),
            prog_data,
            catalog: Arc::clone(catalog),
            metrics,
        })
    }

    async fn execute_with_fail_closed(
        compiled: &CompiledCelHook,
        spec: &TriggerSpec,
        fields: &BTreeMap<String, Value>,
        fail_closed: bool,
    ) -> ChainExecutionReport {
        let start = Instant::now();
        let prog_data = &compiled.prog_data;

        if prog_data.rules_meta.is_empty() {
            let verdict = match prog_data.policy {
                HookPolicy::Deny => HookVerdict::Deny {
                    code: 403,
                    reason: Some(format!(
                        "denied by empty allowlist trigger `{}`",
                        compiled.name
                    )),
                },
                HookPolicy::Continue | HookPolicy::Accept => HookVerdict::Continue,
            };
            return ChainExecutionReport {
                name: compiled.name.clone(),
                verdict,
                output: None,
                mutations: BTreeMap::new(),
                nodes_remaining: compiled.limits.max_nodes,
                calls_made: 0,
                call_duration_ms: 0,
                duration_ms: start.elapsed().as_millis() as u64,
                error: None,
            };
        }

        let context_bytes =
            match encode_tagged_context_with_extras(spec, fields, &prog_data.extra_null_tags) {
                Ok(bytes) => bytes,
                Err(err) => {
                    return hook_error_report(
                        &compiled.name,
                        fail_closed,
                        err,
                        compiled.limits.max_nodes,
                        0,
                        0,
                        start.elapsed().as_millis() as u64,
                    );
                }
            };

        if context_bytes.len() > compiled.limits.max_context_bytes {
            return hook_error_report(
                &compiled.name,
                fail_closed,
                HookError::Size,
                compiled.limits.max_nodes,
                0,
                0,
                start.elapsed().as_millis() as u64,
            );
        }

        let mut program = prog_data.program_template.clone();
        for list in &mut program.lists {
            list.context = context_bytes.clone();
        }

        let program_limits = program_limits_from_hook(&compiled.limits);
        let mut runner = match Runner::new(program, program_limits) {
            Ok(r) => r,
            Err(code) => {
                return hook_error_report(
                    &compiled.name,
                    fail_closed,
                    code_to_hook_error(code),
                    compiled.limits.max_nodes,
                    0,
                    0,
                    start.elapsed().as_millis() as u64,
                );
            }
        };

        let host = TokioAsyncHost {
            origin: tokio::time::Instant::now(),
            limits: compiled.limits,
            catalog: &compiled.catalog,
            metrics: compiled.metrics.clone(),
            calls_made: AtomicU32::new(0),
            call_duration_us: AtomicU64::new(0),
        };

        let run_result = run_async_send(&mut runner, &host).await;
        let calls_made = host.calls_made.load(Ordering::Relaxed);
        let call_duration_ms = host.call_duration_us.load(Ordering::Relaxed) / 1000;

        let events = match run_result {
            Ok(ev) => ev,
            Err(code) => {
                return hook_error_report(
                    &compiled.name,
                    fail_closed,
                    code_to_hook_error(code),
                    runner.fuel_remaining(),
                    calls_made,
                    call_duration_ms,
                    start.elapsed().as_millis() as u64,
                );
            }
        };

        for event in &events {
            if let Event::Failed { error, .. } = event {
                return hook_error_report(
                    &compiled.name,
                    fail_closed,
                    code_to_hook_error(*error),
                    runner.fuel_remaining(),
                    calls_made,
                    call_duration_ms,
                    start.elapsed().as_millis() as u64,
                );
            }
        }

        evaluate_runner_outputs(
            compiled,
            fail_closed,
            prog_data,
            &runner,
            calls_made,
            call_duration_ms,
            start.elapsed().as_millis() as u64,
        )
    }
}

fn program_limits_from_hook(limits: &HookLimits) -> ProgramLimits {
    ProgramLimits {
        max_input_bytes: limits.max_input_bytes,
        max_lists: limits.max_lists,
        // Sequential rules expand into Set (+ BreakIf); config.rules.len() is checked against limits.max_rules.
        max_rules: limits.max_rules.saturating_mul(2).max(2),
        max_pending: limits.max_pending,
        max_context_bytes: limits.max_context_bytes,
        max_value_bytes: limits.max_value_bytes,
        max_frames: limits.max_depth as usize,
        max_nodes: limits.max_nodes,
        timeout_ms: limits.call_timeout_ms.max(1),
    }
}

struct TokioAsyncHost<'a> {
    origin: tokio::time::Instant,
    limits: HookLimits,
    catalog: &'a MethodCatalog,
    metrics: HookMetricsRecorder,
    calls_made: AtomicU32,
    call_duration_us: AtomicU64,
}

struct CallMetricsGuard<'a> {
    host: &'a TokioAsyncHost<'a>,
    component: &'a str,
    method: &'a str,
    start: Instant,
    recorded: bool,
}

impl<'a> CallMetricsGuard<'a> {
    fn new(host: &'a TokioAsyncHost<'a>, component: &'a str, method: &'a str) -> Self {
        host.calls_made.fetch_add(1, Ordering::Relaxed);
        Self {
            host,
            component,
            method,
            start: Instant::now(),
            recorded: false,
        }
    }

    fn finish(mut self, had_error: bool) -> (u64, bool) {
        self.recorded = true;
        let elapsed_us = u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let is_slow = elapsed_us >= SLOW_CALL_WARN_US;
        self.host
            .call_duration_us
            .fetch_add(elapsed_us, Ordering::Relaxed);
        self.host
            .metrics
            .record_call(elapsed_us, had_error, is_slow);
        (elapsed_us, is_slow)
    }
}

impl Drop for CallMetricsGuard<'_> {
    fn drop(&mut self) {
        if !self.recorded {
            let elapsed_us = u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX);
            let is_slow = elapsed_us >= SLOW_CALL_WARN_US;
            self.host
                .call_duration_us
                .fetch_add(elapsed_us, Ordering::Relaxed);
            self.host.metrics.record_call(elapsed_us, true, is_slow);
            warn!(
                component = %self.component,
                method = %self.method,
                elapsed_ms = elapsed_us / 1000,
                "CEL active host call cancelled or timed out"
            );
        }
    }
}

impl<'a> SendAsyncHost for TokioAsyncHost<'a> {
    fn call(
        &self,
        _list: usize,
        component: i32,
        method: i32,
        params: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<Vec<u8>, i32>> + Send + '_>> {
        Box::pin(async move {
            let Some((desc, caller)) = self.catalog.get(component, method) else {
                self.calls_made.fetch_add(1, Ordering::Relaxed);
                self.metrics.record_call(0, true, false);
                return Err(HookError::NotFound.to_i32());
            };
            let timeout_ms = self
                .limits
                .call_timeout_ms
                .max(1)
                .min(desc.max_timeout_ms.max(1))
                .max(1);
            let timeout_dur = Duration::from_millis(timeout_ms);
            let guard = CallMetricsGuard::new(self, &desc.component, &desc.method);
            let outcome = tokio::time::timeout(
                timeout_dur,
                caller.call(component, method, &params, timeout_dur),
            )
            .await;
            match outcome {
                Ok(Ok(bytes)) => {
                    let (elapsed_us, is_slow) = guard.finish(false);
                    if is_slow {
                        warn!(
                            component = %desc.component,
                            method = %desc.method,
                            elapsed_ms = elapsed_us / 1000,
                            "slow CEL active host call"
                        );
                    }
                    Ok(bytes)
                }
                Ok(Err(err)) => {
                    let (elapsed_us, is_slow) = guard.finish(true);
                    if is_slow {
                        warn!(
                            component = %desc.component,
                            method = %desc.method,
                            elapsed_ms = elapsed_us / 1000,
                            error = %err,
                            "slow CEL active host call failed"
                        );
                    }
                    Err(err.to_i32())
                }
                Err(_) => {
                    let (elapsed_us, _) = guard.finish(true);
                    warn!(
                        component = %desc.component,
                        method = %desc.method,
                        timeout_ms,
                        elapsed_ms = elapsed_us / 1000,
                        "CEL active host call timed out"
                    );
                    Err(HookError::Invoke(-110).to_i32())
                }
            }
        })
    }

    fn sleep_until(&self, deadline: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let target = self.origin + Duration::from_millis(deadline);
        Box::pin(async move {
            tokio::time::sleep_until(target).await;
        })
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn read_context_tag(runner: &Runner, list_idx: usize, tag: u64) -> Option<Value> {
    let ctx = runner.context(list_idx)?;
    let bytes = ctx.get(tag)?;
    cel_cbor_to_json(bytes).ok()
}

fn interpret_rule_result(
    meta: &CompiledRuleMeta,
    policy: HookPolicy,
    val: &Value,
) -> std::result::Result<(HookVerdict, bool, BTreeMap<String, Value>), HookError> {
    let res = interpret_rule_result_inner(meta, policy, val)?;
    if res.0.is_denied() {
        debug!(rule = ?meta.name, reason = ?res.0.deny_reason(), "CEL hook rule denied");
    }
    Ok(res)
}

fn interpret_rule_result_inner(
    meta: &CompiledRuleMeta,
    policy: HookPolicy,
    val: &Value,
) -> std::result::Result<(HookVerdict, bool, BTreeMap<String, Value>), HookError> {
    if let Value::Object(obj) = val {
        let mut rule_mutations = meta.mutations.clone();
        if let Some(Value::Object(dyn_muts)) = obj.get("mutations") {
            for (k, v) in dyn_muts {
                rule_mutations.insert(k.clone(), v.clone());
            }
        }
        let verdict = match obj.get("verdict").and_then(Value::as_str) {
            Some("accept") => HookVerdict::Accept,
            Some("deny") => HookVerdict::Deny {
                code: obj
                    .get("code")
                    .and_then(Value::as_i64)
                    .and_then(|n| i32::try_from(n).ok())
                    .or(meta.code)
                    .unwrap_or(403),
                reason: obj
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .or_else(|| meta.reason.clone()),
            },
            Some("continue") | Some("return") | None => HookVerdict::Continue,
            Some(_) => return Err(HookError::Malformed),
        };
        let stop = obj.get("verdict").and_then(Value::as_str) != Some("continue");
        return Ok((verdict, stop, rule_mutations));
    }

    if let Some(explicit) = meta.explicit_verdict {
        let matched = match val {
            Value::Bool(b) => *b,
            _ => return Err(HookError::Type),
        };
        if !matched {
            return Ok((HookVerdict::Continue, false, BTreeMap::new()));
        }
        let verdict = match explicit {
            RuleVerdict::Continue | RuleVerdict::Return => HookVerdict::Continue,
            RuleVerdict::Accept => HookVerdict::Accept,
            RuleVerdict::Deny => HookVerdict::Deny {
                code: meta.code.unwrap_or(403),
                reason: meta.reason.clone(),
            },
        };
        let stop = !matches!(explicit, RuleVerdict::Continue);
        return Ok((verdict, stop, meta.mutations.clone()));
    }

    match (policy, val) {
        (HookPolicy::Continue, Value::Bool(matched)) => {
            let muts = if *matched {
                meta.mutations.clone()
            } else {
                BTreeMap::new()
            };
            Ok((HookVerdict::Continue, false, muts))
        }
        (HookPolicy::Accept, Value::Bool(true)) => {
            Ok((HookVerdict::Continue, false, meta.mutations.clone()))
        }
        (HookPolicy::Accept, Value::Bool(false)) => Ok((
            HookVerdict::Deny {
                code: meta.code.unwrap_or(403),
                reason: meta.reason.clone(),
            },
            true,
            meta.mutations.clone(),
        )),
        (HookPolicy::Deny, Value::Bool(true)) => {
            Ok((HookVerdict::Accept, true, meta.mutations.clone()))
        }
        (HookPolicy::Deny, Value::Bool(false)) => {
            Ok((HookVerdict::Continue, false, BTreeMap::new()))
        }
        (_, Value::Null) => Ok((HookVerdict::Continue, false, BTreeMap::new())),
        _ => Ok((HookVerdict::Continue, false, BTreeMap::new())),
    }
}

fn evaluate_runner_outputs(
    compiled: &CompiledCelHook,
    fail_closed: bool,
    prog_data: &CelCompiledProgram,
    runner: &Runner,
    calls_made: u32,
    call_duration_ms: u64,
    duration_ms: u64,
) -> ChainExecutionReport {
    let mut mutations: BTreeMap<String, Value> = BTreeMap::new();
    let mut last_output: Option<Value> = None;
    let mut final_verdict = HookVerdict::Continue;
    let mut returned = false;
    let pc = runner.pc(0).unwrap_or(0);

    for meta in &prog_data.rules_meta {
        if let Some(set_idx) = meta.set_rule_idx
            && pc <= set_idx
        {
            break;
        }
        if meta.is_assign_only {
            if let Some(tag) = meta.assign_tag
                && let Some(v) = read_context_tag(runner, 0, tag)
                && !v.is_null()
            {
                last_output = Some(v);
            }
            continue;
        }
        let Some(tag) = meta.match_tag else {
            continue;
        };
        let Some(val) = read_context_tag(runner, 0, tag) else {
            continue;
        };
        last_output = Some(val.clone());
        match interpret_rule_result(meta, prog_data.policy, &val) {
            Ok((verdict, stop, muts)) => {
                mutations.extend(muts);
                let is_return = (meta.explicit_verdict == Some(RuleVerdict::Return)
                    && val == Value::Bool(true))
                    || val
                        .as_object()
                        .and_then(|o| o.get("verdict").and_then(Value::as_str))
                        == Some("return");
                if is_return {
                    returned = true;
                    final_verdict = verdict;
                    break;
                }
                if stop || verdict.is_terminal() {
                    final_verdict = verdict;
                    break;
                }
            }
            Err(err) => {
                return hook_error_report(
                    &compiled.name,
                    fail_closed,
                    err,
                    runner.fuel_remaining(),
                    calls_made,
                    call_duration_ms,
                    duration_ms,
                );
            }
        }
    }
    if !returned && prog_data.policy == HookPolicy::Deny && final_verdict == HookVerdict::Continue {
        final_verdict = HookVerdict::Deny {
            code: 403,
            reason: Some(format!(
                "denied by default policy on trigger `{}`",
                compiled.name
            )),
        };
    }
    ChainExecutionReport {
        name: compiled.name.clone(),
        verdict: final_verdict,
        output: last_output,
        mutations,
        nodes_remaining: runner.fuel_remaining(),
        calls_made,
        call_duration_ms,
        duration_ms,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh::component::{ComponentDirectory, ComponentHandler, MethodCall};
    use mesh::hooks::{HookRegistry, TriggerListConfig, TriggerRuleConfig, json_to_cel_cbor};
    use mesh_api::component::{ComponentSpec, MethodExecution, MethodSpec};
    use serde_json::Number;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TEST_SPECS: &[TriggerSpec] = &[
        TriggerSpec {
            name: "auth.check",
            id: Some(1),
            description: "Auth policy trigger",
            fields: &[("user", 1), ("role", 2), ("port", 3), ("meta", 4)],
            fail_closed: true,
            allow_active_calls: true,
        },
        TriggerSpec {
            name: "audit.log",
            id: Some(2),
            description: "Fail-open audit trigger",
            fields: &[("user", 1), ("action", 2)],
            fail_closed: false,
            allow_active_calls: true,
        },
        TriggerSpec {
            name: "pure.check",
            id: Some(3),
            description: "No active calls permitted",
            fields: &[("user", 1)],
            fail_closed: true,
            allow_active_calls: false,
        },
    ];

    fn fields_auth(user: &str, role: &str, port: i64) -> BTreeMap<String, Value> {
        let mut map = BTreeMap::new();
        map.insert("user".into(), Value::String(user.into()));
        map.insert("role".into(), Value::String(role.into()));
        map.insert("port".into(), Value::Number(Number::from(port)));
        map
    }

    #[tokio::test]
    async fn sequential_priority_short_circuit_and_assign_chaining() {
        let cel = CelHookEngine::new();
        let reg = HookRegistry::new(TEST_SPECS).with_trigger_compiler(cel);
        let configs = vec![
            TriggerConfig {
                name: "low_prio_allow".into(),
                trigger: "auth.check".into(),
                priority: 20,
                rules: vec![TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    when: Some("true".into()),
                    verdict: Some(RuleVerdict::Accept),
                    mutations: BTreeMap::from([("env.LATE".into(), Value::String("yes".into()))]),
                    ..TriggerRuleSpec::default()
                })],
                ..TriggerConfig::default()
            },
            TriggerConfig {
                name: "high_prio_assign_and_deny".into(),
                trigger: "auth.check".into(),
                priority: 10,
                rules: vec![
                    TriggerRuleConfig::Detailed(TriggerRuleSpec {
                        assign: Some("is_priv".into()),
                        when: Some("port < 1024 && role != \"admin\"".into()),
                        ..TriggerRuleSpec::default()
                    }),
                    TriggerRuleConfig::Detailed(TriggerRuleSpec {
                        when: Some("is_priv".into()),
                        verdict: Some(RuleVerdict::Deny),
                        code: Some(403),
                        reason: Some("privileged port requires admin".into()),
                        mutations: BTreeMap::from([("env.DENIED".into(), Value::Bool(true))]),
                        ..TriggerRuleSpec::default()
                    }),
                ],
                ..TriggerConfig::default()
            },
        ];
        reg.load_configs(&configs).unwrap();

        let outcome = reg
            .fire("auth.check", &fields_auth("alice", "guest", 80))
            .await;
        assert_eq!(
            outcome.verdict,
            HookVerdict::Deny {
                code: 403,
                reason: Some("privileged port requires admin".into()),
            }
        );
        // Priority 10 short-circuited priority 20: only 1 report, no env.LATE mutation.
        assert_eq!(outcome.reports.len(), 1);
        assert_eq!(outcome.reports[0].name, "high_prio_assign_and_deny");
        assert!(!outcome.mutations.contains_key("env.LATE"));
        assert_eq!(
            outcome.mutations.get("env.DENIED"),
            Some(&Value::Bool(true))
        );

        // Non-privileged port skips deny in priority 10 and runs priority 20 Accept.
        let allowed = reg
            .fire("auth.check", &fields_auth("alice", "guest", 8080))
            .await;
        assert_eq!(allowed.verdict, HookVerdict::Accept);
        assert_eq!(allowed.reports.len(), 2);
        assert_eq!(
            allowed.mutations.get("env.LATE"),
            Some(&Value::String("yes".into()))
        );
    }

    struct EchoHandler {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ComponentHandler for EchoHandler {
        async fn call_json(&self, _method: MethodCall<'_>, params: Value) -> Result<Value> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(serde_json::json!({
                "ok": true,
                "who": params.get("user").cloned().unwrap_or(Value::Null),
                "big_num": 9_999_999_999u64
            }))
        }

        async fn call_cbor(&self, method: MethodCall<'_>, fields_cbor: &[u8]) -> Result<Vec<u8>> {
            let params = cel_cbor_to_json(fields_cbor).unwrap_or(Value::Null);
            let out = self.call_json(method, params).await?;
            Ok(json_to_cel_cbor_sanitized(&out)?)
        }
    }

    static TEST_DIR_METHODS: &[MethodSpec] = &[MethodSpec {
        name: "lookup",
        id: Some(1),
        execution: MethodExecution::Unary,
    }];

    static TEST_DIR_SPEC: ComponentSpec = ComponentSpec {
        name: "dir",
        id: Some(77),
        version: 1,
        methods: TEST_DIR_METHODS,
    };

    #[tokio::test]
    async fn active_async_calls_via_directory_and_fn() {
        let dir = Arc::new(ComponentDirectory::new());
        let call_count = Arc::new(AtomicUsize::new(0));
        let calls_for_factory = Arc::clone(&call_count);
        dir.register_lazy(&TEST_DIR_SPEC, move || {
            Ok(Arc::new(EchoHandler {
                calls: Arc::clone(&calls_for_factory),
            }))
        });

        let cel = CelHookEngine::new();
        cel.register_caller(Arc::new(ComponentDirectoryCaller::new(dir)));
        cel.register_async_fn(
            MeshCallDescriptor {
                component: "svc".into(),
                method: "ping".into(),
                alias: Some("ping".into()),
                component_id: 78,
                method_id: 2,
                max_timeout_ms: 200,
            },
            |_params| async { Ok(json_to_cel_cbor(&serde_json::json!({"pong": 7})).unwrap()) },
        );

        let reg = HookRegistry::new(TEST_SPECS).with_trigger_compiler(cel);
        reg.load_configs(&[TriggerConfig {
            name: "active_chain".into(),
            trigger: "auth.check".into(),
            policy: HookPolicy::Deny,
            rules: vec![TriggerRuleConfig::Simple(
                "dir.lookup({\"user\": user}).ok && ping({}).pong == 7 && log({\"msg\": user})"
                    .into(),
            )],
            ..TriggerConfig::default()
        }])
        .unwrap();

        let outcome = reg
            .fire("auth.check", &fields_auth("bob", "user", 22))
            .await;
        assert_eq!(outcome.verdict, HookVerdict::Accept);
        assert_eq!(outcome.reports[0].calls_made, 3);
        assert_eq!(call_count.load(Ordering::Relaxed), 1);

        let metrics = reg.metrics();
        assert_eq!(metrics.evaluations, 1);
        assert_eq!(metrics.chain_executions, 1);
        assert_eq!(metrics.denials, 0);
        assert_eq!(metrics.errors, 0);
        assert_eq!(metrics.active_calls, 3);
        assert_eq!(metrics.active_call_errors, 0);
        assert_eq!(metrics.slow_calls, 0);
    }

    #[tokio::test]
    async fn bounds_timeout_active_call_policy_and_metrics() {
        let cel = CelHookEngine::new();
        cel.register_async_fn(
            MeshCallDescriptor {
                component: "svc".into(),
                method: "slow".into(),
                alias: None,
                component_id: 91,
                method_id: 1,
                max_timeout_ms: 5_000,
            },
            |_params| async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok(vec![fval::wire::op::TRUE])
            },
        );
        cel.register_async_fn(
            MeshCallDescriptor {
                component: "svc".into(),
                method: "somewhat_slow".into(),
                alias: None,
                component_id: 91,
                method_id: 2,
                max_timeout_ms: 5_000,
            },
            |_params| async {
                tokio::time::sleep(Duration::from_millis(110)).await;
                Ok(vec![fval::wire::op::TRUE])
            },
        );

        let reg = HookRegistry::new(TEST_SPECS).with_trigger_compiler(cel);

        let active_err = reg
            .load_configs(&[TriggerConfig {
                name: "no_calls".into(),
                trigger: "pure.check".into(),
                rules: vec![TriggerRuleConfig::Simple("false && svc.slow({})".into())],
                ..TriggerConfig::default()
            }])
            .unwrap_err()
            .to_string();
        assert!(
            active_err.contains("disabled"),
            "unexpected err: {active_err}"
        );

        let timeout_limits = HookLimits {
            call_timeout_ms: 40,
            ..HookLimits::default()
        };
        let node_limits = HookLimits {
            max_nodes: 4,
            ..HookLimits::default()
        };

        let too_many_nodes_err = reg
            .load_configs(&[TriggerConfig {
                name: "too_many_nodes".into(),
                trigger: "audit.log".into(),
                limits: Some(node_limits),
                rules: vec![TriggerRuleConfig::Simple(
                    "(1 + 2 + 3 + 4 + 5) == 15".into(),
                )],
                ..TriggerConfig::default()
            }])
            .unwrap_err()
            .to_string();
        assert!(
            too_many_nodes_err.contains("node"),
            "unexpected err: {too_many_nodes_err}"
        );

        reg.load_configs(&[
            TriggerConfig {
                name: "fail_closed_timeout".into(),
                trigger: "auth.check".into(),
                limits: Some(timeout_limits),
                rules: vec![TriggerRuleConfig::Simple("svc.slow({})".into())],
                ..TriggerConfig::default()
            },
            TriggerConfig {
                name: "fail_open_nodes".into(),
                trigger: "audit.log".into(),
                limits: Some(node_limits),
                rules: vec![
                    TriggerRuleConfig::Simple("1 == 1".into()),
                    TriggerRuleConfig::Simple("2 == 2".into()),
                ],
                ..TriggerConfig::default()
            },
        ])
        .unwrap();

        let denied = reg
            .fire("auth.check", &fields_auth("alice", "user", 22))
            .await;
        assert!(denied.is_denied());
        assert_eq!(denied.deny_code(), Some(HookError::Invoke(-110).to_i32()));
        assert_eq!(denied.reports[0].calls_made, 1);

        let open = reg
            .fire(
                "audit.log",
                &BTreeMap::from([("user".into(), Value::String("alice".into()))]),
            )
            .await;
        assert!(!open.is_denied());
        assert_eq!(open.reports[0].error, Some(HookError::Nodes));

        // Slow (>100ms) successful call increments `slow_calls` observability metric.
        reg.load_configs(&[TriggerConfig {
            name: "slow_audit".into(),
            trigger: "auth.check".into(),
            limits: Some(HookLimits {
                call_timeout_ms: 250,
                ..HookLimits::default()
            }),
            policy: HookPolicy::Deny,
            rules: vec![TriggerRuleConfig::Simple("svc.somewhat_slow({})".into())],
            ..TriggerConfig::default()
        }])
        .unwrap();
        let slow_ok = reg
            .fire("auth.check", &fields_auth("alice", "user", 22))
            .await;
        assert_eq!(slow_ok.verdict, HookVerdict::Accept);

        let metrics = reg.metrics();
        assert_eq!(metrics.evaluations, 3);
        assert_eq!(metrics.chain_executions, 3);
        assert_eq!(metrics.denials, 1);
        assert_eq!(metrics.errors, 2);
        assert_eq!(metrics.active_calls, 2);
        assert_eq!(metrics.active_call_errors, 1);
        assert_eq!(metrics.slow_calls, 1);
        assert!(metrics.max_call_us >= 100_000);
        assert!(metrics.max_eval_us >= metrics.max_call_us);
    }

    #[tokio::test]
    async fn reentrancy_guard_blocks_recursive_hook_firing() {
        let cel = CelHookEngine::new();
        let reg = Arc::new(HookRegistry::new(TEST_SPECS));
        let reg_weak = Arc::downgrade(&reg);
        cel.register_async_fn(
            MeshCallDescriptor {
                component: "reenter".into(),
                method: "fire".into(),
                alias: None,
                component_id: 92,
                method_id: 1,
                max_timeout_ms: 500,
            },
            move |_params| {
                let reg_weak = reg_weak.clone();
                async move {
                    let Some(reg) = reg_weak.upgrade() else {
                        return Err(HookError::NotFound);
                    };
                    let outcome = reg
                        .fire("auth.check", &fields_auth("alice", "user", 22))
                        .await;
                    if outcome.is_denied() {
                        Err(HookError::from_i32(outcome.deny_code().unwrap_or(-1)))
                    } else {
                        Ok(vec![fval::wire::op::TRUE])
                    }
                }
            },
        );
        reg.set_trigger_compiler(cel);

        reg.load_configs(&[TriggerConfig {
            name: "recursive".into(),
            trigger: "auth.check".into(),
            rules: vec![TriggerRuleConfig::Simple("reenter.fire({})".into())],
            ..TriggerConfig::default()
        }])
        .unwrap();

        let outcome = reg
            .fire("auth.check", &fields_auth("alice", "user", 22))
            .await;
        assert!(outcome.is_denied());
        assert_eq!(outcome.deny_code(), Some(HookError::Reentrancy.to_i32()));
    }

    #[test]
    fn toml_and_json_config_roundtrip() {
        let toml_src = r#"
[[triggers]]
name = "deny_guests"
on = "auth.check"
priority = 5
policy = "accept"
rules = [
  { assign = "is_guest", when = 'role == "guest"' },
  'role != "guest"',
  { name = "tag", when = "port == 22", verdict = "continue", after_ms = 5, set = { "env.SSH" = "1" } },
]
[triggers.limits]
call_timeout_ms = 250
max_nodes = 128
"#;
        let parsed_toml: TriggerListConfig = toml::from_str(toml_src).unwrap();
        assert_eq!(parsed_toml.triggers.len(), 1);
        let t = &parsed_toml.triggers[0];
        assert_eq!(t.name, "deny_guests");
        assert_eq!(t.trigger, "auth.check");
        assert!(t.enabled);
        assert_eq!(t.priority, 5);
        assert_eq!(t.policy, HookPolicy::Accept);
        assert_eq!(t.rules.len(), 3);
        assert_eq!(t.limits.unwrap().call_timeout_ms, 250);
        assert_eq!(t.limits.unwrap().max_nodes, 128);

        let json_src = serde_json::to_string(&parsed_toml).unwrap();
        let parsed_json: TriggerListConfig = serde_json::from_str(&json_src).unwrap();
        assert_eq!(parsed_toml, parsed_json);
    }

    #[tokio::test]
    async fn sequential_null_rule_result_does_not_hide_later_deny_or_short_circuit() {
        let cel = CelHookEngine::new();
        let reg = HookRegistry::new(TEST_SPECS).with_trigger_compiler(cel);
        reg.load_configs(&[
            TriggerConfig {
                name: "null_then_false_accept_policy".into(),
                trigger: "auth.check".into(),
                policy: HookPolicy::Accept,
                rules: vec![
                    TriggerRuleConfig::Simple("null".into()),
                    TriggerRuleConfig::Simple("false".into()),
                ],
                ..TriggerConfig::default()
            },
            TriggerConfig {
                name: "never_reached_if_first_denies".into(),
                trigger: "auth.check".into(),
                policy: HookPolicy::Accept,
                rules: vec![TriggerRuleConfig::Simple("true".into())],
                ..TriggerConfig::default()
            },
        ])
        .unwrap();

        let denied = reg
            .fire("auth.check", &fields_auth("alice", "user", 22))
            .await;
        assert!(denied.is_denied(), "null must not hide later false deny");

        reg.load_configs(&[TriggerConfig {
            name: "null_then_explicit_deny".into(),
            trigger: "auth.check".into(),
            policy: HookPolicy::Continue,
            rules: vec![
                TriggerRuleConfig::Simple("null".into()),
                TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    name: Some("block".into()),
                    when: Some("true".into()),
                    verdict: Some(RuleVerdict::Deny),
                    code: Some(403),
                    reason: Some("blocked after null".into()),
                    ..TriggerRuleSpec::default()
                }),
            ],
            ..TriggerConfig::default()
        }])
        .unwrap();

        let denied2 = reg
            .fire("auth.check", &fields_auth("alice", "user", 22))
            .await;
        assert!(denied2.is_denied());
        assert_eq!(denied2.deny_reason(), Some("blocked after null"));

        reg.load_configs(&[TriggerConfig {
            name: "false_short_circuits_before_accept".into(),
            trigger: "auth.check".into(),
            policy: HookPolicy::Accept,
            rules: vec![
                TriggerRuleConfig::Simple("false".into()),
                TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    name: Some("allow_later".into()),
                    when: Some("true".into()),
                    verdict: Some(RuleVerdict::Accept),
                    ..TriggerRuleSpec::default()
                }),
            ],
            ..TriggerConfig::default()
        }])
        .unwrap();

        let short_circuited = reg
            .fire("auth.check", &fields_auth("alice", "user", 22))
            .await;
        assert!(short_circuited.is_denied());
        assert_ne!(short_circuited.reports[0].output, Some(Value::Bool(true)));
    }
}
