//! Shared, engine-agnostic hook and trigger runtime built on `mesh-api::hook`.
//!
//! [`HookRegistry`] lets applications attach native Rust async functions
//! ([`HookRegistry::attach_fn`]), custom [`HookHandler`] implementations
//! ([`HookRegistry::attach_handler`]), portable CBOR [`AsyncHook`] handlers
//! ([`HookRegistry::attach_async_hook`]), and pluggable declarative [`TriggerCompiler`]
//! engines (such as `mesh_cel`) without coupling `mesh` to any scripting runtime.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use fval::compat::{Item, Reader, Writer};
pub use mesh_api::hook::{
    AsyncHook, AsyncHookFn, HookError, HookFuture, HookLimits, HookPolicy, HookPriority,
    HookResponse, HookVerdict, TriggerSpec, async_hook_fn, find_trigger,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

const MAX_CBOR_BUFFER_BYTES: usize = 256 * 1024;
const MAX_CBOR_DECODE_DEPTH: usize = 32;
const MAX_HOOK_DEPTH: u8 = 4;

tokio::task_local! {
    static HOOK_DEPTH: u8;
}

fn default_true() -> bool {
    true
}

/// Disposition requested by a single rule in a trigger chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleVerdict {
    /// Proceed evaluating remaining rules and trigger chains.
    Continue,
    /// Accept immediately and short-circuit remaining rules/chains in sequential mode.
    #[serde(alias = "allow")]
    Accept,
    /// Reject immediately with optional numeric code and reason.
    Deny,
    /// Terminate the current trigger chain and continue to subsequent chains.
    Return,
}

/// Structured rule definition supporting conditions, verdicts, and side-output mutations.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(not(feature = "advanced-hooks"), serde(deny_unknown_fields))]
pub struct TriggerRuleSpec {
    /// Optional human-readable rule label for audit reports and tracing.
    #[serde(default)]
    pub name: Option<String>,
    /// Rule condition expression evaluated for boolean match or value binding.
    #[serde(default, alias = "expr", alias = "if")]
    pub when: Option<String>,
    /// Optional local variable name populated with the result of `when` for later rules.
    #[cfg(feature = "advanced-hooks")]
    #[serde(default, alias = "var", alias = "into")]
    pub assign: Option<String>,
    /// Explicit verdict applied when `when` evaluates to `true` (or unconditionally if omitted).
    #[serde(default, alias = "action")]
    pub verdict: Option<RuleVerdict>,
    /// Numeric status/error code emitted when `verdict` is `Deny` (defaults to `403`).
    #[serde(default)]
    pub code: Option<i32>,
    /// Human-readable reason string emitted when `verdict` is `Deny`.
    #[serde(default)]
    pub reason: Option<String>,
    /// Structured key-value side mutations emitted when this rule matches.
    #[serde(default, alias = "set")]
    pub mutations: BTreeMap<String, Value>,
    /// Optional cooperative monotonic delay (ms) before evaluating this rule.
    #[cfg(feature = "advanced-hooks")]
    #[serde(default)]
    pub after_ms: Option<u64>,
}

/// Rule entry accepted in configuration: either a compact expression string
/// or a structured [`TriggerRuleSpec`] table.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TriggerRuleConfig {
    /// Bare expression string evaluated under the enclosing trigger's [`HookPolicy`].
    Simple(String),
    /// Structured rule with explicit verdict, mutations, or (with `advanced-hooks`) binding/delay.
    Detailed(TriggerRuleSpec),
}

impl TriggerRuleConfig {
    /// Normalize this rule entry into a [`TriggerRuleSpec`].
    pub fn as_spec(&self) -> TriggerRuleSpec {
        match self {
            Self::Simple(expr) => TriggerRuleSpec {
                when: Some(expr.clone()),
                ..TriggerRuleSpec::default()
            },
            Self::Detailed(spec) => spec.clone(),
        }
    }
}

/// Configuration for one trigger policy chain attached to a [`TriggerSpec`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(not(feature = "advanced-hooks"), serde(deny_unknown_fields))]
pub struct TriggerConfig {
    /// Unique chain name for diagnostics, reports, and error messages.
    pub name: String,
    /// Target attachment point name (matches `TriggerSpec::name`).
    #[serde(alias = "on", alias = "hook")]
    pub trigger: String,
    /// Whether this chain is active (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Execution priority order (ascending; lower runs first).
    #[serde(default)]
    pub priority: HookPriority,
    /// Default disposition policy for boolean rule outcomes.
    #[serde(default, alias = "default")]
    pub policy: HookPolicy,
    /// Override whether runtime errors deny (`true`) or continue (`false`).
    #[serde(default)]
    pub fail_closed: Option<bool>,
    /// Ordered rule expressions or structured rules inside this chain.
    #[serde(default)]
    pub rules: Vec<TriggerRuleConfig>,
    /// Optional resource/complexity/time limits clamped against host ceilings.
    #[serde(default)]
    pub limits: Option<HookLimits>,
}

impl Default for TriggerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            trigger: String::new(),
            enabled: true,
            priority: 0,
            policy: HookPolicy::Continue,
            fail_closed: None,
            rules: Vec::new(),
            limits: None,
        }
    }
}

/// Standalone config document wrapper containing `[[triggers]]`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TriggerListConfig {
    /// List of configured trigger chains.
    #[serde(default)]
    pub triggers: Vec<TriggerConfig>,
}

/// Microsecond threshold at or above which active external calls increment `slow_calls`.
pub const SLOW_CALL_WARN_US: u64 = 100_000;

/// Aggregate observability metrics recorded by a [`HookRegistry`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HookMetrics {
    /// Total trigger evaluations that dispatched at least one attached chain.
    pub evaluations: u64,
    /// Total individual chain executions across all evaluations.
    pub chain_executions: u64,
    /// Trigger evaluations whose combined outcome was [`HookVerdict::Deny`].
    pub denials: u64,
    /// Hook executions that ended with a [`HookError`].
    pub errors: u64,
    /// Total active host calls dispatched by external-call expressions.
    pub active_calls: u64,
    /// Active host calls that returned an error or timed out.
    pub active_call_errors: u64,
    /// Active host calls whose latency reached or exceeded 100 ms.
    pub slow_calls: u64,
    /// Cumulative chain evaluation latency in microseconds.
    pub total_eval_us: u64,
    /// Peak single chain evaluation latency in microseconds.
    pub max_eval_us: u64,
    /// Cumulative active call latency in microseconds.
    pub total_call_us: u64,
    /// Peak single active call latency in microseconds.
    pub max_call_us: u64,
}

#[derive(Default)]
pub(super) struct HookMetricsStore {
    evaluations: AtomicU64,
    chain_executions: AtomicU64,
    denials: AtomicU64,
    errors: AtomicU64,
    active_calls: AtomicU64,
    active_call_errors: AtomicU64,
    slow_calls: AtomicU64,
    total_eval_us: AtomicU64,
    max_eval_us: AtomicU64,
    total_call_us: AtomicU64,
    max_call_us: AtomicU64,
}

impl HookMetricsStore {
    pub(super) fn snapshot(&self) -> HookMetrics {
        HookMetrics {
            evaluations: self.evaluations.load(Ordering::Relaxed),
            chain_executions: self.chain_executions.load(Ordering::Relaxed),
            denials: self.denials.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            active_calls: self.active_calls.load(Ordering::Relaxed),
            active_call_errors: self.active_call_errors.load(Ordering::Relaxed),
            slow_calls: self.slow_calls.load(Ordering::Relaxed),
            total_eval_us: self.total_eval_us.load(Ordering::Relaxed),
            max_eval_us: self.max_eval_us.load(Ordering::Relaxed),
            total_call_us: self.total_call_us.load(Ordering::Relaxed),
            max_call_us: self.max_call_us.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_evaluation(&self, denied: bool) {
        self.evaluations.fetch_add(1, Ordering::Relaxed);
        if denied {
            self.denials.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_chain(&self, eval_us: u64, had_error: bool) {
        self.chain_executions.fetch_add(1, Ordering::Relaxed);
        self.total_eval_us.fetch_add(eval_us, Ordering::Relaxed);
        self.max_eval_us.fetch_max(eval_us, Ordering::Relaxed);
        if had_error {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_call(&self, call_us: u64, had_error: bool, slow: bool) {
        self.active_calls.fetch_add(1, Ordering::Relaxed);
        self.total_call_us.fetch_add(call_us, Ordering::Relaxed);
        self.max_call_us.fetch_max(call_us, Ordering::Relaxed);
        if had_error {
            self.active_call_errors.fetch_add(1, Ordering::Relaxed);
        }
        if slow {
            self.slow_calls.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Thread-safe handle allowing external hook engines (such as `mesh_cel`) to record
/// active-call metrics into the owning [`HookRegistry`].
#[derive(Clone, Default)]
pub struct HookMetricsRecorder {
    inner: Arc<HookMetricsStore>,
}

impl HookMetricsRecorder {
    /// Return a point-in-time snapshot of all hook metrics.
    pub fn snapshot(&self) -> HookMetrics {
        self.inner.snapshot()
    }

    /// Record one external active call execution (`call_us`, error state, slow threshold).
    pub fn record_call(&self, call_us: u64, had_error: bool, slow: bool) {
        self.inner.record_call(call_us, had_error, slow);
    }

    pub(crate) fn record_evaluation(&self, denied: bool) {
        self.inner.record_evaluation(denied);
    }

    pub(crate) fn record_chain(&self, eval_us: u64, had_error: bool) {
        self.inner.record_chain(eval_us, had_error);
    }
}

/// Per-chain execution diagnostics captured during [`HookRegistry::fire`].
#[derive(Clone, Debug, PartialEq)]
pub struct ChainExecutionReport {
    /// Name of the evaluated trigger chain.
    pub name: String,
    /// Final verdict produced by this chain.
    pub verdict: HookVerdict,
    /// Last decoded non-null expression output from the chain, if any.
    pub output: Option<Value>,
    /// Side mutations produced by matched rules in this chain.
    pub mutations: BTreeMap<String, Value>,
    /// Remaining AST node budget (or `0` if unknown).
    pub nodes_remaining: u32,
    /// Number of active host calls executed by this chain.
    pub calls_made: u32,
    /// Cumulative active host call latency in milliseconds.
    pub call_duration_ms: u64,
    /// Monotonic execution duration in milliseconds.
    pub duration_ms: u64,
    /// Terminal hook error if evaluation aborted abnormally.
    pub error: Option<HookError>,
}

/// Aggregate result returned by [`HookRegistry::evaluate`] / [`HookRegistry::fire`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HookOutcome {
    /// Combined trigger disposition.
    pub verdict: HookVerdict,
    /// Merged side mutations (`key -> Value`) requested by matched rules.
    pub mutations: BTreeMap<String, Value>,
    /// Ordered JSON outputs returned by evaluated chains.
    pub outputs: Vec<Value>,
    /// Per-chain execution audit records.
    pub reports: Vec<ChainExecutionReport>,
}

impl HookOutcome {
    /// Return a neutral [`HookVerdict::Continue`] outcome with empty outputs and mutations.
    pub fn continue_empty() -> Self {
        Self::default()
    }

    /// Return whether the combined verdict denies the guarded operation.
    pub fn is_denied(&self) -> bool {
        self.verdict.is_denied()
    }

    /// Return the human-readable denial reason, if denied.
    pub fn deny_reason(&self) -> Option<&str> {
        self.verdict.deny_reason()
    }

    /// Return the numeric denial status/errno code, if denied.
    pub fn deny_code(&self) -> Option<i32> {
        self.verdict.deny_code()
    }
}

/// Engine-agnostic context delivered to native Rust async [`HookHandler`]s.
#[derive(Clone, Debug)]
pub struct HookEvent {
    /// Trigger descriptor that fired.
    pub spec: TriggerSpec,
    /// Named event attributes passed by the caller.
    pub fields: Arc<BTreeMap<String, Value>>,
}

impl HookEvent {
    /// Construct a [`HookEvent`] for `spec` and `fields`.
    pub fn new(spec: TriggerSpec, fields: Arc<BTreeMap<String, Value>>) -> Self {
        Self { spec, fields }
    }

    /// Trigger name (matches `spec.name`).
    pub fn trigger(&self) -> &'static str {
        self.spec.name
    }

    /// Look up field `key` as a JSON [`Value`].
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.fields.get(key)
    }

    /// Convenience helper returning field `key` if it is a JSON string.
    pub fn str(&self, key: &str) -> Option<&str> {
        self.fields.get(key).and_then(Value::as_str)
    }

    /// Convenience helper returning field `key` if it fits in `i64`.
    pub fn i64(&self, key: &str) -> Option<i64> {
        self.fields.get(key).and_then(Value::as_i64)
    }

    /// Convenience helper returning field `key` if it is a boolean.
    pub fn bool(&self, key: &str) -> Option<bool> {
        self.fields.get(key).and_then(Value::as_bool)
    }

    /// Encode `self.fields` into tag-keyed CBOR matching `self.spec.fields`.
    pub fn encode_cbor(&self) -> std::result::Result<Vec<u8>, HookError> {
        encode_trigger_context(&self.spec, &self.fields)
    }
}

/// Result returned by a native Rust [`HookHandler`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HookResult {
    /// Disposition produced by the handler.
    pub verdict: HookVerdict,
    /// Optional structured JSON output appended to [`HookOutcome::outputs`].
    pub output: Option<Value>,
    /// Side mutations merged into [`HookOutcome::mutations`].
    pub mutations: BTreeMap<String, Value>,
}

impl HookResult {
    /// Return a neutral [`HookVerdict::Continue`] result.
    pub fn continue_empty() -> Self {
        Self::default()
    }

    /// Return an explicit [`HookVerdict::Accept`] result.
    pub fn accept() -> Self {
        Self {
            verdict: HookVerdict::Accept,
            ..Self::default()
        }
    }

    /// Return a [`HookVerdict::Deny`] result with status `code` and `reason`.
    pub fn deny(code: i32, reason: impl Into<String>) -> Self {
        Self {
            verdict: HookVerdict::Deny {
                code,
                reason: Some(reason.into()),
            },
            ..Self::default()
        }
    }

    /// Return a [`HookVerdict::Deny`] result with status `code` and no reason.
    pub fn deny_code(code: i32) -> Self {
        Self {
            verdict: HookVerdict::Deny { code, reason: None },
            ..Self::default()
        }
    }

    /// Attach a JSON output value to this result.
    pub fn with_output(mut self, output: Value) -> Self {
        self.output = Some(output);
        self
    }

    /// Insert a side mutation `(key, value)` into this result.
    pub fn with_mutation(mut self, key: impl Into<String>, value: Value) -> Self {
        self.mutations.insert(key.into(), value);
        self
    }
}

/// Asynchronous hook handler implemented by Rust async code, CBOR bridges, or script engines.
#[async_trait]
pub trait HookHandler: Send + Sync {
    /// Human-readable handler name recorded in [`ChainExecutionReport::name`].
    fn name(&self) -> &str;

    /// Asynchronously handle `event`, returning a [`HookResult`] or [`HookError`].
    async fn handle(&self, event: HookEvent) -> std::result::Result<HookResult, HookError>;

    /// Execute this handler for a trigger evaluation and produce a [`ChainExecutionReport`].
    ///
    /// External script engines (such as `mesh_cel`) may override this method to report
    /// remaining node budgets and active external call telemetry directly.
    async fn execute(&self, event: HookEvent, fail_closed: bool) -> ChainExecutionReport {
        let start = Instant::now();
        match self.handle(event).await {
            Ok(res) => ChainExecutionReport {
                name: self.name().to_owned(),
                verdict: res.verdict,
                output: res.output,
                mutations: res.mutations,
                nodes_remaining: 0,
                calls_made: 0,
                call_duration_ms: 0,
                duration_ms: start.elapsed().as_millis() as u64,
                error: None,
            },
            Err(err) => hook_error_report(
                self.name(),
                fail_closed,
                err,
                0,
                0,
                0,
                start.elapsed().as_millis() as u64,
            ),
        }
    }
}

/// Pluggable compiler turning a declarative [`TriggerConfig`] into an async [`HookHandler`].
///
/// Host applications register a [`TriggerCompiler`] implementation (for example from
/// `mesh_cel`) onto [`HookRegistry`] so `mesh` itself stays decoupled from script engines.
pub trait TriggerCompiler: Send + Sync {
    /// Validate and compile `config` for `spec` under clamped `limits`.
    fn compile(
        &self,
        spec: &TriggerSpec,
        config: &TriggerConfig,
        limits: &HookLimits,
        metrics: &HookMetricsRecorder,
    ) -> Result<Arc<dyn HookHandler>>;
}

/// Adapter exposing any portable `#![no_std]` [`AsyncHook`] (CBOR interface) as a [`HookHandler`].
pub struct CborHookAdapter {
    inner: Arc<dyn AsyncHook>,
}

impl CborHookAdapter {
    /// Wrap a portable [`AsyncHook`] implementation.
    pub fn new(inner: Arc<dyn AsyncHook>) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl HookHandler for CborHookAdapter {
    fn name(&self) -> &str {
        self.inner.name()
    }

    async fn handle(&self, event: HookEvent) -> std::result::Result<HookResult, HookError> {
        let payload = event.encode_cbor()?;
        let response = self.inner.invoke(&event.spec, &payload).await?;
        let output = match response.output_cbor {
            Some(bytes) => Some(cel_cbor_to_json(&bytes)?),
            None => None,
        };
        let mut mutations = BTreeMap::new();
        for (key, value_cbor) in response.mutations_cbor {
            mutations.insert(key, cel_cbor_to_json(&value_cbor)?);
        }
        Ok(HookResult {
            verdict: response.verdict,
            output,
            mutations,
        })
    }
}

type BoxedHookFuture =
    Pin<Box<dyn Future<Output = std::result::Result<HookResult, HookError>> + Send>>;
type AsyncHookClosure = Arc<dyn Fn(HookEvent) -> BoxedHookFuture + Send + Sync>;

struct FnHookHandler {
    name: String,
    func: AsyncHookClosure,
}

#[async_trait]
impl HookHandler for FnHookHandler {
    fn name(&self) -> &str {
        &self.name
    }

    async fn handle(&self, event: HookEvent) -> std::result::Result<HookResult, HookError> {
        (self.func)(event).await
    }
}

#[derive(Clone)]
struct RegisteredHook {
    priority: HookPriority,
    order: u64,
    fail_closed: bool,
    handler: Arc<dyn HookHandler>,
}

// ============================================================================
// CBOR <-> JSON Codecs
// ============================================================================

fn encode_with_writer(
    max_len: usize,
    mut build: impl FnMut(&mut Writer<'_>),
) -> std::result::Result<Vec<u8>, HookError> {
    let mut cap = 512usize.min(max_len.max(64));
    loop {
        let mut buf = vec![0u8; cap];
        let mut writer = Writer::new(&mut buf);
        build(&mut writer);
        if let Some(done) = writer.finish() {
            let len = done.len();
            if len > max_len {
                return Err(HookError::Size);
            }
            buf.truncate(len);
            return Ok(buf);
        }
        if cap >= max_len {
            return Err(HookError::Size);
        }
        cap = cap.saturating_mul(2).min(max_len);
    }
}

fn write_json_strict(w: &mut Writer<'_>, value: &Value, depth: usize) -> Result<(), HookError> {
    if depth > MAX_CBOR_DECODE_DEPTH {
        return Err(HookError::Depth);
    }
    match value {
        Value::Null => {
            w.null();
        }
        Value::Bool(b) => {
            w.boolean(*b);
        }
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                let bounded = i32::try_from(i).map_err(|_| HookError::Arith)?;
                w.int(i64::from(bounded));
            } else if let Some(u) = num.as_u64() {
                let bounded = i32::try_from(u).map_err(|_| HookError::Arith)?;
                w.int(i64::from(bounded));
            } else {
                return Err(HookError::Type);
            }
        }
        Value::String(s) => {
            w.text(s);
        }
        Value::Array(items) => {
            w.begin_list();
            for item in items {
                write_json_strict(w, item, depth + 1)?;
            }
            w.end();
        }
        Value::Object(map) => {
            w.begin_map();
            for (k, v) in map {
                w.text(k);
                write_json_strict(w, v, depth + 1)?;
            }
            w.end();
        }
    }
    Ok(())
}

fn write_json_sanitized(w: &mut Writer<'_>, value: &Value, depth: usize) -> Result<(), HookError> {
    if depth > MAX_CBOR_DECODE_DEPTH {
        return Err(HookError::Depth);
    }
    match value {
        Value::Null => {
            w.null();
        }
        Value::Bool(b) => {
            w.boolean(*b);
        }
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                let clamped = i.clamp(i64::from(i32::MIN), i64::from(i32::MAX));
                w.int(clamped);
            } else if let Some(u) = num.as_u64() {
                let clamped = u.min(i32::MAX as u64) as i64;
                w.int(clamped);
            } else {
                w.text(&num.to_string());
            }
        }
        Value::String(s) => {
            w.text(s);
        }
        Value::Array(items) => {
            w.begin_list();
            for item in items {
                write_json_sanitized(w, item, depth + 1)?;
            }
            w.end();
        }
        Value::Object(map) => {
            w.begin_map();
            for (k, v) in map {
                w.text(k);
                write_json_sanitized(w, v, depth + 1)?;
            }
            w.end();
        }
    }
    Ok(())
}

/// Strictly encode a JSON value into compact `micro-cel`-compatible CBOR.
///
/// Rejects floats and integers outside `i32::MIN..=i32::MAX` (intended for static config).
pub fn json_to_cel_cbor(value: &Value) -> std::result::Result<Vec<u8>, HookError> {
    let mut err = Ok(());
    let encoded = encode_with_writer(MAX_CBOR_BUFFER_BYTES, |w| {
        if err.is_ok() {
            err = write_json_strict(w, value, 0);
        }
    })?;
    err?;
    Ok(encoded)
}

/// Encode dynamic runtime JSON values into `micro-cel`-compatible CBOR,
/// clamping out-of-range integers to `i32` bounds and converting floats to strings.
pub fn json_to_cel_cbor_sanitized(value: &Value) -> std::result::Result<Vec<u8>, HookError> {
    let mut err = Ok(());
    let encoded = encode_with_writer(MAX_CBOR_BUFFER_BYTES, |w| {
        if err.is_ok() {
            err = write_json_sanitized(w, value, 0);
        }
    })?;
    err?;
    Ok(encoded)
}

fn read_cbor_item(reader: &mut Reader<'_>, depth: usize) -> std::result::Result<Value, HookError> {
    if depth > MAX_CBOR_DECODE_DEPTH {
        return Err(HookError::Depth);
    }
    let item = reader.next().ok_or(HookError::Malformed)?;
    match item {
        Item::None => Ok(Value::Null),
        Item::Bool(b) => Ok(Value::Bool(b)),
        Item::Uint(u) => Ok(Value::Number(Number::from(u))),
        Item::Neg(_) => {
            let signed = item.as_int().ok_or(HookError::Arith)?;
            Ok(Value::Number(Number::from(signed)))
        }
        Item::Bytes(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => Ok(Value::String(s.to_owned())),
            Err(_) => Ok(Value::Array(
                bytes
                    .iter()
                    .map(|&b| Value::Number(Number::from(b)))
                    .collect(),
            )),
        },
        Item::BeginList | Item::BeginSet => {
            let mut out = Vec::new();
            while !reader.at_end() {
                out.push(read_cbor_item(reader, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Item::BeginMap | Item::BeginTagged => {
            let mut out = Map::new();
            while !reader.at_end() {
                let k = match reader.next().ok_or(HookError::Malformed)? {
                    Item::Bytes(b) => std::str::from_utf8(b)
                        .map_err(|_| HookError::Malformed)?
                        .to_owned(),
                    Item::Uint(u) => u.to_string(),
                    item @ Item::Neg(_) => item.as_int().ok_or(HookError::Arith)?.to_string(),
                    _ => return Err(HookError::Type),
                };
                let v = read_cbor_item(reader, depth + 1)?;
                out.insert(k, v);
            }
            Ok(Value::Object(out))
        }
        _ => Err(HookError::Malformed),
    }
}

/// Decode a `micro-cel` CBOR value back into `serde_json::Value`.
pub fn cel_cbor_to_json(bytes: &[u8]) -> std::result::Result<Value, HookError> {
    if bytes.is_empty() {
        return Err(HookError::Malformed);
    }
    let mut reader = Reader::new(bytes);
    let val = read_cbor_item(&mut reader, 0)?;
    if !reader.rest().is_empty() {
        return Err(HookError::Malformed);
    }
    Ok(val)
}

/// Encode trigger event context variables using the unsigned tags declared in `spec.fields`.
///
/// Declared fields omitted from `fields` are encoded as CBOR `null` so expressions
/// referencing documented trigger attributes do not fail with missing-tag errors.
pub fn encode_trigger_context(
    spec: &TriggerSpec,
    fields: &BTreeMap<String, Value>,
) -> std::result::Result<Vec<u8>, HookError> {
    encode_tagged_context_with_extras(spec, fields, &[])
}

/// Encode trigger event context variables plus extra `null`-initialized integer tags
/// (used by stateful hook engines for local rule bindings).
pub fn encode_tagged_context_with_extras(
    spec: &TriggerSpec,
    fields: &BTreeMap<String, Value>,
    extra_null_tags: &[u64],
) -> std::result::Result<Vec<u8>, HookError> {
    let mut tagged: Vec<(u64, Vec<u8>)> =
        Vec::with_capacity(spec.fields.len() + extra_null_tags.len());
    for &(name, tag) in spec.fields {
        let encoded = match fields.get(name) {
            Some(val) => json_to_cel_cbor_sanitized(val)?,
            None => vec![fval::wire::op::NONE],
        };
        tagged.push((tag, encoded));
    }
    for &tag in extra_null_tags {
        if !tagged.iter().any(|(existing, _)| *existing == tag) {
            tagged.push((tag, vec![fval::wire::op::NONE]));
        }
    }
    encode_with_writer(MAX_CBOR_BUFFER_BYTES, |w| {
        w.begin_map();
        for (tag, val_bytes) in &tagged {
            w.uint(*tag).raw(val_bytes);
        }
        w.end();
    })
}

/// Build a fail-closed or fail-open [`ChainExecutionReport`] for an execution error.
pub fn hook_error_report(
    name: &str,
    fail_closed: bool,
    err: HookError,
    nodes_remaining: u32,
    calls_made: u32,
    call_duration_ms: u64,
    duration_ms: u64,
) -> ChainExecutionReport {
    let verdict = if fail_closed {
        HookVerdict::Deny {
            code: err.to_i32(),
            reason: Some(format!("trigger `{name}` failed: {err}")),
        }
    } else {
        HookVerdict::Continue
    };
    ChainExecutionReport {
        name: name.to_owned(),
        verdict,
        output: None,
        mutations: BTreeMap::new(),
        nodes_remaining,
        calls_made,
        call_duration_ms,
        duration_ms,
        error: Some(err),
    }
}

struct DispatchEntry {
    kind_rank: u8,
    hook: RegisteredHook,
}

impl DispatchEntry {
    fn sort_key(&self) -> (HookPriority, u8, u64) {
        (self.hook.priority, self.kind_rank, self.hook.order)
    }
}

// ============================================================================
// Shared HookRegistry
// ============================================================================

/// Shared, thread-safe, engine-agnostic trigger registry owning programmatic async hooks,
/// compiled declarative hook chains, limit ceilings, and execution metrics.
///
/// Programmatic hooks ([`HookRegistry::attach_fn`], [`HookRegistry::attach_handler`],
/// [`HookRegistry::attach_async_hook`]) work without any scripting dependency and interleave
/// in ascending [`HookPriority`] order with declarative hooks compiled by an optional
/// [`TriggerCompiler`] (such as `mesh_cel`) across [`HookRegistry::load_configs`] reloads.
pub struct HookRegistry {
    specs: Vec<TriggerSpec>,
    ceiling: RwLock<HookLimits>,
    compiler: RwLock<Option<Arc<dyn TriggerCompiler>>>,
    config_hooks: RwLock<HashMap<String, Vec<RegisteredHook>>>,
    programmatic: RwLock<HashMap<String, Vec<RegisteredHook>>>,
    next_order: AtomicU64,
    metrics: HookMetricsRecorder,
}

impl std::fmt::Debug for HookRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let chain_count: usize = self.config_hooks.read().values().map(Vec::len).sum();
        let hook_count: usize = self.programmatic.read().values().map(Vec::len).sum();
        f.debug_struct("HookRegistry")
            .field("specs", &self.specs.len())
            .field("config_hooks", &chain_count)
            .field("programmatic_hooks", &hook_count)
            .field("has_compiler", &self.compiler.read().is_some())
            .finish()
    }
}

impl HookRegistry {
    /// Construct a registry for the supplied static [`TriggerSpec`] descriptors.
    pub fn new(specs: &[TriggerSpec]) -> Self {
        Self {
            specs: specs.to_vec(),
            ceiling: RwLock::new(HookLimits::default()),
            compiler: RwLock::new(None),
            config_hooks: RwLock::new(HashMap::new()),
            programmatic: RwLock::new(HashMap::new()),
            next_order: AtomicU64::new(0),
            metrics: HookMetricsRecorder::default(),
        }
    }

    /// Register a declarative [`TriggerCompiler`] (builder pattern) used by
    /// [`Self::load_configs`] and [`Self::validate_configs`].
    pub fn with_trigger_compiler(self, compiler: Arc<dyn TriggerCompiler>) -> Self {
        *self.compiler.write() = Some(compiler);
        self
    }

    /// Register or replace the declarative [`TriggerCompiler`] used by
    /// [`Self::load_configs`] and [`Self::validate_configs`].
    pub fn set_trigger_compiler(&self, compiler: Arc<dyn TriggerCompiler>) {
        *self.compiler.write() = Some(compiler);
    }

    /// Attach a programmatic [`HookHandler`] to `trigger_name` at `priority` (ascending).
    ///
    /// Programmatic hooks persist across [`HookRegistry::load_configs`] reloads.
    pub fn attach_handler(
        &self,
        trigger_name: &str,
        priority: HookPriority,
        fail_closed: Option<bool>,
        handler: Arc<dyn HookHandler>,
    ) -> Result<()> {
        let spec = self
            .spec(trigger_name)
            .ok_or_else(|| anyhow!("unknown trigger `{trigger_name}`"))?;
        if handler.name().trim().is_empty() {
            bail!("programmatic hook name must not be empty");
        }
        let entry = RegisteredHook {
            priority,
            order: self.next_order.fetch_add(1, Ordering::Relaxed),
            fail_closed: fail_closed.unwrap_or(spec.fail_closed),
            handler,
        };
        let mut map = self.programmatic.write();
        let list = map.entry(trigger_name.to_owned()).or_default();
        list.push(entry);
        list.sort_by_key(|h| (h.priority, h.order));
        Ok(())
    }

    /// Attach an async Rust function or closure `Fn(HookEvent) -> Future` to `trigger_name`.
    pub fn attach_fn<F, Fut>(
        &self,
        trigger_name: &str,
        name: impl Into<String>,
        priority: HookPriority,
        func: F,
    ) -> Result<()>
    where
        F: Fn(HookEvent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::result::Result<HookResult, HookError>> + Send + 'static,
    {
        let boxed: AsyncHookClosure = Arc::new(move |event| Box::pin(func(event)));
        self.attach_handler(
            trigger_name,
            priority,
            None,
            Arc::new(FnHookHandler {
                name: name.into(),
                func: boxed,
            }),
        )
    }

    /// Attach a portable `#![no_std]` [`AsyncHook`] (CBOR interface) to `trigger_name`.
    pub fn attach_async_hook(
        &self,
        trigger_name: &str,
        priority: HookPriority,
        fail_closed: Option<bool>,
        hook: Arc<dyn AsyncHook>,
    ) -> Result<()> {
        self.attach_handler(
            trigger_name,
            priority,
            fail_closed,
            Arc::new(CborHookAdapter::new(hook)),
        )
    }

    /// Remove any programmatic hooks named `hook_name` attached to `trigger_name`.
    pub fn detach_hook(&self, trigger_name: &str, hook_name: &str) -> bool {
        let mut map = self.programmatic.write();
        let Some(list) = map.get_mut(trigger_name) else {
            return false;
        };
        let before = list.len();
        list.retain(|entry| entry.handler.name() != hook_name);
        let removed = list.len() != before;
        if list.is_empty() {
            map.remove(trigger_name);
        }
        removed
    }

    /// Remove all programmatically attached hooks across every trigger.
    pub fn clear_hooks(&self) {
        self.programmatic.write().clear();
    }

    /// Configure the hard ceiling enforced on all subsequent compiled triggers.
    pub fn with_ceiling(self, ceiling: HookLimits) -> Self {
        *self.ceiling.write() = ceiling;
        self
    }

    /// Update the registry's global resource ceiling at runtime.
    pub fn set_ceiling(&self, ceiling: HookLimits) {
        *self.ceiling.write() = ceiling;
    }

    /// Return the static [`TriggerSpec`] matching `trigger_name`, if declared.
    pub fn spec(&self, trigger_name: &str) -> Option<&TriggerSpec> {
        find_trigger(&self.specs, trigger_name)
    }

    /// Return a snapshot of hook evaluation and active-call metrics.
    pub fn metrics(&self) -> HookMetrics {
        self.metrics.snapshot()
    }

    /// Return a clonable metrics handle bound to this registry.
    pub fn metrics_recorder(&self) -> HookMetricsRecorder {
        self.metrics.clone()
    }

    fn compile_configs(
        &self,
        configs: &[TriggerConfig],
    ) -> Result<HashMap<String, Vec<RegisteredHook>>> {
        let ceiling = *self.ceiling.read();
        let compiler = self.compiler.read().clone();
        let mut next_map: HashMap<String, Vec<RegisteredHook>> = HashMap::new();

        for (idx, cfg) in configs.iter().enumerate() {
            if !cfg.enabled {
                continue;
            }
            let spec = find_trigger(&self.specs, &cfg.trigger).ok_or_else(|| {
                anyhow!(
                    "unknown trigger `{}` referenced by hook chain `{}`",
                    cfg.trigger,
                    cfg.name
                )
            })?;
            let Some(compiler) = compiler.as_ref() else {
                bail!(
                    "{}: no trigger compiler registered for trigger `{}`",
                    HookError::Unsupported,
                    cfg.name
                );
            };
            let effective_limits = cfg.limits.unwrap_or(ceiling).clamp_to(&ceiling);
            let handler = compiler.compile(spec, cfg, &effective_limits, &self.metrics)?;
            next_map
                .entry(cfg.trigger.clone())
                .or_default()
                .push(RegisteredHook {
                    priority: cfg.priority,
                    order: idx as u64,
                    fail_closed: cfg.fail_closed.unwrap_or(spec.fail_closed),
                    handler,
                });
        }

        for hooks in next_map.values_mut() {
            hooks.sort_by_key(|h| (h.priority, h.order));
        }

        Ok(next_map)
    }

    /// Validate and compile all enabled chains in `configs` without modifying live hooks.
    pub fn validate_configs(&self, configs: &[TriggerConfig]) -> Result<()> {
        self.compile_configs(configs).map(|_| ())
    }

    /// Compile and validate all enabled chains in `configs`, atomically swapping
    /// the live declarative hook table only if every chain succeeds.
    pub fn load_configs(&self, configs: &[TriggerConfig]) -> Result<()> {
        let next_map = self.compile_configs(configs)?;
        *self.config_hooks.write() = next_map;
        Ok(())
    }

    /// Return whether at least one programmatic or compiled hook is attached to `trigger_name`.
    pub fn has_hooks(&self, trigger_name: &str) -> bool {
        self.programmatic
            .read()
            .get(trigger_name)
            .is_some_and(|v| !v.is_empty())
            || self
                .config_hooks
                .read()
                .get(trigger_name)
                .is_some_and(|v| !v.is_empty())
    }

    /// Alias for [`Self::has_hooks`] retained for existing callers.
    pub fn has_triggers(&self, trigger_name: &str) -> bool {
        self.has_hooks(trigger_name)
    }

    /// Asynchronously evaluate all programmatic and compiled hooks attached to `trigger_name`
    /// in ascending priority order, returning the combined [`HookOutcome`].
    pub async fn fire(&self, trigger_name: &str, fields: &BTreeMap<String, Value>) -> HookOutcome {
        let Some(spec) = self.spec(trigger_name).cloned() else {
            return HookOutcome::continue_empty();
        };

        let prog_hooks = self
            .programmatic
            .read()
            .get(trigger_name)
            .cloned()
            .unwrap_or_default();
        let cfg_hooks = self
            .config_hooks
            .read()
            .get(trigger_name)
            .cloned()
            .unwrap_or_default();

        if prog_hooks.is_empty() && cfg_hooks.is_empty() {
            return HookOutcome::continue_empty();
        }

        let current_depth = HOOK_DEPTH.try_with(|d| *d).unwrap_or(0);
        if current_depth >= MAX_HOOK_DEPTH {
            let err = HookError::Reentrancy;
            let fail_closed = spec.fail_closed
                || prog_hooks.iter().any(|h| h.fail_closed)
                || cfg_hooks.iter().any(|h| h.fail_closed);
            let verdict = if fail_closed {
                HookVerdict::Deny {
                    code: err.to_i32(),
                    reason: Some(format!(
                        "hook re-entrancy limit reached on `{trigger_name}`"
                    )),
                }
            } else {
                HookVerdict::Continue
            };
            self.metrics.record_chain(0, true);
            self.metrics.record_evaluation(verdict.is_denied());
            return HookOutcome {
                verdict: verdict.clone(),
                mutations: BTreeMap::new(),
                outputs: Vec::new(),
                reports: vec![ChainExecutionReport {
                    name: trigger_name.to_owned(),
                    verdict,
                    output: None,
                    mutations: BTreeMap::new(),
                    nodes_remaining: 0,
                    calls_made: 0,
                    call_duration_ms: 0,
                    duration_ms: 0,
                    error: Some(err),
                }],
            };
        }

        let mut entries: Vec<DispatchEntry> =
            Vec::with_capacity(prog_hooks.len().saturating_add(cfg_hooks.len()));
        for hook in prog_hooks {
            entries.push(DispatchEntry { kind_rank: 0, hook });
        }
        for hook in cfg_hooks {
            entries.push(DispatchEntry { kind_rank: 1, hook });
        }
        entries.sort_by_key(DispatchEntry::sort_key);

        let shared_fields = Arc::new(fields.clone());
        let metrics = self.metrics.clone();
        let next_depth = current_depth + 1;

        HOOK_DEPTH
            .scope(next_depth, async move {
                let mut outcome = HookOutcome::default();

                for entry in entries {
                    let start = Instant::now();
                    let event = HookEvent::new(spec, Arc::clone(&shared_fields));
                    let report = entry
                        .hook
                        .handler
                        .execute(event, entry.hook.fail_closed)
                        .await;
                    let eval_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                    metrics.record_chain(eval_us, report.error.is_some());
                    if let Some(out) = &report.output {
                        outcome.outputs.push(out.clone());
                    }
                    outcome.mutations.extend(report.mutations.clone());
                    let verdict = report.verdict.clone();
                    outcome.reports.push(report);
                    if verdict.is_terminal() {
                        outcome.verdict = verdict;
                        metrics.record_evaluation(outcome.verdict.is_denied());
                        return outcome;
                    }
                }

                metrics.record_evaluation(outcome.verdict.is_denied());
                outcome
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fval::compat::Reader as CborReader;
    use serde_json::json;

    const GENERIC_SPECS: &[TriggerSpec] = &[
        TriggerSpec {
            name: "auth.check",
            id: Some(1),
            description: "Fail-closed generic hook trigger",
            fields: &[("user", 1), ("port", 2), ("allowed", 3)],
            fail_closed: true,
            allow_active_calls: false,
        },
        TriggerSpec {
            name: "audit.event",
            id: Some(2),
            description: "Fail-open generic hook trigger",
            fields: &[("user", 1)],
            fail_closed: false,
            allow_active_calls: false,
        },
    ];

    struct CustomAsyncHandler {
        label: String,
    }

    #[async_trait]
    impl HookHandler for CustomAsyncHandler {
        fn name(&self) -> &str {
            &self.label
        }

        async fn handle(&self, event: HookEvent) -> std::result::Result<HookResult, HookError> {
            tokio::task::yield_now().await;
            if event.str("user") == Some("blocked") {
                Ok(HookResult::deny(403, "blocked by custom handler")
                    .with_mutation("env.DENIED_BY", json!(self.label)))
            } else {
                Ok(HookResult::continue_empty()
                    .with_output(json!({ "seen_by": self.label }))
                    .with_mutation("env.CUSTOM_SEEN", json!(true)))
            }
        }
    }

    #[tokio::test]
    async fn attach_rust_async_fn_and_handler_without_cel() {
        let reg = HookRegistry::new(GENERIC_SPECS);
        assert!(!reg.has_hooks("auth.check"));

        reg.attach_handler(
            "auth.check",
            10,
            None,
            Arc::new(CustomAsyncHandler {
                label: "custom-guard".into(),
            }),
        )
        .unwrap();
        reg.attach_fn("auth.check", "fn-allow-ops", 20, |event| async move {
            tokio::task::yield_now().await;
            if event.str("user") == Some("ops") && event.i64("port") == Some(22) {
                Ok(HookResult::accept().with_mutation("env.ROLE", json!("operator")))
            } else {
                Ok(HookResult::continue_empty())
            }
        })
        .unwrap();
        assert!(reg.has_hooks("auth.check"));
        assert!(reg.has_triggers("auth.check"));

        let ops_fields = BTreeMap::from([
            ("user".into(), json!("ops")),
            ("port".into(), json!(22)),
            ("allowed".into(), json!(true)),
        ]);
        let ops_out = reg.fire("auth.check", &ops_fields).await;
        assert_eq!(ops_out.verdict, HookVerdict::Accept);
        assert_eq!(ops_out.reports.len(), 2);
        assert_eq!(ops_out.outputs, vec![json!({ "seen_by": "custom-guard" })]);
        assert_eq!(ops_out.mutations.get("env.CUSTOM_SEEN"), Some(&json!(true)));
        assert_eq!(ops_out.mutations.get("env.ROLE"), Some(&json!("operator")));

        // Earlier priority custom handler denies and short-circuits later fn hook.
        let blocked_out = reg
            .fire(
                "auth.check",
                &BTreeMap::from([("user".into(), json!("blocked"))]),
            )
            .await;
        assert!(blocked_out.is_denied());
        assert_eq!(blocked_out.deny_reason(), Some("blocked by custom handler"));
        assert_eq!(blocked_out.reports.len(), 1);

        assert!(reg.detach_hook("auth.check", "fn-allow-ops"));
        assert!(!reg.detach_hook("auth.check", "fn-allow-ops"));
        let after_detach = reg.fire("auth.check", &ops_fields).await;
        assert_eq!(after_detach.verdict, HookVerdict::Continue);
        assert_eq!(after_detach.reports.len(), 1);

        let metrics = reg.metrics();
        assert_eq!(metrics.evaluations, 3);
        assert_eq!(metrics.chain_executions, 4);
        assert_eq!(metrics.denials, 1);
    }

    #[tokio::test]
    async fn portable_cbor_async_hook_bridges_inputs_outputs_and_mutations() {
        let reg = HookRegistry::new(GENERIC_SPECS);
        let portable = Arc::new(async_hook_fn(
            "portable-cbor-hook",
            |_spec, payload_cbor| async move {
                let mut r = CborReader::new(&payload_cbor);
                assert!(matches!(r.next(), Some(Item::BeginMap | Item::BeginTagged)));
                let decoded = cel_cbor_to_json(&payload_cbor)?;
                assert_eq!(decoded.get("1").and_then(Value::as_str), Some("alice"));
                let out_cbor = json_to_cel_cbor(&json!({ "checked": true }))?;
                let val_cbor = json_to_cel_cbor(&json!("from-cbor"))?;
                Ok(HookResponse::accept()
                    .with_output_cbor(out_cbor)
                    .with_mutation_cbor("env.CBOR_TAG", val_cbor))
            },
        ));
        reg.attach_async_hook("auth.check", 5, None, portable)
            .unwrap();

        let out = reg
            .fire(
                "auth.check",
                &BTreeMap::from([("user".into(), json!("alice"))]),
            )
            .await;
        assert_eq!(out.verdict, HookVerdict::Accept);
        assert_eq!(out.outputs, vec![json!({ "checked": true })]);
        assert_eq!(out.mutations.get("env.CBOR_TAG"), Some(&json!("from-cbor")));
    }

    #[tokio::test]
    async fn fail_closed_vs_fail_open_and_reentrancy_for_rust_async_hooks() {
        let reg = Arc::new(HookRegistry::new(GENERIC_SPECS));

        reg.attach_fn("auth.check", "err-closed", 1, |_ev| async {
            Err(HookError::Invoke(-55))
        })
        .unwrap();
        reg.attach_fn("audit.event", "err-open", 1, |_ev| async {
            Err(HookError::Invoke(-56))
        })
        .unwrap();

        let closed = reg.fire("auth.check", &BTreeMap::new()).await;
        assert!(closed.is_denied());
        assert_eq!(closed.deny_code(), Some(-55));

        let open = reg.fire("audit.event", &BTreeMap::new()).await;
        assert!(!open.is_denied());
        assert_eq!(open.reports[0].error, Some(HookError::Invoke(-56)));

        // Re-entrancy protection applies to recursive Rust async hooks in all feature builds.
        reg.clear_hooks();
        let weak = Arc::downgrade(&reg);
        reg.attach_fn("auth.check", "recursive-rust", 1, move |ev| {
            let weak = weak.clone();
            async move {
                let Some(reg) = weak.upgrade() else {
                    return Err(HookError::NotFound);
                };
                let nested = reg.fire("auth.check", &ev.fields).await;
                if nested.is_denied() {
                    Err(HookError::from_i32(nested.deny_code().unwrap_or(-1)))
                } else {
                    Ok(HookResult::continue_empty())
                }
            }
        })
        .unwrap();

        let reentrant = reg.fire("auth.check", &BTreeMap::new()).await;
        assert!(reentrant.is_denied());
        assert_eq!(reentrant.deny_code(), Some(HookError::Reentrancy.to_i32()));
    }

    struct MockDenyCompiler {
        deny_user: &'static str,
    }

    impl TriggerCompiler for MockDenyCompiler {
        fn compile(
            &self,
            _spec: &TriggerSpec,
            config: &TriggerConfig,
            _limits: &HookLimits,
            _metrics: &HookMetricsRecorder,
        ) -> Result<Arc<dyn HookHandler>> {
            let deny_user = self.deny_user;
            let name = config.name.clone();
            let rules = config.rules.clone();
            Ok(Arc::new(FnHookHandler {
                name: name.clone(),
                func: Arc::new(move |event| {
                    let rule_str = rules
                        .first()
                        .and_then(|r| r.as_spec().when)
                        .unwrap_or_default();
                    Box::pin(async move {
                        if event.str("user") == Some(deny_user) && rule_str.contains(deny_user) {
                            Ok(HookResult::deny(403, format!("mock denied {deny_user}")))
                        } else {
                            Ok(HookResult::continue_empty())
                        }
                    })
                }),
            }))
        }
    }

    #[tokio::test]
    async fn custom_trigger_compiler_interleaves_with_rust_hooks_and_survives_reload() {
        let reg = HookRegistry::new(GENERIC_SPECS);

        // Empty configs succeed without a compiler; non-empty configs fail with Unsupported.
        reg.load_configs(&[]).unwrap();
        let no_compiler = reg
            .load_configs(&[TriggerConfig {
                name: "needs-compiler".into(),
                trigger: "auth.check".into(),
                rules: vec![TriggerRuleConfig::Simple("true".into())],
                ..TriggerConfig::default()
            }])
            .unwrap_err()
            .to_string();
        assert!(no_compiler.contains("unsupported hook operation"));

        reg.set_trigger_compiler(Arc::new(MockDenyCompiler { deny_user: "guest" }));
        reg.attach_fn("auth.check", "early-mutator", 5, |_ev| async {
            Ok(HookResult::continue_empty().with_mutation("env.EARLY", json!("1")))
        })
        .unwrap();
        reg.attach_fn("auth.check", "late-accept", 20, |_ev| async {
            Ok(HookResult::accept().with_mutation("env.LATE", json!("1")))
        })
        .unwrap();

        reg.load_configs(&[TriggerConfig {
            name: "mock-deny-guest".into(),
            trigger: "auth.check".into(),
            priority: 10,
            rules: vec![TriggerRuleConfig::Simple("guest".into())],
            ..TriggerConfig::default()
        }])
        .unwrap();

        // Guest: priority 5 Rust hook mutates -> priority 10 compiled hook denies -> skips priority 20.
        let guest = reg
            .fire(
                "auth.check",
                &BTreeMap::from([("user".into(), json!("guest"))]),
            )
            .await;
        assert_eq!(guest.deny_reason(), Some("mock denied guest"));
        assert_eq!(guest.mutations.get("env.EARLY"), Some(&json!("1")));
        assert!(!guest.mutations.contains_key("env.LATE"));
        assert_eq!(guest.reports.len(), 2);

        // Swapping compiler and reloading keeps programmatic Rust hooks intact.
        reg.set_trigger_compiler(Arc::new(MockDenyCompiler { deny_user: "bob" }));
        reg.load_configs(&[TriggerConfig {
            name: "mock-deny-bob".into(),
            trigger: "auth.check".into(),
            priority: 10,
            rules: vec![TriggerRuleConfig::Simple("bob".into())],
            ..TriggerConfig::default()
        }])
        .unwrap();

        let guest_after_reload = reg
            .fire(
                "auth.check",
                &BTreeMap::from([("user".into(), json!("guest"))]),
            )
            .await;
        assert_eq!(guest_after_reload.verdict, HookVerdict::Accept);
        assert_eq!(
            guest_after_reload.mutations.get("env.EARLY"),
            Some(&json!("1"))
        );
        assert_eq!(
            guest_after_reload.mutations.get("env.LATE"),
            Some(&json!("1"))
        );
        assert_eq!(guest_after_reload.reports.len(), 3);
    }
}
