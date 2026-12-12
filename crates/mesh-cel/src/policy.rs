//! Synchronous, allocation-bounded pure CEL policy evaluator.
//!
//! Uses only `micro-cel`'s minimal `translate` feature (`translate`, `check_policy`,
//! `eval_policy` with `NoInvoke`), rejecting every external `call(...)` opcode at
//! compile time even in dead branches and requiring boolean outputs at runtime.

use std::collections::BTreeMap;
use std::prelude::v1::*;
use std::sync::Arc;
use std::time::Instant;
use std::{format, vec};

use micro_cel::host::translate::{Schema, translate};
use micro_cel::{Limits, check_policy, eval_policy, eval_policy_indexed_wire};
use fval::wire_index::{IndexedWire, WireIndexOptions, build_index};
use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use mesh::hooks::{
    ChainExecutionReport, HookError, HookEvent, HookHandler, HookLimits, HookMetricsRecorder,
    HookPolicy, HookResult, HookVerdict, RuleVerdict, TriggerCompiler, TriggerConfig, TriggerSpec,
    encode_trigger_context, hook_error_report, json_to_cel_cbor,
};
use serde_json::Value;

use crate::code_to_hook_error;

#[derive(Clone, Debug)]
struct CompiledPolicyRule {
    ast: Option<Vec<u8>>,
    nodes: u32,
    explicit_verdict: Option<RuleVerdict>,
    code: Option<i32>,
    reason: Option<String>,
    mutations: BTreeMap<String, Value>,
}

/// Compiled pure-policy CEL hook implementing [`HookHandler`].
#[derive(Clone, Debug)]
pub struct CompiledPolicyHook {
    /// Configured trigger chain name.
    pub name: String,
    /// Clamped structural execution limits.
    pub limits: HookLimits,
    /// Effective fail-closed behavior (`config.fail_closed.unwrap_or(spec.fail_closed)`).
    pub fail_closed: bool,
    policy: HookPolicy,
    rules: Vec<CompiledPolicyRule>,
}

impl CompiledPolicyHook {
    /// Synchronously evaluate this policy hook against `spec` and `fields`.
    pub fn evaluate(
        &self,
        spec: &TriggerSpec,
        fields: &BTreeMap<String, Value>,
    ) -> ChainExecutionReport {
        self.evaluate_with_fail_closed(spec, fields, self.fail_closed)
    }

    fn evaluate_with_fail_closed(
        &self,
        spec: &TriggerSpec,
        fields: &BTreeMap<String, Value>,
        fail_closed: bool,
    ) -> ChainExecutionReport {
        let start = Instant::now();

        if self.rules.is_empty() {
            let verdict = match self.policy {
                HookPolicy::Deny => HookVerdict::Deny {
                    code: 403,
                    reason: Some(format!("denied by empty allowlist trigger `{}`", self.name)),
                },
                HookPolicy::Continue | HookPolicy::Accept => HookVerdict::Continue,
            };
            return ChainExecutionReport {
                name: self.name.clone(),
                verdict,
                output: None,
                mutations: BTreeMap::new(),
                nodes_remaining: self.limits.max_nodes,
                calls_made: 0,
                call_duration_ms: 0,
                duration_ms: start.elapsed().as_millis() as u64,
                error: None,
            };
        }

        let context_bytes = match encode_trigger_context(spec, fields) {
            Ok(bytes) => bytes,
            Err(err) => {
                return hook_error_report(
                    &self.name,
                    fail_closed,
                    err,
                    self.limits.max_nodes,
                    0,
                    0,
                    start.elapsed().as_millis() as u64,
                );
            }
        };

        if context_bytes.len() > self.limits.max_context_bytes {
            return hook_error_report(
                &self.name,
                fail_closed,
                HookError::Size,
                self.limits.max_nodes,
                0,
                0,
                start.elapsed().as_millis() as u64,
            );
        }

        let scratch_len = self
            .limits
            .max_value_bytes
            .saturating_mul(2)
            .clamp(4096, 64 * 1024);
        let mut scratch = vec![0u8; scratch_len];
        let ast_limits = Limits {
            max_depth: self.limits.max_depth,
            max_nodes: self.limits.max_nodes,
        };
        let indexed_ctx = build_index(&context_bytes, WireIndexOptions::default()).ok();

        let mut nodes_remaining = self.limits.max_nodes;
        let mut mutations = BTreeMap::new();
        let mut last_output = None;
        let mut final_verdict = HookVerdict::Continue;
        let mut returned = false;

        for rule in &self.rules {
            let matched = if let Some(ast) = &rule.ast {
                let eval_res = match indexed_ctx.as_deref().and_then(|idx| {
                    IndexedWire::from_bytes(&context_bytes, idx).ok()
                }) {
                    Some(iw) => eval_policy_indexed_wire(ast, &iw, &mut scratch, ast_limits),
                    None => eval_policy(ast, &context_bytes, &mut scratch, ast_limits),
                };
                match eval_res {
                    Ok(b) => {
                        nodes_remaining = nodes_remaining.saturating_sub(rule.nodes);
                        b
                    }
                    Err(code) => {
                        return hook_error_report(
                            &self.name,
                            fail_closed,
                            code_to_hook_error(code),
                            nodes_remaining,
                            0,
                            0,
                            start.elapsed().as_millis() as u64,
                        );
                    }
                }
            } else {
                true
            };

            last_output = Some(Value::Bool(matched));

            if let Some(explicit) = rule.explicit_verdict {
                if !matched {
                    continue;
                }
                mutations.extend(rule.mutations.clone());
                match explicit {
                    RuleVerdict::Continue => {}
                    RuleVerdict::Return => {
                        returned = true;
                        break;
                    }
                    RuleVerdict::Accept => {
                        final_verdict = HookVerdict::Accept;
                        break;
                    }
                    RuleVerdict::Deny => {
                        final_verdict = HookVerdict::Deny {
                            code: rule.code.unwrap_or(403),
                            reason: rule.reason.clone(),
                        };
                        break;
                    }
                }
            } else {
                match (self.policy, matched) {
                    (HookPolicy::Continue, true) | (HookPolicy::Accept, true) => {
                        mutations.extend(rule.mutations.clone());
                    }
                    (HookPolicy::Continue, false) | (HookPolicy::Deny, false) => {}
                    (HookPolicy::Accept, false) => {
                        mutations.extend(rule.mutations.clone());
                        final_verdict = HookVerdict::Deny {
                            code: rule.code.unwrap_or(403),
                            reason: rule.reason.clone(),
                        };
                        break;
                    }
                    (HookPolicy::Deny, true) => {
                        mutations.extend(rule.mutations.clone());
                        final_verdict = HookVerdict::Accept;
                        break;
                    }
                }
            }
        }

        if !returned && self.policy == HookPolicy::Deny && final_verdict == HookVerdict::Continue {
            final_verdict = HookVerdict::Deny {
                code: 403,
                reason: Some(format!(
                    "denied by default policy on trigger `{}`",
                    self.name
                )),
            };
        }

        ChainExecutionReport {
            name: self.name.clone(),
            verdict: final_verdict,
            output: last_output,
            mutations,
            nodes_remaining,
            calls_made: 0,
            call_duration_ms: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            error: None,
        }
    }
}

#[async_trait]
impl HookHandler for CompiledPolicyHook {
    fn name(&self) -> &str {
        &self.name
    }

    async fn handle(&self, event: HookEvent) -> std::result::Result<HookResult, HookError> {
        let report = self.evaluate_with_fail_closed(&event.spec, &event.fields, self.fail_closed);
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
        self.evaluate_with_fail_closed(&event.spec, &event.fields, fail_closed)
    }
}

/// Pure, synchronous [`micro_cel::eval_policy`] compiler and evaluator for default admission hooks.
#[derive(Clone, Copy, Default)]
pub struct PolicyHookEvaluator;

/// Pluggable [`TriggerCompiler`] registering [`PolicyHookEvaluator`] on a [`mesh::hooks::HookRegistry`].
#[derive(Clone, Copy, Default)]
pub struct PolicyCelCompiler;

impl TriggerCompiler for PolicyCelCompiler {
    fn compile(
        &self,
        spec: &TriggerSpec,
        config: &TriggerConfig,
        limits: &HookLimits,
        _metrics: &HookMetricsRecorder,
    ) -> Result<Arc<dyn HookHandler>> {
        PolicyHookEvaluator::compile(spec, config, limits)
            .map(|compiled| Arc::new(compiled) as Arc<dyn HookHandler>)
    }
}

impl PolicyHookEvaluator {
    /// Compile and statically validate one policy trigger chain.
    ///
    /// Rejects active `call(...)` operations in every branch via [`check_policy`] and
    /// enforces `max_rules`, `max_input_bytes`, `max_depth`, and `max_nodes`.
    pub fn compile(
        spec: &TriggerSpec,
        config: &TriggerConfig,
        limits: &HookLimits,
    ) -> Result<CompiledPolicyHook> {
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

        let schema = Schema(
            spec.fields
                .iter()
                .map(|(name, tag)| ((*name).to_owned(), *tag))
                .collect(),
        );
        let ast_limits = Limits {
            max_depth: limits.max_depth,
            max_nodes: limits.max_nodes,
        };

        let mut compiled_rules = Vec::with_capacity(config.rules.len());
        let mut encoded_bytes = 0usize;
        let mut total_nodes = 0u32;

        for (idx, rule_cfg) in config.rules.iter().enumerate() {
            let rule = rule_cfg.as_spec();
            for v in rule.mutations.values() {
                json_to_cel_cbor(v).map_err(|err| {
                    anyhow!(
                        "trigger `{}` rule {idx}: invalid static mutation value: {err}",
                        config.name
                    )
                })?;
            }

            if rule.when.is_none() && rule.verdict.is_none() && rule.mutations.is_empty() {
                bail!(
                    "trigger `{}` rule {idx}: rule must specify at least one of `when`, `verdict`, or `set`/`mutations`",
                    config.name
                );
            }

            let (ast, nodes) = if let Some(src) = &rule.when {
                if src.len() > limits.max_input_bytes {
                    return Err(anyhow!(
                        "{}: trigger `{}` rule {idx} expression exceeds max_input_bytes={}",
                        HookError::Size,
                        config.name,
                        limits.max_input_bytes
                    ));
                }
                let encoded = translate(src, &schema).map_err(|err| {
                    anyhow!(
                        "hook compile error (trigger `{}` rule {idx}): {err}",
                        config.name
                    )
                })?;
                if encoded.len() > limits.max_input_bytes {
                    return Err(anyhow!("{}", HookError::Size));
                }
                let info = check_policy(&encoded, &ast_limits)
                    .map_err(|code| anyhow!("{}", code_to_hook_error(code)))?;
                encoded_bytes = encoded_bytes.saturating_add(encoded.len());
                if encoded_bytes > limits.max_input_bytes {
                    return Err(anyhow!("{}", HookError::Size));
                }
                total_nodes = total_nodes.saturating_add(info.nodes);
                if total_nodes > limits.max_nodes {
                    return Err(anyhow!("{}", HookError::Nodes));
                }
                (Some(encoded), info.nodes)
            } else {
                (None, 0)
            };

            compiled_rules.push(CompiledPolicyRule {
                ast,
                nodes,
                explicit_verdict: rule.verdict,
                code: rule.code,
                reason: rule.reason,
                mutations: rule.mutations,
            });
        }

        Ok(CompiledPolicyHook {
            name: config.name.clone(),
            limits: *limits,
            fail_closed: config.fail_closed.unwrap_or(spec.fail_closed),
            policy: config.policy,
            rules: compiled_rules,
        })
    }

    /// Synchronously evaluate a compiled pure-policy trigger against `fields`.
    pub fn evaluate(
        compiled: &CompiledPolicyHook,
        spec: &TriggerSpec,
        fields: &BTreeMap<String, Value>,
    ) -> ChainExecutionReport {
        compiled.evaluate(spec, fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::register_policy_cel;
    use mesh::hooks::{HookRegistry, TriggerListConfig, TriggerRuleConfig, TriggerRuleSpec};
    use serde_json::{Number, json};

    const POLICY_SPECS: &[TriggerSpec] = &[
        TriggerSpec {
            name: "auth.check",
            id: Some(1),
            description: "Pure fail-closed auth policy",
            fields: &[("user", 1), ("role", 2), ("port", 3), ("meta", 4)],
            fail_closed: true,
            allow_active_calls: false,
        },
        TriggerSpec {
            name: "audit.open",
            id: Some(2),
            description: "Pure fail-open policy",
            fields: &[("user", 1)],
            fail_closed: false,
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

    fn eval_chain(
        spec: &TriggerSpec,
        cfg: &TriggerConfig,
        fields: &BTreeMap<String, Value>,
        limits: &HookLimits,
    ) -> ChainExecutionReport {
        let compiled = PolicyHookEvaluator::compile(spec, cfg, limits).unwrap();
        PolicyHookEvaluator::evaluate(&compiled, spec, fields)
    }

    #[test]
    fn pure_policy_verdicts_continue_return_accept_deny_and_mutations() {
        let spec = &POLICY_SPECS[0];
        let limits = HookLimits::default();

        // Explicit Continue mutates and keeps evaluating later rules in the same chain.
        let cfg = TriggerConfig {
            name: "continue_and_deny".into(),
            trigger: "auth.check".into(),
            policy: HookPolicy::Deny,
            rules: vec![
                TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    name: Some("tag_user".into()),
                    when: Some("user == \"alice\"".into()),
                    verdict: Some(RuleVerdict::Continue),
                    mutations: BTreeMap::from([("env.TAG".into(), Value::String("alice".into()))]),
                    ..TriggerRuleSpec::default()
                }),
                TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    name: Some("return_special_port".into()),
                    when: Some("port == 8080".into()),
                    verdict: Some(RuleVerdict::Return),
                    ..TriggerRuleSpec::default()
                }),
                TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    name: Some("allow_admin".into()),
                    when: Some("role == \"admin\"".into()),
                    verdict: Some(RuleVerdict::Accept),
                    ..TriggerRuleSpec::default()
                }),
            ],
            ..TriggerConfig::default()
        };

        // Matches rule 0 (Continue + mutation) and rule 2 (Accept).
        let accepted = eval_chain(spec, &cfg, &fields_auth("alice", "admin", 22), &limits);
        assert_eq!(accepted.verdict, HookVerdict::Accept);
        assert_eq!(
            accepted.mutations.get("env.TAG"),
            Some(&Value::String("alice".into()))
        );

        // Matches rule 0 (Continue + mutation) and rule 1 (Return): returns Continue so later
        // chains can decide instead of triggering this chain's HookPolicy::Deny default-deny.
        let returned = eval_chain(spec, &cfg, &fields_auth("alice", "guest", 8080), &limits);
        assert_eq!(returned.verdict, HookVerdict::Continue);
        assert_eq!(
            returned.mutations.get("env.TAG"),
            Some(&Value::String("alice".into()))
        );

        // Matches rule 0 only -> reaches end of chain -> HookPolicy::Deny applies.
        let denied = eval_chain(spec, &cfg, &fields_auth("alice", "guest", 22), &limits);
        assert!(denied.verdict.is_denied());
    }

    #[test]
    fn static_validation_rejects_active_calls_even_in_dead_branches() {
        let spec = &POLICY_SPECS[0];
        let limits = HookLimits::default();

        for expr in [
            "call(1, 2, {})",
            "false && call(1, 2, {})",
            "true ? true : call(1, 2, {})",
            "mesh_init.status({}).total >= 0",
            "log(\"hi\")",
        ] {
            let cfg = TriggerConfig {
                name: "bad_call".into(),
                trigger: "auth.check".into(),
                rules: vec![TriggerRuleConfig::Simple(expr.into())],
                ..TriggerConfig::default()
            };
            let err = PolicyHookEvaluator::compile(spec, &cfg, &limits)
                .unwrap_err()
                .to_string();
            assert!(
                !err.is_empty(),
                "expected active call rejection for `{expr}`"
            );
        }
    }

    #[test]
    fn non_boolean_outputs_fail_closed_with_hook_error_type() {
        let limits = HookLimits::default();
        for bad_expr in ["null", "42", "\"text\"", "{\"k\": 1}"] {
            let closed_cfg = TriggerConfig {
                name: "non_bool".into(),
                trigger: "auth.check".into(),
                rules: vec![TriggerRuleConfig::Simple(bad_expr.into())],
                ..TriggerConfig::default()
            };
            let report = eval_chain(
                &POLICY_SPECS[0],
                &closed_cfg,
                &fields_auth("alice", "user", 22),
                &limits,
            );
            assert_eq!(report.error, Some(HookError::Type), "expr: {bad_expr}");
            assert!(report.verdict.is_denied(), "expr: {bad_expr}");

            let open_cfg = TriggerConfig {
                name: "non_bool_open".into(),
                trigger: "audit.open".into(),
                rules: vec![TriggerRuleConfig::Simple(bad_expr.into())],
                ..TriggerConfig::default()
            };
            let open_report = eval_chain(
                &POLICY_SPECS[1],
                &open_cfg,
                &fields_auth("alice", "user", 22),
                &limits,
            );
            assert_eq!(open_report.error, Some(HookError::Type));
            assert_eq!(open_report.verdict, HookVerdict::Continue);
        }
    }

    #[test]
    fn compile_and_runtime_enforce_limits() {
        let spec = &POLICY_SPECS[0];

        let err_rules = PolicyHookEvaluator::compile(
            spec,
            &TriggerConfig {
                name: "too_many_rules".into(),
                trigger: "auth.check".into(),
                rules: vec![
                    TriggerRuleConfig::Simple("true".into()),
                    TriggerRuleConfig::Simple("true".into()),
                ],
                ..TriggerConfig::default()
            },
            &HookLimits {
                max_rules: 1,
                ..HookLimits::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err_rules.contains("max_rules"));

        let err_nodes = PolicyHookEvaluator::compile(
            spec,
            &TriggerConfig {
                name: "too_many_nodes".into(),
                trigger: "auth.check".into(),
                rules: vec![TriggerRuleConfig::Simple(
                    "(1 + 2 + 3 + 4 + 5) == 15".into(),
                )],
                ..TriggerConfig::default()
            },
            &HookLimits {
                max_nodes: 3,
                ..HookLimits::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err_nodes.contains("node"), "unexpected err: {err_nodes}");

        let compiled = PolicyHookEvaluator::compile(
            spec,
            &TriggerConfig {
                name: "small_ctx".into(),
                trigger: "auth.check".into(),
                rules: vec![TriggerRuleConfig::Simple("user == \"alice\"".into())],
                ..TriggerConfig::default()
            },
            &HookLimits {
                max_context_bytes: 8,
                ..HookLimits::default()
            },
        )
        .unwrap();
        let report = PolicyHookEvaluator::evaluate(
            &compiled,
            spec,
            &fields_auth("alice_with_long_name", "guest", 22),
        );
        assert_eq!(report.error, Some(HookError::Size));
        assert!(report.verdict.is_denied());
    }

    #[test]
    fn aliases_priority_order_and_return_across_chains() {
        let toml_src = r#"
[[triggers]]
name = "low_prio_accept"
on = "auth.check"
priority = 20
default = "allow"
rules = [
  { if = 'user == "alice"', action = "allow", set = { "env.LATE" = "1" } },
]

[[triggers]]
name = "high_prio_return"
hook = "auth.check"
priority = 10
default = "deny"
rules = [
  { expr = 'port == 8080', action = "return", set = { "env.EARLY" = "1" } },
  { expr = 'port == 22', action = "deny", code = 403, reason = "ssh blocked" },
]
"#;
        let parsed: TriggerListConfig = toml::from_str(toml_src).unwrap();
        assert_eq!(parsed.triggers[0].policy, HookPolicy::Accept);
        assert_eq!(parsed.triggers[1].policy, HookPolicy::Deny);

        let reg = HookRegistry::new(POLICY_SPECS);
        register_policy_cel(&reg);
        reg.load_configs(&parsed.triggers).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        // port=22 hits high_prio_return first and short-circuits before low_prio_accept.
        let denied = rt.block_on(reg.fire("auth.check", &fields_auth("alice", "user", 22)));
        assert_eq!(denied.deny_reason(), Some("ssh blocked"));
        assert!(!denied.mutations.contains_key("env.LATE"));

        // port=8080 returns Continue from high_prio_return, preserving mutation and
        // falling through to low_prio_accept which emits Accept.
        let allowed = rt.block_on(reg.fire("auth.check", &fields_auth("alice", "user", 8080)));
        assert_eq!(allowed.verdict, HookVerdict::Accept);
        assert_eq!(
            allowed.mutations.get("env.EARLY"),
            Some(&Value::String("1".into()))
        );
        assert_eq!(
            allowed.mutations.get("env.LATE"),
            Some(&Value::String("1".into()))
        );
    }

    #[tokio::test]
    async fn rust_async_hooks_interleave_with_policy_cel_and_survive_reload() {
        let reg = HookRegistry::new(POLICY_SPECS);
        register_policy_cel(&reg);

        reg.attach_fn("auth.check", "early-mutator", 5, |_ev| async {
            Ok(HookResult::continue_empty().with_mutation("env.EARLY", json!("1")))
        })
        .unwrap();
        reg.attach_fn("auth.check", "late-accept", 20, |_ev| async {
            Ok(HookResult::accept().with_mutation("env.LATE", json!("1")))
        })
        .unwrap();

        reg.load_configs(&[TriggerConfig {
            name: "cel-deny-guest".into(),
            trigger: "auth.check".into(),
            priority: 10,
            rules: vec![TriggerRuleConfig::Detailed(TriggerRuleSpec {
                when: Some("user == \"guest\"".into()),
                verdict: Some(RuleVerdict::Deny),
                code: Some(403),
                reason: Some("cel denied guest".into()),
                ..TriggerRuleSpec::default()
            })],
            ..TriggerConfig::default()
        }])
        .unwrap();

        let guest = reg
            .fire("auth.check", &fields_auth("guest", "user", 22))
            .await;
        assert_eq!(guest.deny_reason(), Some("cel denied guest"));
        assert_eq!(guest.mutations.get("env.EARLY"), Some(&json!("1")));
        assert!(!guest.mutations.contains_key("env.LATE"));

        reg.load_configs(&[TriggerConfig {
            name: "cel-deny-bob".into(),
            trigger: "auth.check".into(),
            priority: 10,
            rules: vec![TriggerRuleConfig::Detailed(TriggerRuleSpec {
                when: Some("user == \"bob\"".into()),
                verdict: Some(RuleVerdict::Deny),
                code: Some(403),
                reason: Some("cel denied bob".into()),
                ..TriggerRuleSpec::default()
            })],
            ..TriggerConfig::default()
        }])
        .unwrap();

        let guest_after_reload = reg
            .fire("auth.check", &fields_auth("guest", "user", 22))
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
    }

    #[cfg(not(feature = "advanced"))]
    #[test]
    fn default_policy_schema_rejects_mode_assign_and_after_ms() {
        for bad_toml in [
            r#"
[[triggers]]
name = "with_mode"
trigger = "auth.check"
mode = "parallel"
rules = ["true"]
"#,
            r#"
[[triggers]]
name = "with_assign"
trigger = "auth.check"
rules = [{ assign = "x", when = "true" }]
"#,
            r#"
[[triggers]]
name = "with_delay"
trigger = "auth.check"
rules = [{ when = "true", after_ms = 50 }]
"#,
        ] {
            let parsed: std::result::Result<TriggerListConfig, _> = toml::from_str(bad_toml);
            assert!(
                parsed.is_err(),
                "expected unknown field error for:\n{bad_toml}"
            );
        }
    }
}
