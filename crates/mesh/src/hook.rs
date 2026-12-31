//! Hook and trigger contract types shared by `mesh` and `mesh-cel`.
//!
//! Hook evaluation defaults to asynchronous (`AsyncHook`) so policy chains can invoke
//! remote components or yield across executors without blocking host dispatch loops.

use std::{fmt, future::Future, pin::Pin};

/// Execution priority for a hook chain (ascending order; lower values run first).
pub type HookPriority = i32;

/// Default disposition contract when a trigger chain finishes with boolean or neutral results.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookPolicy {
    /// Evaluate expressions/programs for side outputs/mutations and continue by default.
    #[default]
    Continue,
    /// Permit by default (denylist style): evaluating to `false` produces [`HookVerdict::Deny`].
    #[serde(alias = "allow")]
    Accept,
    /// Deny by default (allowlist style): requires an explicit `true` or `accept` verdict.
    Deny,
}

/// Passive compile-time declaration of a hook trigger point stored in `.rodata`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TriggerSpec {
    /// Trigger name (for example `"service.pre_start"` or `"ssh.auth"`).
    pub name: &'static str,
    /// Optional compact numeric trigger ID for embedded/wire dispatch.
    pub id: Option<u32>,
    /// Human-readable description of when the trigger fires.
    pub description: &'static str,
    /// Top-level context variable schema `(field_name, wire_tag)` exposed to hook handlers.
    pub fields: &'static [(&'static str, u64)],
    /// Whether runtime or resource errors deny/abort the guarded operation.
    pub fail_closed: bool,
    /// Whether active external calls are permitted inside script-based handlers at this hook point.
    pub allow_active_calls: bool,
}

/// Look up a [`TriggerSpec`] by name in a passive static slice without allocating.
pub fn find_trigger<'a>(specs: &'a [TriggerSpec], name: &str) -> Option<&'a TriggerSpec> {
    specs.iter().find(|spec| spec.name == name)
}

/// Structural resource-limit contract for hook compilation and evaluation so untrusted
/// policies cannot exhaust stack, memory, or execution budgets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct HookLimits {
    /// Maximum encoded handler/program input size in bytes.
    pub max_input_bytes: usize,
    /// Maximum expression/value nesting depth and continuation frame depth.
    pub max_depth: u32,
    /// Maximum expression node visits per hook evaluation.
    pub max_nodes: u32,
    /// Maximum simultaneously pending async calls.
    pub max_pending: usize,
    /// Maximum timeout for a single external call in milliseconds.
    pub call_timeout_ms: u64,
    /// Maximum encoded trigger context size in bytes.
    pub max_context_bytes: usize,
    /// Maximum encoded size of any single value in bytes.
    pub max_value_bytes: usize,
    /// Maximum handler lists in a single program.
    pub max_lists: usize,
    /// Maximum total rules in a single chain.
    pub max_rules: usize,
}

impl Default for HookLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 16_384,
            max_depth: 16,
            max_nodes: 512,
            max_pending: 4,
            call_timeout_ms: 250,
            max_context_bytes: 4_096,
            max_value_bytes: 4_096,
            max_lists: 16,
            max_rules: 64,
        }
    }
}

impl HookLimits {
    /// Tighter resource limits suited for constrained embedded and GPU policy targets.
    pub const fn embedded() -> Self {
        Self {
            max_input_bytes: 4_096,
            max_depth: 8,
            max_nodes: 256,
            max_pending: 2,
            call_timeout_ms: 50,
            max_context_bytes: 1_536,
            max_value_bytes: 256,
            max_lists: 4,
            max_rules: 32,
        }
    }

    /// Clamp `self` so no bound exceeds `ceiling`, replacing `0` fields with `ceiling`
    /// so user configs cannot bypass limits by passing zero.
    pub fn clamp_to(&self, ceiling: &Self) -> Self {
        let clamp_usize = |v: usize, max: usize| if v == 0 { max } else { v.min(max) };
        let clamp_u32 = |v: u32, max: u32| if v == 0 { max } else { v.min(max) };
        let clamp_u64 = |v: u64, max: u64| if v == 0 { max } else { v.min(max) };

        Self {
            max_input_bytes: clamp_usize(self.max_input_bytes, ceiling.max_input_bytes),
            max_depth: clamp_u32(self.max_depth, ceiling.max_depth),
            max_nodes: clamp_u32(self.max_nodes, ceiling.max_nodes),
            max_pending: clamp_usize(self.max_pending, ceiling.max_pending),
            call_timeout_ms: clamp_u64(self.call_timeout_ms, ceiling.call_timeout_ms),
            max_context_bytes: clamp_usize(self.max_context_bytes, ceiling.max_context_bytes),
            max_value_bytes: clamp_usize(self.max_value_bytes, ceiling.max_value_bytes),
            max_lists: clamp_usize(self.max_lists, ceiling.max_lists),
            max_rules: clamp_usize(self.max_rules, ceiling.max_rules),
        }
    }
}

/// Errors produced by hook registration, validation, and async execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookError {
    /// Unsupported hook feature or operation.
    Unsupported,
    /// Expression, continuation, or value nesting exceeds its depth limit.
    Depth,
    /// Evaluation node budget exhausted.
    Nodes,
    /// Input, output, or storage bound exceeded.
    Size,
    /// Invalid wire payload, hook definition, or configuration.
    Malformed,
    /// Operand or field types do not match expectations.
    Type,
    /// Requested field, index, trigger, or target does not exist.
    NotFound,
    /// Arithmetic overflow or division by zero.
    Arith,
    /// Re-entrant trigger firing exceeded nesting limit.
    Reentrancy,
    /// Trigger does not permit active external calls.
    ActiveCallDisallowed,
    /// Failure reported by an invoked hook handler or external method.
    Invoke(i32),
}

impl HookError {
    /// Encode as a compact component status integer matching `micro-cel` (`Code`) codes.
    pub const fn to_i32(self) -> i32 {
        match self {
            Self::Unsupported => -1001,
            Self::Depth => -1002,
            Self::Nodes => -1003,
            Self::Malformed => -1004,
            Self::Type => -1005,
            Self::NotFound => -1006,
            Self::Arith => -1007,
            Self::Size => -1008,
            Self::Reentrancy => -1013,
            Self::ActiveCallDisallowed => -1014,
            Self::Invoke(rc) => rc,
        }
    }

    /// Decode an integer error code back into [`HookError`].
    pub const fn from_i32(n: i32) -> Self {
        match n {
            -1001 => Self::Unsupported,
            -1002 => Self::Depth,
            -1003 => Self::Nodes,
            -1004 => Self::Malformed,
            -1005 => Self::Type,
            -1006 => Self::NotFound,
            -1007 => Self::Arith,
            -1008 => Self::Size,
            -1013 => Self::Reentrancy,
            -1014 => Self::ActiveCallDisallowed,
            n => Self::Invoke(n),
        }
    }
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("unsupported hook operation"),
            Self::Depth => f.write_str("hook depth limit exceeded"),
            Self::Nodes => f.write_str("hook node budget exceeded"),
            Self::Size => f.write_str("hook size limit exceeded"),
            Self::Malformed => f.write_str("malformed hook expression or data"),
            Self::Type => f.write_str("hook type mismatch"),
            Self::NotFound => f.write_str("hook field or target not found"),
            Self::Arith => f.write_str("hook arithmetic error"),
            Self::Reentrancy => f.write_str("hook re-entrancy depth limit exceeded"),
            Self::ActiveCallDisallowed => f.write_str("active calls are disabled for this trigger"),
            Self::Invoke(code) => write!(f, "hook active call failed with code {code}"),
        }
    }
}

impl std::error::Error for HookError {}

/// Disposition returned by a hook chain or merged across trigger points.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum HookVerdict {
    /// Proceed to the next chain/rule or accept if no terminal verdict follows.
    #[default]
    Continue,
    /// Explicitly accept and short-circuit remaining chains.
    Accept,
    /// Reject the guarded operation with an error code and optional reason.
    Deny {
        /// Numeric denial/HTTP/errno status code.
        code: i32,
        /// Optional human-readable denial reason.
        reason: Option<String>,
    },
}

impl HookVerdict {
    /// Return whether this verdict rejects the operation.
    #[inline]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }

    /// Return whether this verdict terminates sequential chain evaluation.
    #[inline]
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Accept | Self::Deny { .. })
    }

    /// Return the denial reason if this is [`HookVerdict::Deny`].
    pub fn deny_reason(&self) -> Option<&str> {
        match self {
            Self::Deny { reason, .. } => reason.as_deref(),
            _ => None,
        }
    }

    /// Return the denial code if this is [`HookVerdict::Deny`].
    pub const fn deny_code(&self) -> Option<i32> {
        match self {
            Self::Deny { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Commutative and associative lattice merge for combining parallel trigger outcomes
    /// deterministically regardless of async completion order (`Deny` > `Accept` > `Continue`,
    /// breaking `Deny` ties by `(code, reason)`).
    pub fn combine(self, other: Self) -> Self {
        match (self, other) {
            (
                Self::Deny {
                    code: c1,
                    reason: r1,
                },
                Self::Deny {
                    code: c2,
                    reason: r2,
                },
            ) => {
                if (c1, r1.as_deref()) <= (c2, r2.as_deref()) {
                    Self::Deny {
                        code: c1,
                        reason: r1,
                    }
                } else {
                    Self::Deny {
                        code: c2,
                        reason: r2,
                    }
                }
            }
            (d @ Self::Deny { .. }, _) | (_, d @ Self::Deny { .. }) => d,
            (Self::Accept, _) | (_, Self::Accept) => Self::Accept,
            (Self::Continue, Self::Continue) => Self::Continue,
        }
    }
}

/// Wire-neutral outcome returned by an [`AsyncHook`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HookResponse {
    /// Disposition produced by the hook handler.
    pub verdict: HookVerdict,
    /// Optional `fval::wire`-encoded primary output value emitted by the hook.
    pub output: Option<Vec<u8>>,
    /// Side mutations expressed as `(key, wire_value)` pairs.
    pub mutations: Vec<(String, Vec<u8>)>,
}

impl HookResponse {
    /// Return a neutral [`HookVerdict::Continue`] response with no output or mutations.
    pub fn continue_empty() -> Self {
        Self::default()
    }

    /// Return an explicit [`HookVerdict::Accept`] response with no output or mutations.
    pub fn accept() -> Self {
        Self {
            verdict: HookVerdict::Accept,
            ..Self::default()
        }
    }

    /// Return a [`HookVerdict::Deny`] response with numeric status `code` and optional reason.
    pub fn deny(code: i32, reason: Option<String>) -> Self {
        Self {
            verdict: HookVerdict::Deny { code, reason },
            ..Self::default()
        }
    }

    /// Attach a `fval::wire`-encoded output payload to this response.
    pub fn with_output(mut self, output: Vec<u8>) -> Self {
        self.output = Some(output);
        self
    }

    /// Append a `fval::wire`-encoded side mutation `(key, value)` to this response.
    pub fn with_mutation(mut self, key: impl Into<String>, value: Vec<u8>) -> Self {
        self.mutations.push((key.into(), value));
        self
    }
}

/// Boxed `Send` future returned by an [`AsyncHook`].
pub type HookFuture<'a> =
    Pin<Box<dyn Future<Output = Result<HookResponse, HookError>> + Send + 'a>>;

/// Async hook contract implemented by Rust closures, CEL evaluators,
/// or any other asynchronous hook engine.
pub trait AsyncHook: Send + Sync {
    /// Stable human-readable identifier for diagnostics and execution reports.
    fn name(&self) -> &str;

    /// Asynchronously process an invocation for `spec` with tag-keyed `fval::wire` `payload`.
    fn invoke<'a>(&'a self, spec: &'a TriggerSpec, payload: &'a [u8]) -> HookFuture<'a>;
}

/// Adapter exposing a Rust async function or closure `Fn(TriggerSpec, Vec<u8>) -> Future`
/// as an [`AsyncHook`].
pub struct AsyncHookFn<F> {
    name: String,
    func: F,
}

/// Wrap an async function or closure as an [`AsyncHook`].
pub fn async_hook_fn<F, Fut>(name: impl Into<String>, func: F) -> AsyncHookFn<F>
where
    F: Fn(TriggerSpec, Vec<u8>) -> Fut + Send + Sync,
    Fut: Future<Output = Result<HookResponse, HookError>> + Send + 'static,
{
    AsyncHookFn {
        name: name.into(),
        func,
    }
}

impl<F, Fut> AsyncHook for AsyncHookFn<F>
where
    F: Fn(TriggerSpec, Vec<u8>) -> Fut + Send + Sync,
    Fut: Future<Output = Result<HookResponse, HookError>> + Send + 'static,
{
    fn name(&self) -> &str {
        &self.name
    }

    /// Copies `payload` into an owned `Vec<u8>` because `'static` async closures cannot
    /// borrow the transient `payload: &'a [u8]` slice across await points; implement
    /// [`AsyncHook`] directly for zero-copy borrowed execution.
    fn invoke<'a>(&'a self, spec: &'a TriggerSpec, payload: &'a [u8]) -> HookFuture<'a> {
        Box::pin((self.func)(*spec, payload.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_combine_is_commutative_and_associative() {
        let samples = vec![
            HookVerdict::Continue,
            HookVerdict::Accept,
            HookVerdict::Deny {
                code: 403,
                reason: Some("a".to_string()),
            },
            HookVerdict::Deny {
                code: 403,
                reason: Some("b".to_string()),
            },
            HookVerdict::Deny {
                code: 401,
                reason: None,
            },
            HookVerdict::Deny {
                code: 403,
                reason: None,
            },
        ];

        for a in &samples {
            for b in &samples {
                assert_eq!(
                    a.clone().combine(b.clone()),
                    b.clone().combine(a.clone()),
                    "commutativity failed for {a:?} and {b:?}"
                );
                for c in &samples {
                    assert_eq!(
                        a.clone().combine(b.clone()).combine(c.clone()),
                        a.clone().combine(b.clone().combine(c.clone())),
                        "associativity failed for {a:?}, {b:?}, {c:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn limits_clamp_replaces_zeroes_and_caps_above_ceiling() {
        let ceiling = HookLimits::embedded();
        let requested = HookLimits {
            max_input_bytes: 0,
            max_depth: 100,
            max_nodes: 64,
            max_pending: 10,
            call_timeout_ms: 90,
            max_context_bytes: 0,
            max_value_bytes: 512,
            max_lists: 0,
            max_rules: 8,
        };
        let clamped = requested.clamp_to(&ceiling);
        assert_eq!(clamped.max_input_bytes, ceiling.max_input_bytes);
        assert_eq!(clamped.max_depth, ceiling.max_depth);
        assert_eq!(clamped.max_nodes, 64);
        assert_eq!(clamped.max_pending, ceiling.max_pending);
        assert_eq!(clamped.call_timeout_ms, ceiling.call_timeout_ms);
        assert_eq!(clamped.max_context_bytes, ceiling.max_context_bytes);
        assert_eq!(clamped.max_value_bytes, ceiling.max_value_bytes);
        assert_eq!(clamped.max_lists, ceiling.max_lists);
        assert_eq!(clamped.max_rules, 8);
    }

    #[test]
    fn error_code_roundtrip() {
        for err in [
            HookError::Unsupported,
            HookError::Depth,
            HookError::Nodes,
            HookError::Size,
            HookError::Malformed,
            HookError::Type,
            HookError::NotFound,
            HookError::Arith,
            HookError::Reentrancy,
            HookError::ActiveCallDisallowed,
            HookError::Invoke(-42),
        ] {
            let code = err.to_i32();
            assert_eq!(HookError::from_i32(code), err);
        }
    }

    #[test]
    fn async_hook_fn_invokes() {
        use std::task::{Context, Poll, Waker};

        let spec = TriggerSpec {
            name: "auth.check",
            id: Some(7),
            description: "Async test hook",
            fields: &[("user", 1)],
            fail_closed: true,
            allow_active_calls: false,
        };
        let hook = async_hook_fn("rust-policy", |hook_spec, payload| async move {
            assert_eq!(hook_spec.name, "auth.check");
            Ok(HookResponse::accept()
                .with_output(payload)
                .with_mutation("env.HOOK", vec![0xfa]))
        });
        assert_eq!(hook.name(), "rust-policy");

        let mut fut = hook.invoke(&spec, &[0xf4, 1, 0x83, b'o', b'p', b's', 0xff]);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let Poll::Ready(res) = fut.as_mut().poll(&mut cx) else {
            panic!("expected ready future");
        };
        let response = res.unwrap();
        assert_eq!(response.verdict, HookVerdict::Accept);
        assert_eq!(
            response.output.as_deref(),
            Some(&[0xf4, 1, 0x83, b'o', b'p', b's', 0xff][..])
        );
        assert_eq!(
            response.mutations,
            vec![(String::from("env.HOOK"), vec![0xfa])]
        );
    }
}
