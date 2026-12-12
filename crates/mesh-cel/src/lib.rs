//! Pluggable CEL trigger compiler and evaluator registered as a hook engine on [`mesh::hooks::HookRegistry`].

/// Pure synchronous CEL policy compiler and evaluator (`no active calls`).
pub mod policy;
pub use policy::{CompiledPolicyHook, PolicyCelCompiler, PolicyHookEvaluator};

/// Stateful async CEL trigger runtime with active mesh calls and timers.
#[cfg(feature = "advanced")]
pub mod advanced;
#[cfg(feature = "advanced")]
pub use advanced::{
    AsyncMeshCaller, CelHookEngine, CelHookEvaluator, CompiledCelHook, ComponentDirectoryCaller,
    MeshCallDescriptor, MethodCatalog, VIRTUAL_COMPONENT_TRACE, VIRTUAL_METHOD_TRACE_EMIT,
};

use std::sync::Arc;

use mesh::hooks::{HookError, HookRegistry};

/// Register the pure synchronous CEL policy compiler on `registry`.
pub fn register_policy_cel(registry: &HookRegistry) {
    registry.set_trigger_compiler(Arc::new(PolicyCelCompiler));
}

pub(crate) fn code_to_hook_error(code: micro_cel::Code) -> HookError {
    match code {
        micro_cel::Code::Ok => HookError::Invoke(0),
        micro_cel::Code::Unsupported => HookError::Unsupported,
        micro_cel::Code::Depth => HookError::Depth,
        micro_cel::Code::Nodes => HookError::Nodes,
        micro_cel::Code::Malformed => HookError::Malformed,
        micro_cel::Code::Type => HookError::Type,
        micro_cel::Code::NotFound => HookError::NotFound,
        micro_cel::Code::Arith => HookError::Arith,
        micro_cel::Code::Size => HookError::Size,
        micro_cel::Code::Invoke(rc) => HookError::from_i32(rc),
    }
}
