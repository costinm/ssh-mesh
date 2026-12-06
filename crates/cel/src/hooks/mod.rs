//! Pluggable CEL trigger compiler and evaluator registered as a hook engine on [`mesh::hooks::HookRegistry`].

/// Pure synchronous CEL policy compiler and evaluator (`no active calls`).
pub mod policy;
pub use policy::{CompiledPolicyHook, PolicyCelCompiler, PolicyHookEvaluator};

/// Stateful async CEL trigger runtime with active mesh calls and timers.
#[cfg(feature = "hooks-advanced")]
pub mod advanced;
#[cfg(feature = "hooks-advanced")]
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

pub(crate) fn code_to_hook_error(code: crate::Code) -> HookError {
    match code {
        crate::Code::Ok => HookError::Invoke(0),
        crate::Code::Unsupported => HookError::Unsupported,
        crate::Code::Depth => HookError::Depth,
        crate::Code::Nodes => HookError::Nodes,
        crate::Code::Malformed => HookError::Malformed,
        crate::Code::Type => HookError::Type,
        crate::Code::NotFound => HookError::NotFound,
        crate::Code::Arith => HookError::Arith,
        crate::Code::Size => HookError::Size,
        crate::Code::Invoke(rc) => HookError::from_i32(rc),
    }
}
