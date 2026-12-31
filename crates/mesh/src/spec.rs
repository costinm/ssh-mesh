//! Passive, compile-time component and method descriptors generated from `.proto`.
//!
//! Instead of boot-time registration tables that pull code and allocators into startup,
//! [`ComponentSpec`] and [`MethodSpec`] live in `.rodata` so routers and loaders inspect
//! available methods passively and activate handlers lazily on first matching request.

/// Execution mode of a declared RPC method.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MethodExecution {
    /// Standard request/response or one-way message.
    #[default]
    Unary,
    /// Streaming RPC declared with proto3 `stream`.
    Stream,
}

/// Passive, compile-time metadata for one method inside a [`ComponentSpec`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MethodSpec {
    /// Canonical method name within its owning component (matches proto `rpc` identifier).
    pub name: &'static str,
    /// Required compact numeric method ID (`mesh.api.id`, `>= 1`).
    pub id: u32,
    /// Execution mode controlling unary vs. stream dispatch.
    pub execution: MethodExecution,
}

impl MethodSpec {
    /// Return whether this method upgrades the transport into a stream.
    #[inline]
    pub const fn is_stream(&self) -> bool {
        matches!(self.execution, MethodExecution::Stream)
    }

    /// Return whether `name` equals [`Self::name`].
    #[inline]
    pub fn matches_str(&self, name: &str) -> bool {
        self.name == name
    }

    /// Return whether [`Self::id`] equals `id`.
    #[inline]
    pub const fn matches_id(&self, id: u32) -> bool {
        self.id == id
    }
}

/// Passive, compile-time metadata for one component stored in `.rodata`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComponentSpec {
    /// Canonical component name (matches proto `service` identifier).
    pub name: &'static str,
    /// Optional static numeric component ID (`mesh.api.component_id` / `Envelope.cid`).
    pub id: Option<u32>,
    /// Contract/ABI version (`mesh.api.version`, `1` by default).
    pub version: u32,
    /// Static list of methods belonging to this component.
    pub methods: &'static [MethodSpec],
}

impl ComponentSpec {
    /// Return whether `name` equals [`Self::name`].
    #[inline]
    pub fn matches_str(&self, name: &str) -> bool {
        self.name == name
    }

    /// Return whether [`Self::id`] equals `id`.
    #[inline]
    pub const fn matches_id(&self, id: u32) -> bool {
        matches!(self.id, Some(own) if own == id)
    }

    /// Look up a method by its string name.
    pub fn find_method_by_name(&self, name: &str) -> Option<&'static MethodSpec> {
        self.methods.iter().find(|spec| spec.matches_str(name))
    }

    /// Look up a method by its compact numeric ID (`Envelope.method`).
    pub fn find_method_by_id(&self, id: u32) -> Option<&'static MethodSpec> {
        self.methods.iter().find(|spec| spec.matches_id(id))
    }
}

/// Find a matching [`ComponentSpec`] by string name without allocating.
pub fn find_component_by_name<'a>(
    specs: &'a [ComponentSpec],
    name: &str,
) -> Option<&'a ComponentSpec> {
    specs.iter().find(|spec| spec.matches_str(name))
}

/// Find a matching [`ComponentSpec`] by numeric `cid` without allocating.
pub fn find_component_by_id(specs: &[ComponentSpec], cid: u32) -> Option<&ComponentSpec> {
    specs.iter().find(|spec| spec.matches_id(cid))
}

/// Resolve `(component, method_id)` from either numeric `cid` (preferred when non-zero)
/// or string `component` name in a single pass over passive `.rodata` descriptors.
pub fn resolve_method<'a>(
    specs: &'a [ComponentSpec],
    cid: Option<u32>,
    component: Option<&str>,
    method_id: u32,
) -> Option<(&'a ComponentSpec, &'static MethodSpec)> {
    let comp = match cid.filter(|&c| c != 0) {
        Some(c) => find_component_by_id(specs, c)?,
        None => find_component_by_name(specs, component?)?,
    };
    let meth = comp.find_method_by_id(method_id)?;
    Some((comp, meth))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE_METHODS: &[MethodSpec] = &[
        MethodSpec {
            name: "Start",
            id: 1,
            execution: MethodExecution::Unary,
        },
        MethodSpec {
            name: "Handler",
            id: 2,
            execution: MethodExecution::Stream,
        },
    ];

    const DIAG_METHODS: &[MethodSpec] = &[MethodSpec {
        name: "Version",
        id: 1,
        execution: MethodExecution::Unary,
    }];

    const SPECS: &[ComponentSpec] = &[
        ComponentSpec {
            name: "Probe",
            id: Some(8),
            version: 1,
            methods: PROBE_METHODS,
        },
        ComponentSpec {
            name: "Diagnostics",
            id: None,
            version: 1,
            methods: DIAG_METHODS,
        },
    ];

    #[test]
    fn resolves_by_cid_or_string_component_and_numeric_method() {
        let (c1, m1) = resolve_method(SPECS, None, Some("Probe"), 2).unwrap();
        assert_eq!(c1.name, "Probe");
        assert_eq!(m1.name, "Handler");
        assert!(m1.is_stream());

        let (c2, m2) = resolve_method(SPECS, Some(8), None, 1).unwrap();
        assert_eq!(c2.name, "Probe");
        assert_eq!(m2.name, "Start");
        assert!(!m2.is_stream());

        let (c3, m3) = resolve_method(SPECS, None, Some("Diagnostics"), 1).unwrap();
        assert_eq!(c3.id, None);
        assert_eq!(m3.name, "Version");

        assert!(resolve_method(SPECS, Some(99), None, 1).is_none());
        assert!(resolve_method(SPECS, None, Some("Probe"), 99).is_none());
    }
}
