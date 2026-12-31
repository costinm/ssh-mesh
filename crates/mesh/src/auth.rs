//! Authorization configuration for UDS connections.
//!
//! Defines peer identity types, delegation patterns, and allowlist-based
//! authorization. Supports both standalone `auth.toml` files and embedded
//! `[[peer]]` sections in service TOML configs.
//!
//! # Privileged UIDs
//!
//! Admin manages host configuration. ssh-mesh brokers authenticated sessions.
//! System and shell have separate application launch permissions in mesh-init.
//!
//! # Delegation
//!
//! A peer with a `delegate` pattern is trusted to assert identities on behalf
//! of the real peer. The pattern constrains what identities can be asserted:
//! - `*` — any identity
//! - `*.example.com` — id values that are subdomains of `example.com`,
//!   and email addresses `@example.com` or `@*.example.com`

use serde::{Deserialize, Serialize};

/// InitOS host configuration administrator, from Android's OEM range.
pub const ADMIN_UID: u32 = 2900;

/// AID_SYSTEM owns the desktop and application launcher.
pub const DEFAULT_SYSTEM_UID: u32 = 1000;

/// AID_SHELL may launch application compartments. This role grants no
/// impersonation, system-wide observer or supervisor administration rights.
pub const DEFAULT_SHELL_UID: u32 = 2000;

/// Set MESH_SHELL_UID=none to disable shell delegation on a shared host.
pub fn shell_uid() -> Option<u32> {
    resolve_privileged_uid("MESH_SHELL_UID", DEFAULT_SHELL_UID)
}

/// Hardcoded UID for the `ssh-mesh` service account.
///
/// This is the UID under which the `ssh-mesh` daemon is expected to run.
/// It is trusted for terminal/start operations and impersonation (it can
/// spawn shells as any UID), but **not** for system-wide observer methods
/// (`freeze_process`, `move_process`, `cgroup_high`, `clear_refs`,
/// `freeze_cgroup`) which require root or admin.
///
/// Override with the `MESH_SSH_MESH_UID` environment variable.
pub const DEFAULT_SSH_MESH_UID: u32 = 150;
use tracing::warn;

/// Resolve the `system` service UID.
///
/// Reads the `MESH_SYSTEM_UID` environment variable:
/// - unset → falls back to [`DEFAULT_SYSTEM_UID`] (1000)
/// - a number → that UID
/// - `none` or `off` → `None` (disables the system-UID allowlist)
/// - invalid → falls back to the default with a warning
pub fn system_uid() -> Option<u32> {
    resolve_privileged_uid("MESH_SYSTEM_UID", DEFAULT_SYSTEM_UID)
}

/// Resolve the `ssh-mesh` service UID.
///
/// Reads the `MESH_SSH_MESH_UID` environment variable:
/// - unset → falls back to [`DEFAULT_SSH_MESH_UID`] (150)
/// - a number → that UID
/// - `none` or `off` → `None` (disables the ssh-mesh-UID allowlist)
/// - invalid → falls back to the default with a warning
pub fn ssh_mesh_uid() -> Option<u32> {
    resolve_privileged_uid("MESH_SSH_MESH_UID", DEFAULT_SSH_MESH_UID)
}

/// Shared helper: resolve a privileged-service UID from an env var.
fn resolve_privileged_uid(env_var: &str, default: u32) -> Option<u32> {
    match std::env::var(env_var) {
        Ok(v) => {
            let trimmed = v.trim();
            if trimmed.eq_ignore_ascii_case("none")
                || trimmed.eq_ignore_ascii_case("off")
                || trimmed.is_empty()
            {
                None
            } else {
                match trimmed.parse::<u32>() {
                    Ok(n) => Some(n),
                    Err(_) => {
                        warn!(
                            "Invalid {}='{}'; falling back to default {}",
                            env_var, v, default
                        );
                        Some(default)
                    }
                }
            }
        }
        Err(_) => Some(default),
    }
}

/// Check whether `uid` is root or the InitOS administrator.
///
/// System-wide observer methods (`freeze_process`, `move_process`,
/// `cgroup_high`, `clear_refs`, `freeze_cgroup`) require this privilege
/// level. The ssh-mesh UID is **not** sufficient for these operations.
pub fn is_admin_or_root(uid: u32) -> bool {
    matches!(uid, 0 | ADMIN_UID)
}

// ============================================================================
// Config Types (TOML)
// ============================================================================

/// Top-level auth config, loaded from `auth.toml` or constructed from
/// `[[peer]]` entries in a service TOML.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AuthConfig {
    /// Authorized peer entries.
    #[serde(default, rename = "peer")]
    pub peers: Vec<AuthPeer>,
    /// Explicit identity impersonation rules.
    #[serde(default, rename = "impersonation")]
    pub impersonation: Vec<ImpersonationRule>,
    /// Require trusted delegate UIDs to send a delegation identity envelope
    /// before RPCs (`MESH_ENFORCE_DELEGATION` env overrides this setting).
    #[serde(default)]
    pub enforce_delegation: bool,
}

/// A single `[[peer]]` entry in the auth config.
///
/// At least one of `uid`, `id`, or `email` should be set.
/// If `delegate` is set, this peer is trusted to assert identities
/// on behalf of others, constrained by the delegate pattern.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AuthPeer {
    /// Local Unix UID. Verified via `SO_PEERCRED` on UDS connections.
    pub uid: Option<u32>,
    /// Workload identity as a FQDN (e.g., `worker-1.mesh.local`).
    pub id: Option<String>,
    /// Email identity, typically from JWT/OAuth (experimental).
    pub email: Option<String>,
    /// Delegation pattern. If set, this peer can assert identities
    /// matching the pattern. Examples: `*`, `*.mesh.local`.
    pub delegate: Option<String>,
}

/// Compatibility alias for [`AuthPeer`].
#[deprecated(note = "renamed to AuthPeer to avoid colliding with ssh_mesh::peers::PeerConfig")]
pub type PeerConfig = AuthPeer;

/// A single identity impersonation rule.
///
/// `from` is an authenticated identity, such as a certificate principal.
/// `to` is the requested identity that `from` may act as. Both fields accept
/// exact values and the same wildcard style used by delegate patterns.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ImpersonationRule {
    pub from: String,
    pub to: String,
}

// ============================================================================
// Runtime Types
// ============================================================================

/// Runtime peer identity, resolved from direct connection or delegation.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Workload identity (FQDN).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Email identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Source IP address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Local UID (set for direct UDS connections).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

impl PeerIdentity {
    /// Unauthenticated caller identity used until transport-level peer auth is present.
    pub fn anon() -> Self {
        Self {
            id: Some("anon".to_string()),
            ..Default::default()
        }
    }

    /// Direct local Unix peer identity from `SO_PEERCRED`.
    pub fn from_uid(uid: u32) -> Self {
        Self {
            uid: Some(uid),
            ..Default::default()
        }
    }

    /// Build a delegated identity from a principal string.
    ///
    /// Empty strings and `"anon"` map to [`Self::anon`]. Strings containing
    /// `'@'` populate `email`; all other values populate `id`.
    pub fn from_name(name: impl Into<String>) -> Self {
        let name = name.into();
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("anon") {
            return Self::anon();
        }
        if trimmed.contains('@') {
            Self {
                email: Some(trimmed.to_owned()),
                ..Default::default()
            }
        } else {
            Self {
                id: Some(trimmed.to_owned()),
                ..Default::default()
            }
        }
    }

    /// Returns true when the identity represents an unauthenticated caller.
    pub fn is_anonymous(&self) -> bool {
        self.uid.is_none()
            && self.email.is_none()
            && matches!(self.id.as_deref(), None | Some("") | Some("anon"))
    }

    /// Human-readable caller label for logs and error messages.
    pub fn label(&self) -> String {
        if let Some(email) = &self.email {
            email.clone()
        } else if let Some(id) = &self.id {
            id.clone()
        } else if let Some(uid) = self.uid {
            format!("uid:{uid}")
        } else if let Some(ip) = &self.ip {
            ip.clone()
        } else {
            "anon".to_owned()
        }
    }
}

/// JSON envelope sent by a delegate as the first line on a connection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DelegationEnvelope {
    /// The asserted peer identity.
    pub peer: PeerIdentity,
}

// ============================================================================
// AuthConfig Methods
// ============================================================================

impl AuthConfig {
    /// Check the built-in local UDS peer allowlist.
    ///
    /// Root, admin, the daemon itself and the configured SSH broker.
    pub fn is_builtin_uid_authorized(uid: u32, current_uid: u32) -> bool {
        is_admin_or_root(uid)
            || uid == current_uid
            || ssh_mesh_uid().is_some_and(|mesh| uid == mesh)
    }

    /// Check if a UID is authorized to connect directly.
    ///
    /// Root (UID 0), the daemon's own UID (`current_uid`), and the hardcoded
    /// ssh-mesh service UID are always authorized. Otherwise the UID must appear in
    /// a `[[peer]]` entry.
    pub fn is_uid_authorized(&self, uid: u32, current_uid: u32) -> bool {
        if Self::is_builtin_uid_authorized(uid, current_uid) {
            return true;
        }
        self.peers.iter().any(|p| p.uid == Some(uid))
    }

    /// Get the delegate pattern for a UID, if this UID is a trusted delegate.
    ///
    /// Returns `Some(pattern)` if the UID matches a `[[peer]]` entry with
    /// a `delegate` field set.
    pub fn get_delegate(&self, uid: u32) -> Option<&str> {
        self.peers.iter().find_map(|p| {
            if p.uid == Some(uid) {
                p.delegate.as_deref()
            } else {
                None
            }
        })
    }

    /// Check if a `PeerIdentity` is allowed by the peer allowlist.
    ///
    /// If no `[[peer]]` entries define `id` or `email` fields (i.e., the
    /// allowlist only contains UID entries or is empty), all delegated
    /// identities are accepted.
    ///
    /// Otherwise, the identity's `id` or `email` must match at least one
    /// `[[peer]]` entry.
    pub fn is_peer_allowed(&self, identity: &PeerIdentity) -> bool {
        let has_identity_rules = self
            .peers
            .iter()
            .any(|p| p.id.is_some() || p.email.is_some());
        if !has_identity_rules {
            // No identity-based rules — accept all delegated identities.
            return true;
        }

        self.peers.iter().any(|p| {
            if let (Some(peer_id), Some(rule_id)) = (&identity.id, &p.id) {
                if peer_id == rule_id {
                    return true;
                }
            }
            if let (Some(peer_email), Some(rule_email)) = (&identity.email, &p.email) {
                if peer_email == rule_email {
                    return true;
                }
            }
            false
        })
    }

    /// Validate that a delegate (identified by UID) is allowed to assert
    /// the given identity.
    ///
    /// Returns `Ok(())` if the delegation is valid, or `Err` with a reason.
    pub fn validate_delegation(
        &self,
        delegate_uid: u32,
        identity: &PeerIdentity,
    ) -> Result<(), String> {
        let pattern = self
            .get_delegate(delegate_uid)
            .ok_or_else(|| format!("UID {} is not a delegate", delegate_uid))?;

        // Validate id
        if let Some(ref id) = identity.id {
            if !matches_delegate_pattern(pattern, id) {
                return Err(format!(
                    "delegate pattern '{}' does not allow id '{}'",
                    pattern, id
                ));
            }
        }

        // Validate email domain
        if let Some(ref email) = identity.email {
            if let Some(domain) = email.rsplit_once('@').map(|(_, d)| d) {
                if !matches_delegate_pattern(pattern, domain) {
                    return Err(format!(
                        "delegate pattern '{}' does not allow email domain '{}'",
                        pattern, domain
                    ));
                }
            } else {
                return Err(format!("invalid email address: '{}'", email));
            }
        }

        // Must assert at least id or email
        if identity.id.is_none() && identity.email.is_none() {
            return Err("delegation envelope must contain at least 'id' or 'email'".to_string());
        }

        Ok(())
    }

    /// Resolve the effective caller identity for a UDS connection with kernel `peer_uid`.
    ///
    /// - Explicit `[[peer]] uid = X, delegate = pattern`: `delegated` is required,
    ///   must match `pattern` and [`Self::is_peer_allowed`], and `uid` is cleared.
    /// - Built-in `ssh-mesh` UID (when not overridden by an explicit `delegate` rule):
    ///   defaults to pattern `"*"`; missing `delegated` resolves to `from_uid(peer_uid)`.
    ///   When `delegated` is present, `uid` is cleared and [`Self::is_peer_allowed`] is checked.
    /// - Non-delegates: `delegated` is ignored; authorized UIDs resolve to `from_uid(peer_uid)`.
    pub fn resolve_uds_peer(
        &self,
        peer_uid: u32,
        current_uid: u32,
        delegated: Option<&PeerIdentity>,
    ) -> Result<PeerIdentity, String> {
        if self.get_delegate(peer_uid).is_some() {
            let raw = delegated.ok_or_else(|| {
                format!("delegate UID {peer_uid} must supply caller identity")
            })?;
            let mut identity = raw.clone();
            identity.uid = None;
            self.validate_delegation(peer_uid, &identity)?;
            if !self.is_peer_allowed(&identity) {
                return Err(format!(
                    "delegated peer '{}' is not allowed",
                    identity.label()
                ));
            }
            return Ok(identity);
        }

        if ssh_mesh_uid() == Some(peer_uid) {
            if let Some(raw) = delegated {
                let mut identity = raw.clone();
                identity.uid = None;
                if identity.id.is_none() && identity.email.is_none() {
                    return Ok(PeerIdentity::anon());
                }
                if !self.is_peer_allowed(&identity) {
                    return Err(format!(
                        "delegated peer '{}' is not allowed",
                        identity.label()
                    ));
                }
                return Ok(identity);
            }
            return Ok(PeerIdentity::from_uid(peer_uid));
        }

        if !self.is_uid_authorized(peer_uid, current_uid) {
            return Err(format!("unauthorized local peer UID {peer_uid}"));
        }
        Ok(PeerIdentity::from_uid(peer_uid))
    }

    /// Check whether authenticated identity `from` may act as requested
    /// identity `to`.
    pub fn can_impersonate(&self, from: &str, to: &str) -> bool {
        if from == to {
            return true;
        }

        self.impersonation.iter().any(|rule| {
            matches_identity_pattern(&rule.from, from) && matches_identity_pattern(&rule.to, to)
        })
    }

    /// Return the first candidate identity allowed to act as `to`.
    pub fn authorized_impersonator<'a>(
        &self,
        candidates: &'a [String],
        to: &str,
    ) -> Option<&'a str> {
        candidates
            .iter()
            .find(|candidate| self.can_impersonate(candidate, to))
            .map(String::as_str)
    }

    /// Load an `AuthConfig` from a TOML file.
    pub fn load(path: &std::path::Path) -> Result<Self, crate::config::ConfigError> {
        let content = std::fs::read_to_string(path)?;
        let config: AuthConfig =
            toml::from_str(&content).map_err(crate::config::ConfigError::Toml)?;
        Ok(config)
    }

    /// Load an `AuthConfig` from the app's mutable config directory.
    ///
    /// Returns `None` if the file does not exist. Logs a warning on parse errors.
    pub fn load_for_app(app_name: &str) -> Option<Self> {
        let path = crate::paths::AppPaths::for_app(app_name)
            .etc
            .join("auth.toml");
        if !path.exists() {
            return None;
        }
        match Self::load(&path) {
            Ok(config) => Some(config),
            Err(e) => {
                warn!("Failed to load auth config from {}: {}", path.display(), e);
                None
            }
        }
    }
}

// ============================================================================
// Pattern Matching
// ============================================================================

/// Check if a value (FQDN or domain) matches a delegate pattern.
///
/// - `*` matches everything.
/// - `*.example.com` matches `example.com` and any subdomain
///   (e.g., `foo.example.com`, `bar.foo.example.com`).
/// - A literal value matches exactly.
pub fn matches_delegate_pattern(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }

    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Match the base domain itself or any subdomain
        value == suffix || value.ends_with(&format!(".{}", suffix))
    } else {
        // Exact match
        pattern == value
    }
}

/// Check if an identity value matches an authorization pattern.
///
/// In addition to `matches_delegate_pattern`, this understands email/login
/// domain patterns:
/// - `*@example.com` matches `alice@example.com`
/// - `*.example.com` also matches the domain side of `alice@example.com`
pub fn matches_identity_pattern(pattern: &str, value: &str) -> bool {
    if matches_delegate_pattern(pattern, value) {
        return true;
    }

    if let Some(domain) = value.rsplit_once('@').map(|(_, domain)| domain) {
        if let Some(pattern_domain) = pattern.strip_prefix("*@") {
            return matches_delegate_pattern(pattern_domain, domain);
        }
        if pattern.starts_with("*.") {
            return matches_delegate_pattern(pattern, domain);
        }
    }

    false
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> AuthConfig {
        AuthConfig {
            peers: vec![
                AuthPeer {
                    uid: Some(1000),
                    ..Default::default()
                },
                AuthPeer {
                    uid: Some(1001),
                    id: Some("sshd.mesh.local".to_string()),
                    delegate: Some("*.mesh.local".to_string()),
                    ..Default::default()
                },
                AuthPeer {
                    uid: Some(1002),
                    id: Some("gateway.mesh.local".to_string()),
                    delegate: Some("*".to_string()),
                    ..Default::default()
                },
                AuthPeer {
                    id: Some("worker-1.mesh.local".to_string()),
                    ..Default::default()
                },
                AuthPeer {
                    email: Some("bob@example.com".to_string()),
                    ..Default::default()
                },
            ],
            impersonation: vec![
                ImpersonationRule {
                    from: "root@example.com".to_string(),
                    to: "*".to_string(),
                },
                ImpersonationRule {
                    from: "gateway.mesh.local".to_string(),
                    to: "*.mesh.local".to_string(),
                },
            ],
            enforce_delegation: false,
        }
    }

    // ========================================================================
    // is_uid_authorized
    // ========================================================================

    #[test]
    fn test_auth_root_always_authorized() {
        let config = AuthConfig::default();
        assert!(config.is_uid_authorized(0, 5000));
    }

    #[test]
    fn test_auth_self_always_authorized() {
        let config = AuthConfig::default();
        assert!(config.is_uid_authorized(5000, 5000));
    }

    #[test]
    fn test_auth_admin_and_desktop_are_distinct() {
        let config = AuthConfig::default();
        assert!(config.is_uid_authorized(ADMIN_UID, 5000));
        assert!(!config.is_uid_authorized(DEFAULT_SYSTEM_UID, 5000));
    }

    #[test]
    fn test_auth_default_ssh_mesh_uid_always_authorized() {
        let config = AuthConfig::default();
        assert!(config.is_uid_authorized(DEFAULT_SSH_MESH_UID, 5000));
    }

    #[test]
    fn test_is_admin_or_root() {
        assert!(is_admin_or_root(0));
        assert!(is_admin_or_root(ADMIN_UID));
        assert!(!is_admin_or_root(DEFAULT_SYSTEM_UID));
        assert!(!is_admin_or_root(DEFAULT_SSH_MESH_UID));
        assert!(!is_admin_or_root(DEFAULT_SHELL_UID));
    }

    #[test]
    fn test_auth_listed_uid_authorized() {
        let config = sample_config();
        assert!(config.is_uid_authorized(1000, 5000));
        assert!(config.is_uid_authorized(1001, 5000));
        assert!(config.is_uid_authorized(1002, 5000));
    }

    #[test]
    fn test_auth_unlisted_uid_rejected() {
        let config = sample_config();
        assert!(!config.is_uid_authorized(9999, 5000));
    }

    // ========================================================================
    // get_delegate
    // ========================================================================

    #[test]
    fn test_auth_get_delegate_pattern() {
        let config = sample_config();
        assert_eq!(config.get_delegate(1001), Some("*.mesh.local"));
        assert_eq!(config.get_delegate(1002), Some("*"));
    }

    #[test]
    fn test_auth_get_delegate_non_delegate() {
        let config = sample_config();
        assert_eq!(config.get_delegate(1000), None);
        assert_eq!(config.get_delegate(9999), None);
    }

    // ========================================================================
    // is_peer_allowed
    // ========================================================================

    #[test]
    fn test_auth_peer_allowed_by_id() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("worker-1.mesh.local".to_string()),
            ..Default::default()
        };
        assert!(config.is_peer_allowed(&identity));
    }

    #[test]
    fn test_auth_peer_allowed_by_email() {
        let config = sample_config();
        let identity = PeerIdentity {
            email: Some("bob@example.com".to_string()),
            ..Default::default()
        };
        assert!(config.is_peer_allowed(&identity));
    }

    #[test]
    fn test_auth_peer_rejected_unknown_id() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("unknown.example.com".to_string()),
            ..Default::default()
        };
        assert!(!config.is_peer_allowed(&identity));
    }

    #[test]
    fn test_auth_peer_no_identity_rules_accepts_all() {
        // Config with only UID entries — no id/email rules
        let config = AuthConfig {
            peers: vec![AuthPeer {
                uid: Some(1000),
                ..Default::default()
            }],
            ..Default::default()
        };
        let identity = PeerIdentity {
            id: Some("anything.example.com".to_string()),
            ..Default::default()
        };
        assert!(config.is_peer_allowed(&identity));
    }

    #[test]
    fn test_auth_peer_empty_config_accepts_all() {
        let config = AuthConfig::default();
        let identity = PeerIdentity {
            id: Some("anything.example.com".to_string()),
            ..Default::default()
        };
        assert!(config.is_peer_allowed(&identity));
    }

    // ========================================================================
    // validate_delegation
    // ========================================================================

    #[test]
    fn test_auth_validate_delegation_wildcard() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("anything.anywhere.com".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1002, &identity).is_ok());
    }

    #[test]
    fn test_auth_validate_delegation_subdomain_match() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("worker-1.mesh.local".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1001, &identity).is_ok());
    }

    #[test]
    fn test_auth_validate_delegation_base_domain_match() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("mesh.local".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1001, &identity).is_ok());
    }

    #[test]
    fn test_auth_validate_delegation_deep_subdomain() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("a.b.c.mesh.local".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1001, &identity).is_ok());
    }

    #[test]
    fn test_auth_validate_delegation_subdomain_reject() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("worker.evil.com".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1001, &identity).is_err());
    }

    #[test]
    fn test_auth_validate_delegation_email_domain_match() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("worker-1.mesh.local".to_string()),
            email: Some("alice@mesh.local".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1001, &identity).is_ok());
    }

    #[test]
    fn test_auth_validate_delegation_email_subdomain_match() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("worker-1.mesh.local".to_string()),
            email: Some("alice@sub.mesh.local".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1001, &identity).is_ok());
    }

    #[test]
    fn test_auth_validate_delegation_email_domain_reject() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("worker-1.mesh.local".to_string()),
            email: Some("alice@evil.com".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1001, &identity).is_err());
    }

    #[test]
    fn test_auth_validate_delegation_not_a_delegate() {
        let config = sample_config();
        let identity = PeerIdentity {
            id: Some("worker-1.mesh.local".to_string()),
            ..Default::default()
        };
        assert!(config.validate_delegation(1000, &identity).is_err());
    }

    #[test]
    fn test_auth_validate_delegation_empty_identity() {
        let config = sample_config();
        let identity = PeerIdentity::default();
        assert!(config.validate_delegation(1001, &identity).is_err());
    }

    // ========================================================================
    // impersonation
    // ========================================================================

    #[test]
    fn test_auth_impersonation_exact_source_wildcard_target() {
        let config = sample_config();
        assert!(config.can_impersonate("root@example.com", "root@host3-vm.example.m"));
        assert!(config.can_impersonate("root@example.com", "system"));
        assert!(!config.can_impersonate("alice@example.com", "root@host3-vm.example.m"));
    }

    #[test]
    fn test_auth_impersonation_email_domain_target() {
        let config = sample_config();
        assert!(config.can_impersonate("gateway.mesh.local", "root@mesh.local"));
        assert!(config.can_impersonate("gateway.mesh.local", "root@node.mesh.local"));
        assert!(!config.can_impersonate("gateway.mesh.local", "root@example.com"));
    }

    #[test]
    fn test_auth_authorized_impersonator() {
        let config = sample_config();
        let candidates = vec![
            "alice@example.com".to_string(),
            "root@example.com".to_string(),
        ];
        assert_eq!(
            config.authorized_impersonator(&candidates, "root@host3-vm.example.m"),
            Some("root@example.com")
        );
    }

    // ========================================================================
    // matches_delegate_pattern
    // ========================================================================

    #[test]
    fn test_auth_pattern_wildcard() {
        assert!(matches_delegate_pattern("*", "anything"));
        assert!(matches_delegate_pattern("*", "foo.bar.baz"));
    }

    #[test]
    fn test_auth_pattern_subdomain_wildcard() {
        assert!(matches_delegate_pattern("*.example.com", "example.com"));
        assert!(matches_delegate_pattern("*.example.com", "foo.example.com"));
        assert!(matches_delegate_pattern(
            "*.example.com",
            "bar.foo.example.com"
        ));
    }

    #[test]
    fn test_auth_pattern_subdomain_no_match() {
        assert!(!matches_delegate_pattern("*.example.com", "evil.com"));
        assert!(!matches_delegate_pattern("*.example.com", "notexample.com"));
        assert!(!matches_delegate_pattern("*.example.com", "fooexample.com"));
    }

    #[test]
    fn test_auth_pattern_exact() {
        assert!(matches_delegate_pattern("exact.host", "exact.host"));
        assert!(!matches_delegate_pattern("exact.host", "other.host"));
        assert!(!matches_delegate_pattern("exact.host", "sub.exact.host"));
    }

    #[test]
    fn test_auth_identity_pattern_email_domain() {
        assert!(matches_identity_pattern(
            "*@example.com",
            "root@example.com"
        ));
        assert!(matches_identity_pattern(
            "*.example.com",
            "root@host.example.com"
        ));
        assert!(!matches_identity_pattern("*@example.com", "root@evil.com"));
    }

    // ========================================================================
    // TOML Parsing
    // ========================================================================

    #[test]
    fn test_auth_parse_toml() {
        let toml_str = r#"
[[peer]]
uid = 1000

[[peer]]
uid = 1001
id = "sshd.mesh.local"
delegate = "*.mesh.local"

[[peer]]
id = "worker-1.mesh.local"

[[peer]]
email = "bob@example.com"

[[impersonation]]
from = "root@example.com"
to = "*"
"#;
        let config: AuthConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.peers.len(), 4);
        assert_eq!(config.peers[0].uid, Some(1000));
        assert_eq!(config.peers[1].delegate.as_deref(), Some("*.mesh.local"));
        assert_eq!(config.peers[2].id.as_deref(), Some("worker-1.mesh.local"));
        assert_eq!(config.peers[3].email.as_deref(), Some("bob@example.com"));
        assert_eq!(config.impersonation.len(), 1);
        assert_eq!(config.impersonation[0].from.as_str(), "root@example.com");
    }

    #[test]
    fn test_auth_parse_empty_toml() {
        let config: AuthConfig = toml::from_str("").unwrap();
        assert!(config.peers.is_empty());
    }

    // ========================================================================
    // DelegationEnvelope
    // ========================================================================

    #[test]
    fn test_auth_delegation_envelope_deserialize() {
        let json = r#"{"peer": {"id": "worker-1.mesh.local", "ip": "10.0.0.5"}}"#;
        let envelope: DelegationEnvelope = serde_json::from_str(json).unwrap();
        assert_eq!(envelope.peer.id.as_deref(), Some("worker-1.mesh.local"));
        assert_eq!(envelope.peer.ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(envelope.peer.email, None);
    }

    #[test]
    fn test_auth_delegation_envelope_with_email() {
        let json = r#"{"peer": {"id": "worker-1.mesh.local", "ip": "10.0.0.5", "email": "alice@mesh.local"}}"#;
        let envelope: DelegationEnvelope = serde_json::from_str(json).unwrap();
        assert_eq!(envelope.peer.email.as_deref(), Some("alice@mesh.local"));
    }

    #[test]
    fn test_auth_delegation_envelope_serialize() {
        let envelope = DelegationEnvelope {
            peer: PeerIdentity {
                id: Some("worker-1.mesh.local".to_string()),
                ip: Some("10.0.0.5".to_string()),
                email: None,
                uid: None,
            },
        };
        let json = serde_json::to_string(&envelope).unwrap();
        assert!(json.contains("worker-1.mesh.local"));
        assert!(json.contains("10.0.0.5"));
        // uid and email should be omitted
        assert!(!json.contains("uid"));
        assert!(!json.contains("email"));
    }

    #[test]
    fn test_peer_identity_helpers() {
        let anon = PeerIdentity::anon();
        assert!(anon.is_anonymous());
        assert_eq!(anon.label(), "anon");
        assert_eq!(PeerIdentity::from_name(""), anon);
        assert_eq!(PeerIdentity::from_name("  anon "), anon);
        assert!(PeerIdentity::default().is_anonymous());

        let email = PeerIdentity::from_name("alice@example.com");
        assert!(!email.is_anonymous());
        assert_eq!(email.email.as_deref(), Some("alice@example.com"));
        assert_eq!(email.id, None);
        assert_eq!(email.label(), "alice@example.com");

        let id = PeerIdentity::from_name("node-1.mesh.local");
        assert!(!id.is_anonymous());
        assert_eq!(id.id.as_deref(), Some("node-1.mesh.local"));
        assert_eq!(id.email, None);
        assert_eq!(id.label(), "node-1.mesh.local");

        let uid = PeerIdentity::from_uid(1000);
        assert!(!uid.is_anonymous());
        assert_eq!(uid.uid, Some(1000));
        assert_eq!(uid.label(), "uid:1000");
    }

    #[test]
    fn test_resolve_uds_peer() {
        let current_uid = 500;
        let mesh_uid = ssh_mesh_uid().unwrap_or(DEFAULT_SSH_MESH_UID);
        let config = AuthConfig {
            peers: vec![
                AuthPeer {
                    uid: Some(1000),
                    ..Default::default()
                },
                AuthPeer {
                    uid: Some(3001),
                    delegate: Some("*.example.com".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        // Direct authorized UIDs
        assert_eq!(
            config.resolve_uds_peer(0, current_uid, None).unwrap(),
            PeerIdentity::from_uid(0)
        );
        assert_eq!(
            config
                .resolve_uds_peer(ADMIN_UID, current_uid, None)
                .unwrap(),
            PeerIdentity::from_uid(ADMIN_UID)
        );
        assert_eq!(
            config
                .resolve_uds_peer(current_uid, current_uid, None)
                .unwrap(),
            PeerIdentity::from_uid(current_uid)
        );
        assert_eq!(
            config.resolve_uds_peer(1000, current_uid, None).unwrap(),
            PeerIdentity::from_uid(1000)
        );
        // Unauthorized UID rejected
        assert!(config.resolve_uds_peer(10000, current_uid, None).is_err());

        // Non-delegate cannot spoof `from`
        let spoof = PeerIdentity {
            email: Some("root@example.com".to_string()),
            uid: Some(0),
            ..Default::default()
        };
        assert_eq!(
            config
                .resolve_uds_peer(1000, current_uid, Some(&spoof))
                .unwrap(),
            PeerIdentity::from_uid(1000)
        );

        // Built-in ssh-mesh without `from` resolves to its UID
        assert_eq!(
            config
                .resolve_uds_peer(mesh_uid, current_uid, None)
                .unwrap(),
            PeerIdentity::from_uid(mesh_uid)
        );
        // Built-in ssh-mesh forwarding valid identity clears uid
        let forwarded = config
            .resolve_uds_peer(mesh_uid, current_uid, Some(&spoof))
            .unwrap();
        assert_eq!(forwarded.email.as_deref(), Some("root@example.com"));
        assert_eq!(forwarded.uid, None);
        // Built-in ssh-mesh forwarding anon succeeds when no id/email rules exist
        assert_eq!(
            config
                .resolve_uds_peer(mesh_uid, current_uid, Some(&PeerIdentity::anon()))
                .unwrap(),
            PeerIdentity::anon()
        );

        // Explicit delegate requires `from` and enforces pattern
        assert!(config.resolve_uds_peer(3001, current_uid, None).is_err());
        let ok_del = PeerIdentity {
            email: Some("alice@sub.example.com".to_string()),
            uid: Some(0),
            ..Default::default()
        };
        let resolved = config
            .resolve_uds_peer(3001, current_uid, Some(&ok_del))
            .unwrap();
        assert_eq!(resolved.email.as_deref(), Some("alice@sub.example.com"));
        assert_eq!(resolved.uid, None);
        let bad_del = PeerIdentity::from_name("bob@evil.org");
        assert!(
            config
                .resolve_uds_peer(3001, current_uid, Some(&bad_del))
                .is_err()
        );

        // Built-in ssh-mesh respects identity allowlist when id/email rules are present
        let restricted = AuthConfig {
            peers: vec![AuthPeer {
                email: Some("alice@example.com".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(
            restricted
                .resolve_uds_peer(
                    mesh_uid,
                    current_uid,
                    Some(&PeerIdentity::from_name("alice@example.com"))
                )
                .is_ok()
        );
        assert!(
            restricted
                .resolve_uds_peer(
                    mesh_uid,
                    current_uid,
                    Some(&PeerIdentity::from_name("bob@evil.org"))
                )
                .is_err()
        );
    }
}
