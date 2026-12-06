//! Peer catalog, identity resolution, and QUIC credential derivation owned by `ssh-mesh`.
//!
//! `ssh-mesh` owns the host P-256 key (`id_ecdsa`) and [`MasterSecret`] (`mesh_secret`).
//! Lightweight clients (`mesh` CLI and applications using `crates/mesh`) never read
//! secrets or resolve peer transports directly; instead they forward to `ssh-mesh`
//! over the local UDS gateway socket and let `ssh-mesh` resolve the destination,
//! derive per-peer QUIC credentials, and open the appropriate egress transport.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use p256::elliptic_curve::sec1::ToSec1Point;
use quic_link::mux::QuicUdpServerCrypto;
use quic_link::{
    ASSOCIATION_RANDOM_LEN, AssocCryptoConfig, CryptoProvider, CryptoRole,
    DEFAULT_QUIC_UDP_PORT, PUBLIC_KEY_COMPRESSED_LEN, derive_device_secret, derive_peer_api_key,
    vip6_from_public_key,
};
use ring::rand::{SecureRandom, SystemRandom};
use russh::keys::PrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{debug, warn};

use crate::auth::MasterSecret;

/// MasterSecret PRF label used to derive `ssh-mesh`'s 32-byte QUIC control root.
pub const QUIC_CONTROL_ROOT_LABEL: &str = "ssh-mesh/quic/control-root";
/// Fallback MasterSecret PRF label when the host SSH key is not P-256.
pub const QUIC_NODE_SECRET_LABEL: &str = "ssh-mesh/quic/node-secret";
/// Environment variable overriding peer record search directories (colon-separated).
pub const ENV_PEERS_DIR: &str = "SSH_MESH_PEERS_DIR";

/// Static or on-disk peer definition.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerConfig {
    /// Short peer name (e.g. `lora1`).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional domain suffix (e.g. `mesh`, giving FQDN `lora1.mesh`).
    #[serde(default)]
    pub domain: Option<String>,
    /// 16-hex VIP6 suffix device identifier.
    #[serde(default)]
    pub device_id: Option<String>,
    /// 33-byte compressed SEC1 P-256 public key in hex (66 hex chars).
    #[serde(default)]
    pub public_key: Option<String>,
    /// Virtual IPv6 address (`fc00:...`).
    #[serde(default)]
    pub vip6: Option<String>,
    /// Reachable IPv4 address for direct QUIC/UDP transport.
    #[serde(default)]
    pub ipv4: Option<String>,
    /// Link-local or home IPv6 address.
    #[serde(default)]
    pub home_address: Option<String>,
    /// UDP port override (defaults to `5228` / [`DEFAULT_QUIC_UDP_PORT`]).
    #[serde(default)]
    pub udp_port: Option<u16>,
    /// Named transport endpoints (`quic`, `via`, `qmux`, `udp`, `udp6`, `udp6_iface`,
    /// `uart`, `serial`, `tcp`, `http`, `ssh`).
    #[serde(default)]
    pub endpoints: BTreeMap<String, String>,
    /// Optional preferred RPC wire encoding (`cbor`, `json-rpc`, `text`).
    #[serde(default)]
    pub encoding: Option<String>,
    /// Optional explicit 32-byte hex `node_secret`, overriding control-root derivation.
    #[serde(default)]
    pub secret: Option<String>,
    /// Whether to use RFC 9000 `Initial` handshake (`true`, default) or pre-keyed
    /// `ShortHeader` (`false`) when authenticating with this peer.
    #[serde(default)]
    pub handshake: Option<bool>,
    /// Optional hardware/device type label.
    #[serde(default)]
    pub device_type: Option<String>,
}

/// Resolved peer identity, chosen egress endpoint, and optional crypto material.
#[derive(Clone, Debug)]
pub struct ResolvedPeer {
    pub name: Option<String>,
    pub fqdn: Option<String>,
    pub device_id: Option<String>,
    pub vip6: Option<Ipv6Addr>,
    pub public_key: Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]>,
    pub endpoint: Option<String>,
    pub endpoints: BTreeMap<String, String>,
    pub encoding: Option<String>,
    pub handshake: bool,
    pub device_type: Option<String>,
    static_secret: Option<[u8; 32]>,
}

impl ResolvedPeer {
    /// Whether this peer has key material (either a P-256 public key for control-root
    /// derivation or an explicit static node secret).
    pub fn has_crypto(&self) -> bool {
        self.public_key.is_some() || self.static_secret.is_some()
    }

    /// Public, secret-free JSON representation for RPC inspection (`peers.list`, `peers.resolve`).
    pub fn public_json(&self) -> Value {
        json!({
            "name": self.name,
            "fqdn": self.fqdn,
            "device_id": self.device_id,
            "vip6": self.vip6.map(|ip| ip.to_string()),
            "public_key": self.public_key.as_ref().map(|pk| hex_encode(pk)),
            "endpoint": self.endpoint,
            "endpoints": self.endpoints,
            "encoding": self.encoding,
            "authenticated": self.has_crypto(),
            "handshake": self.handshake,
            "device_type": self.device_type,
        })
    }
}

/// Local `ssh-mesh` node QUIC identity and key derivation material.
#[derive(Clone)]
pub struct NodeQuicIdentity {
    local_public_key: Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]>,
    local_vip6: Option<Ipv6Addr>,
    local_device_id: Option<String>,
    control_root: [u8; 32],
    node_secret: [u8; 32],
    require_auth: bool,
}

impl std::fmt::Debug for NodeQuicIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeQuicIdentity")
            .field("local_device_id", &self.local_device_id)
            .field("local_vip6", &self.local_vip6)
            .field("require_auth", &self.require_auth)
            .finish_non_exhaustive()
    }
}

impl NodeQuicIdentity {
    /// Construct node QUIC identity from `ssh-mesh`'s host key (`id_ecdsa`) and [`MasterSecret`].
    pub fn new(
        host_key: &PrivateKey,
        master_secret: &MasterSecret,
        explicit_control_secret: Option<&str>,
        explicit_node_secret: Option<&str>,
        require_auth: bool,
    ) -> Result<Self> {
        let local_public_key = extract_p256_compressed_pub(host_key);
        let local_vip6 = local_public_key
            .as_ref()
            .map(|pk| Ipv6Addr::from(vip6_from_public_key(pk)));
        let local_device_id = local_vip6.map(|ip| hex_encode(&ip.octets()[8..]));

        let control_root = match explicit_control_secret.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex) => parse_hex_32(hex).context("invalid quic_control_secret")?,
            None => master_secret.prf(QUIC_CONTROL_ROOT_LABEL, b""),
        };
        let node_secret = match explicit_node_secret.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex) => parse_hex_32(hex).context("invalid quic_node_secret")?,
            None => match local_public_key {
                Some(pk) => derive_device_secret(&control_root, &pk)
                    .map_err(|e| anyhow::anyhow!("derive local node_secret: {e:?}"))?,
                None => master_secret.prf(QUIC_NODE_SECRET_LABEL, b""),
            },
        };

        Ok(Self {
            local_public_key,
            local_vip6,
            local_device_id,
            control_root,
            node_secret,
            require_auth,
        })
    }

    /// Compressed 33-byte SEC1 P-256 public key derived from `id_ecdsa` (if P-256).
    pub fn local_public_key(&self) -> Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]> {
        self.local_public_key
    }

    /// Local node VIP6 (`fc00:...`) derived from `local_public_key`.
    pub fn local_vip6(&self) -> Option<Ipv6Addr> {
        self.local_vip6
    }

    /// Local 16-hex device ID derived from `local_vip6`.
    pub fn local_device_id(&self) -> Option<&str> {
        self.local_device_id.as_deref()
    }

    /// Whether inbound QUIC UDP sessions reject unauthenticated plaintext `ShortHeader` packets.
    pub fn require_auth(&self) -> bool {
        self.require_auth
    }

    /// Derive the 32-byte `node_secret` provisioned onto a managed device whose compressed
    /// P-256 public key is `peer_public_key`.
    pub fn derive_peer_node_secret(
        &self,
        peer_public_key: &[u8; PUBLIC_KEY_COMPRESSED_LEN],
    ) -> Result<[u8; 32]> {
        derive_device_secret(&self.control_root, peer_public_key)
            .map_err(|e| anyhow::anyhow!("derive_device_secret failed: {e:?}"))
    }

    /// Build client-side [`AssocCryptoConfig`] for connecting to `peer`, or `Ok(None)` if the
    /// peer has neither a public key nor an explicit static secret.
    pub fn client_crypto_for_peer(&self, peer: &ResolvedPeer) -> Result<Option<AssocCryptoConfig>> {
        let target_node_secret = if let Some(secret) = peer.static_secret {
            secret
        } else if let Some(pk) = peer.public_key.as_ref() {
            self.derive_peer_node_secret(pk)?
        } else {
            return Ok(None);
        };

        let use_handshake = peer.handshake && self.local_public_key.is_some();
        let (local_pub, caller_key_input): (Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]>, &[u8]) =
            if use_handshake {
                let pk = self.local_public_key.as_ref().expect("checked above");
                (Some(*pk), pk.as_slice())
            } else {
                (None, &[])
            };
        let send_api_key = derive_peer_api_key(&target_node_secret, caller_key_input)
            .map_err(|e| anyhow::anyhow!("derive_peer_api_key failed: {e:?}"))?;
        let local_random = if use_handshake {
            random_nonce_32()?
        } else {
            [0u8; ASSOCIATION_RANDOM_LEN]
        };

        Ok(Some(AssocCryptoConfig {
            provider: CryptoProvider::rust_crypto(),
            role: CryptoRole::Client,
            local_public_key: local_pub,
            local_random,
            send_api_key: Some(send_api_key),
            node_secret: None,
        }))
    }

    /// Build server-side [`QuicUdpServerCrypto`] for `ssh-mesh`'s inbound [`QuicUdpListener`].
    pub fn server_crypto(&self) -> QuicUdpServerCrypto {
        QuicUdpServerCrypto {
            provider: CryptoProvider::rust_crypto(),
            local_public_key: self.local_public_key,
            node_secret: Some(self.node_secret),
            send_api_key: None,
            require_auth: self.require_auth,
            random_source: Arc::new(|| random_nonce_32().unwrap_or([0x5au8; ASSOCIATION_RANDOM_LEN])),
        }
    }

    /// Public, secret-free JSON summary of this node's QUIC identity.
    pub fn public_json(&self) -> Value {
        json!({
            "public_key": self.local_public_key.as_ref().map(|pk| hex_encode(pk)),
            "vip6": self.local_vip6.map(|ip| ip.to_string()),
            "device_id": self.local_device_id,
            "require_auth": self.require_auth,
        })
    }
}

/// Peer catalog and QUIC identity manager attached to [`crate::MeshNode`].
#[derive(Clone, Debug)]
pub struct PeerRegistry {
    identity: NodeQuicIdentity,
    static_peers: Vec<PeerConfig>,
    search_dirs: Vec<PathBuf>,
    discovery: Option<Arc<crate::discovery::DiscoveryInventory>>,
}

impl PeerRegistry {
    /// Create a peer registry backed by `identity`, static `peers`, and directory search paths.
    pub fn new(
        identity: NodeQuicIdentity,
        static_peers: Vec<PeerConfig>,
        configured_dirs: Vec<PathBuf>,
        base_dir: &Path,
        config_dir: &Path,
    ) -> Self {
        let search_dirs = build_search_dirs(configured_dirs, base_dir, config_dir);
        Self {
            identity,
            static_peers,
            search_dirs,
            discovery: None,
        }
    }

    /// Attach a live [`crate::discovery::DiscoveryInventory`] whose verified observations merge
    /// into peer resolution.
    pub fn with_discovery(mut self, discovery: Arc<crate::discovery::DiscoveryInventory>) -> Self {
        self.discovery = Some(discovery);
        self
    }

    /// Access this node's QUIC identity and key derivation helper.
    pub fn identity(&self) -> &NodeQuicIdentity {
        &self.identity
    }

    /// Configured directories scanned for peer records and discovery observations.
    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Load and merge all known peers from static config, peer/discovery directories,
    /// and the live [`crate::discovery::DiscoveryInventory`].
    pub fn list(&self) -> Vec<ResolvedPeer> {
        let mut records: Vec<ResolvedPeer> = Vec::new();
        for peer in &self.static_peers {
            if let Some(resolved) = resolve_peer_config(peer) {
                merge_peer(&mut records, resolved, true);
            }
        }
        for dir in &self.search_dirs {
            load_peers_from_dir(dir, &mut records);
        }
        if let Some(discovery) = &self.discovery {
            for peer in discovery.as_peer_configs() {
                if let Some(resolved) = resolve_peer_config(&peer) {
                    merge_peer(&mut records, resolved, false);
                }
            }
        }
        records
    }

    /// Resolve a destination name, FQDN (`name.domain`), 16-hex `device_id`, VIP6 (`fc00:...`),
    /// or `mesh://<dest>` URI against the peer catalog.
    pub fn resolve(&self, dest: &str) -> Option<ResolvedPeer> {
        let raw = dest.trim();
        let needle = raw.strip_prefix("mesh://").unwrap_or(raw).trim();
        if needle.is_empty() {
            return None;
        }
        let peers = self.list();
        let needle_ip = needle.parse::<Ipv6Addr>().ok();

        // 1. Exact FQDN, exact device_id, or exact VIP6.
        if let Some(found) = peers.iter().find(|peer| {
            peer.fqdn
                .as_deref()
                .is_some_and(|fqdn| fqdn.eq_ignore_ascii_case(needle))
                || peer
                    .device_id
                    .as_deref()
                    .is_some_and(|id| id.eq_ignore_ascii_case(needle))
                || (needle_ip.is_some() && peer.vip6 == needle_ip)
        }) {
            return Some(found.clone());
        }

        // 2. Exact short name.
        if let Some(found) = peers.iter().find(|peer| {
            peer.name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(needle))
        }) {
            return Some(found.clone());
        }

        // 3. Default mesh domain shorthand (`<name>.mesh` or `<name>.dmesh`) for peers
        //    that don't carry an explicit domain field (e.g. managed `device.toml`).
        if let Some((host, suffix)) = needle.split_once('.')
            && matches!(
                suffix.to_ascii_lowercase().as_str(),
                "mesh" | "dmesh" | "m" | "local"
            )
            && let Some(found) = peers.iter().find(|peer| {
                peer.name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(host))
            })
        {
            return Some(found.clone());
        }

        None
    }

    /// Look up a known peer matching an explicit transport target URL (`quic://...`,
    /// `udp://...`, `via://...`) so authenticated QUIC credentials can be attached automatically.
    pub fn resolve_by_endpoint(&self, target_url: &str) -> Option<ResolvedPeer> {
        let normalized = normalize_endpoint_for_match(target_url);
        if normalized.is_empty() {
            return None;
        }
        let target_host = extract_endpoint_host(&normalized);
        let peers = self.list();
        peers.into_iter().find(|peer| {
            if let Some(ep) = &peer.endpoint
                && normalize_endpoint_for_match(ep) == normalized
            {
                return true;
            }
            for (kind, value) in &peer.endpoints {
                let candidate = format_endpoint_value(kind, value, &peer.endpoints);
                if normalize_endpoint_for_match(&candidate) == normalized {
                    return true;
                }
            }
            if let Some(host) = target_host.as_deref() {
                if let Some(ep) = &peer.endpoint
                    && extract_endpoint_host(&normalize_endpoint_for_match(ep)).as_deref()
                        == Some(host)
                {
                    return true;
                }
            }
            false
        })
    }

    /// Derive client [`AssocCryptoConfig`] for a resolved peer.
    pub fn client_crypto_for_peer(&self, peer: &ResolvedPeer) -> Result<Option<AssocCryptoConfig>> {
        self.identity.client_crypto_for_peer(peer)
    }

    /// Derive client [`AssocCryptoConfig`] for an explicit endpoint URL if it matches a known peer.
    pub fn client_crypto_for_endpoint(&self, target_url: &str) -> Result<Option<AssocCryptoConfig>> {
        let Some(peer) = self.resolve_by_endpoint(target_url) else {
            return Ok(None);
        };
        self.identity.client_crypto_for_peer(&peer)
    }
}

fn build_search_dirs(
    configured_dirs: Vec<PathBuf>,
    base_dir: &Path,
    config_dir: &Path,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |path: PathBuf| {
        if !path.as_os_str().is_empty() && !dirs.contains(&path) {
            dirs.push(path);
        }
    };

    if let Ok(env_dirs) = std::env::var(ENV_PEERS_DIR) {
        for raw in env_dirs.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            push_unique(PathBuf::from(raw));
        }
        return dirs;
    }

    if !configured_dirs.is_empty() {
        for dir in configured_dirs {
            push_unique(dir);
        }
        return dirs;
    }

    push_unique(base_dir.join("peers"));
    push_unique(config_dir.join("peers"));

    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home = PathBuf::from(home);
        push_unique(home.join(".config/dmesh/devices"));
        push_unique(home.join(".config/dmesh/nodes"));
    }
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(runtime_dir).join("dmesh/discovery"));
    }
    dirs
}

fn load_peers_from_dir(dir: &Path, out: &mut Vec<ResolvedPeer>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            let device_toml = path.join("device.toml");
            if device_toml.is_file() {
                match parse_managed_device_toml(&device_toml) {
                    Ok(Some(peer)) => merge_peer(out, peer, false),
                    Ok(None) => {}
                    Err(err) => debug!(path = %device_toml.display(), error = %err, "skipping unreadable device.toml"),
                }
            }
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("toml") => match parse_flat_toml(&path) {
                Ok(Some(peer)) => merge_peer(out, peer, false),
                Ok(None) => {}
                Err(err) => debug!(path = %path.display(), error = %err, "skipping unreadable peer toml"),
            },
            Some("json") => match parse_json_peer(&path) {
                Ok(Some(peer)) => merge_peer(out, peer, false),
                Ok(None) => {}
                Err(err) => debug!(path = %path.display(), error = %err, "skipping unreadable peer json"),
            },
            _ => {}
        }
    }
}

#[derive(Deserialize)]
struct ManagedIdentityToml {
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    vip6: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    device_type: Option<String>,
}

#[derive(Deserialize)]
struct ManagedDeviceToml {
    identity: ManagedIdentityToml,
    #[serde(default)]
    endpoints: BTreeMap<String, String>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    handshake: Option<bool>,
}

fn parse_managed_device_toml(path: &Path) -> Result<Option<ResolvedPeer>> {
    let text = std::fs::read_to_string(path)?;
    let parsed: ManagedDeviceToml = toml::from_str(&text)?;
    let cfg = PeerConfig {
        name: parsed.identity.name,
        domain: parsed.identity.domain,
        public_key: parsed.identity.public_key,
        vip6: parsed.identity.vip6,
        endpoints: parsed.endpoints,
        encoding: parsed.encoding,
        handshake: parsed.handshake,
        device_type: parsed.identity.device_type,
        ..Default::default()
    };
    Ok(resolve_peer_config(&cfg))
}

#[derive(Deserialize)]
struct FlatDeviceToml {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    vip6: Option<String>,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    home_address: Option<String>,
    #[serde(default)]
    udp_port: Option<u16>,
    #[serde(default)]
    endpoints: BTreeMap<String, String>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    handshake: Option<bool>,
    #[serde(default)]
    device_type: Option<String>,
    #[serde(default)]
    identity: Option<ManagedIdentityToml>,
}

fn parse_flat_toml(path: &Path) -> Result<Option<ResolvedPeer>> {
    let text = std::fs::read_to_string(path)?;
    let parsed: FlatDeviceToml = toml::from_str(&text)?;
    let (id_name, id_domain, id_pk, id_vip6, id_type) = match parsed.identity {
        Some(id) => (id.name, id.domain, id.public_key, id.vip6, id.device_type),
        None => (None, None, None, None, None),
    };
    let cfg = PeerConfig {
        name: parsed.name.or(id_name),
        domain: parsed.domain.or(id_domain),
        device_id: parsed.device_id,
        public_key: parsed.public_key.or(id_pk),
        vip6: parsed.vip6.or(id_vip6),
        ipv4: parsed.ipv4,
        home_address: parsed.home_address,
        udp_port: parsed.udp_port,
        endpoints: parsed.endpoints,
        encoding: parsed.encoding,
        secret: parsed.secret,
        handshake: parsed.handshake,
        device_type: parsed.device_type.or(id_type),
    };
    Ok(resolve_peer_config(&cfg))
}

#[derive(Deserialize)]
struct ObservationJson {
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    identity: Option<ManagedIdentityToml>,
    #[serde(flatten)]
    flat: PeerConfig,
}

fn parse_json_peer(path: &Path) -> Result<Option<ResolvedPeer>> {
    let text = std::fs::read_to_string(path)?;
    let parsed: ObservationJson = serde_json::from_str(&text)?;
    let mut cfg = parsed.flat;
    if let Some(id) = parsed.identity {
        if cfg.name.is_none() {
            cfg.name = id.name;
        }
        if cfg.domain.is_none() {
            cfg.domain = id.domain;
        }
        if cfg.public_key.is_none() {
            cfg.public_key = id.public_key;
        }
        if cfg.vip6.is_none() {
            cfg.vip6 = id.vip6;
        }
        if cfg.device_type.is_none() {
            cfg.device_type = id.device_type;
        }
    }
    if let Some(ep) = parsed.endpoint.filter(|s| !s.trim().is_empty()) {
        let key = endpoint_kind_key(&ep);
        cfg.endpoints.entry(key.to_owned()).or_insert(ep);
    }
    Ok(resolve_peer_config(&cfg))
}

fn endpoint_kind_key(ep: &str) -> &'static str {
    if ep.starts_with("via://") {
        "via"
    } else if ep.starts_with("qmux://") || ep.starts_with("mux+unix://") {
        "qmux"
    } else if ep.starts_with("tcp://") {
        "tcp"
    } else if ep.starts_with("http://") || ep.starts_with("https://") {
        "http"
    } else if ep.starts_with("ssh://") {
        "ssh"
    } else if ep.starts_with("uds://") || ep.starts_with('/') {
        "uds"
    } else {
        "quic"
    }
}

fn resolve_peer_config(cfg: &PeerConfig) -> Option<ResolvedPeer> {
    let public_key = cfg
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|hex| match parse_hex_33(hex) {
            Ok(pk) => Some(pk),
            Err(err) => {
                warn!(peer = ?cfg.name, error = %err, "ignoring invalid peer public_key");
                None
            }
        });
    let static_secret = cfg
        .secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|hex| match parse_hex_32(hex) {
            Ok(secret) => Some(secret),
            Err(err) => {
                warn!(peer = ?cfg.name, error = %err, "ignoring invalid peer secret");
                None
            }
        });

    let derived_vip6 = public_key
        .as_ref()
        .map(|pk| Ipv6Addr::from(vip6_from_public_key(pk)));
    let vip6 = cfg
        .vip6
        .as_deref()
        .and_then(|s| s.trim().parse::<Ipv6Addr>().ok())
        .or(derived_vip6);
    let device_id = cfg
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| vip6.map(|ip| hex_encode(&ip.octets()[8..])));

    let name = cfg
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let domain = cfg
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let fqdn = match (&name, &domain) {
        (Some(n), Some(d)) if !n.contains('.') => Some(format!("{n}.{d}")),
        (Some(n), _) if n.contains('.') => Some(n.clone()),
        _ => None,
    };

    if name.is_none() && device_id.is_none() && vip6.is_none() && public_key.is_none() {
        return None;
    }

    let endpoint = select_best_endpoint(cfg);
    Some(ResolvedPeer {
        name,
        fqdn,
        device_id,
        vip6,
        public_key,
        endpoint,
        endpoints: cfg.endpoints.clone(),
        encoding: cfg.encoding.clone(),
        handshake: cfg.handshake.unwrap_or(true),
        device_type: cfg.device_type.clone(),
        static_secret,
    })
}

fn select_best_endpoint(cfg: &PeerConfig) -> Option<String> {
    let port = cfg.udp_port.unwrap_or(DEFAULT_QUIC_UDP_PORT);
    for key in ["quic", "via", "qmux", "udp", "udp6"] {
        if let Some(value) = cfg
            .endpoints
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(format_endpoint_value(key, value, &cfg.endpoints));
        }
    }
    if let Some(ipv4) = cfg.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if ipv4.contains(':') {
            return Some(format!("quic://{ipv4}"));
        }
        return Some(format!("quic://{ipv4}:{port}"));
    }
    if let Some(home) = cfg
        .home_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let scoped = match cfg
            .endpoints
            .get("udp6_iface")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(iface) if !home.contains('%') => format!("{home}%{iface}"),
            _ => home.to_owned(),
        };
        return Some(format!("quic://[{scoped}]:{port}"));
    }
    for key in ["uds", "tcp", "http", "ssh"] {
        if let Some(value) = cfg
            .endpoints
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(format_endpoint_value(key, value, &cfg.endpoints));
        }
    }
    None
}

fn format_endpoint_value(kind: &str, value: &str, all: &BTreeMap<String, String>) -> String {
    if value.contains("://") {
        return value.to_owned();
    }
    match kind {
        "quic" | "udp" => format!("quic://{value}"),
        "udp6" => {
            if value.starts_with('[') {
                format!("quic://{value}")
            } else if let Some(iface) = all
                .get("udp6_iface")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                && !value.contains('%')
            {
                format!("quic://[{value}%{iface}]:{DEFAULT_QUIC_UDP_PORT}")
            } else {
                format!("quic://[{value}]:{DEFAULT_QUIC_UDP_PORT}")
            }
        }
        "via" => format!("via://{value}"),
        "qmux" => format!("qmux://{value}"),
        "uds" => format!("uds://{value}"),
        "tcp" => format!("tcp://{value}"),
        "http" => format!("http://{value}"),
        "ssh" => format!("ssh://{value}"),
        _ => value.to_owned(),
    }
}

fn merge_peer(out: &mut Vec<ResolvedPeer>, incoming: ResolvedPeer, prefer_incoming: bool) {
    let existing = out.iter_mut().find(|peer| peers_same_identity(peer, &incoming));
    let Some(target) = existing else {
        out.push(incoming);
        return;
    };
    if prefer_incoming {
        if incoming.name.is_some() {
            target.name = incoming.name;
        }
        if incoming.fqdn.is_some() {
            target.fqdn = incoming.fqdn;
        }
        if incoming.device_id.is_some() {
            target.device_id = incoming.device_id;
        }
        if incoming.vip6.is_some() {
            target.vip6 = incoming.vip6;
        }
        if incoming.public_key.is_some() {
            target.public_key = incoming.public_key;
        }
        if incoming.endpoint.is_some() {
            target.endpoint = incoming.endpoint;
        }
        if incoming.encoding.is_some() {
            target.encoding = incoming.encoding;
        }
        if incoming.static_secret.is_some() {
            target.static_secret = incoming.static_secret;
        }
        if incoming.device_type.is_some() {
            target.device_type = incoming.device_type;
        }
        for (k, v) in incoming.endpoints {
            target.endpoints.insert(k, v);
        }
    } else {
        if target.name.is_none() {
            target.name = incoming.name;
        }
        if target.fqdn.is_none() {
            target.fqdn = incoming.fqdn;
        }
        if target.device_id.is_none() {
            target.device_id = incoming.device_id;
        }
        if target.vip6.is_none() {
            target.vip6 = incoming.vip6;
        }
        if target.public_key.is_none() {
            target.public_key = incoming.public_key;
        }
        if target.endpoint.is_none() {
            target.endpoint = incoming.endpoint;
        }
        if target.encoding.is_none() {
            target.encoding = incoming.encoding;
        }
        if target.static_secret.is_none() {
            target.static_secret = incoming.static_secret;
        }
        if target.device_type.is_none() {
            target.device_type = incoming.device_type;
        }
        for (k, v) in incoming.endpoints {
            target.endpoints.entry(k).or_insert(v);
        }
    }
}

fn peers_same_identity(a: &ResolvedPeer, b: &ResolvedPeer) -> bool {
    if a.public_key.is_some() && a.public_key == b.public_key {
        return true;
    }
    if let (Some(id_a), Some(id_b)) = (&a.device_id, &b.device_id)
        && id_a.eq_ignore_ascii_case(id_b)
    {
        return true;
    }
    if a.vip6.is_some() && a.vip6 == b.vip6 {
        return true;
    }
    if let (Some(fqdn_a), Some(fqdn_b)) = (&a.fqdn, &b.fqdn)
        && fqdn_a.eq_ignore_ascii_case(fqdn_b)
    {
        return true;
    }
    if let (Some(name_a), Some(name_b)) = (&a.name, &b.name)
        && name_a.eq_ignore_ascii_case(name_b)
        && a.public_key.is_none()
        && b.public_key.is_none()
    {
        return true;
    }
    false
}

fn normalize_endpoint_for_match(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(rest) = trimmed
        .strip_prefix("quic://")
        .or_else(|| trimmed.strip_prefix("udp://"))
    {
        return format!("quic://{}", add_default_quic_port(rest));
    }
    trimmed.to_ascii_lowercase()
}

fn add_default_quic_port(raw: &str) -> String {
    if raw.parse::<std::net::SocketAddr>().is_ok() {
        return raw.to_ascii_lowercase();
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => format!("{v4}:{DEFAULT_QUIC_UDP_PORT}"),
            IpAddr::V6(v6) => format!("[{v6}]:{DEFAULT_QUIC_UDP_PORT}"),
        };
    }
    raw.to_ascii_lowercase()
}

fn extract_endpoint_host(normalized: &str) -> Option<String> {
    let rest = normalized.strip_prefix("quic://")?;
    if let Ok(sock) = rest.parse::<std::net::SocketAddr>() {
        return Some(sock.ip().to_string());
    }
    if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, _) = bracketed.split_once(']')?;
        return Some(host.to_owned());
    }
    rest.rsplit_once(':').map(|(host, _)| host.to_owned())
}

fn extract_p256_compressed_pub(host_key: &PrivateKey) -> Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]> {
    let ecdsa = host_key.key_data().ecdsa()?;
    let secret = p256::SecretKey::from_slice(ecdsa.private_key_bytes()).ok()?;
    let point = secret.public_key().to_sec1_point(true);
    let bytes = point.as_bytes();
    bytes.try_into().ok()
}

fn random_nonce_32() -> Result<[u8; ASSOCIATION_RANDOM_LEN]> {
    let mut out = [0u8; ASSOCIATION_RANDOM_LEN];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| anyhow::anyhow!("failed to generate random QUIC association nonce"))?;
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    if trimmed.len() % 2 != 0 || !trimmed.is_ascii() {
        bail!("invalid hex length");
    }
    (0..trimmed.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&trimmed[i..i + 2], 16)
                .map_err(|e| anyhow::anyhow!("invalid hex byte: {e}"))
        })
        .collect()
}

fn parse_hex_32(text: &str) -> Result<[u8; 32]> {
    let bytes = hex_decode(text)?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32 bytes (64 hex chars)"))
}

fn parse_hex_33(text: &str) -> Result<[u8; PUBLIC_KEY_COMPRESSED_LEN]> {
    let bytes = hex_decode(text)?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 33 bytes (66 hex chars) compressed P-256 key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::load_or_generate_keys_save;

    #[test]
    fn identity_derives_deterministic_node_and_peer_keys_from_master_secret() {
        let dir = tempfile::tempdir().unwrap();
        let host_key = load_or_generate_keys_save(dir.path());
        let master = MasterSecret::from_bytes([0x42u8; 32]);
        let id = NodeQuicIdentity::new(&host_key, &master, None, None, true).unwrap();

        let local_pub = id.local_public_key().expect("P-256 compressed pubkey");
        assert!(local_pub[0] == 0x02 || local_pub[0] == 0x03);
        assert!(id.local_vip6().is_some());
        assert_eq!(id.local_device_id().unwrap().len(), 16);

        let peer_pub = [0x03u8; PUBLIC_KEY_COMPRESSED_LEN];
        let peer_node_secret = id.derive_peer_node_secret(&peer_pub).unwrap();
        let expected_root = master.prf(QUIC_CONTROL_ROOT_LABEL, b"");
        assert_eq!(
            peer_node_secret,
            derive_device_secret(&expected_root, &peer_pub).unwrap()
        );

        let peer = ResolvedPeer {
            name: Some("lora1".into()),
            fqdn: Some("lora1.mesh".into()),
            device_id: None,
            vip6: None,
            public_key: Some(peer_pub),
            endpoint: Some("quic://127.0.0.1:5228".into()),
            endpoints: BTreeMap::new(),
            encoding: None,
            handshake: true,
            device_type: None,
            static_secret: None,
        };
        let crypto = id.client_crypto_for_peer(&peer).unwrap().unwrap();
        assert_eq!(crypto.local_public_key, Some(local_pub));
        assert_eq!(
            crypto.send_api_key,
            Some(derive_peer_api_key(&peer_node_secret, &local_pub).unwrap())
        );

        // Public JSON must never include secret fields.
        let public = id.public_json();
        assert!(public.get("node_secret").is_none());
        assert!(public.get("control_root").is_none());
    }

    #[test]
    fn peer_registry_loads_managed_flat_and_discovery_records() {
        let dir = tempfile::tempdir().unwrap();
        let host_key = load_or_generate_keys_save(dir.path());
        let master = MasterSecret::from_bytes([0x11u8; 32]);
        let id = NodeQuicIdentity::new(&host_key, &master, None, None, false).unwrap();

        let devices_dir = dir.path().join("devices");
        let nodes_dir = dir.path().join("nodes");
        let disc_dir = dir.path().join("discovery");
        std::fs::create_dir_all(devices_dir.join("deadbeef01020304")).unwrap();
        std::fs::create_dir_all(&nodes_dir).unwrap();
        std::fs::create_dir_all(&disc_dir).unwrap();

        let peer1_pub = [0x02u8; PUBLIC_KEY_COMPRESSED_LEN];
        let peer1_vip = Ipv6Addr::from(vip6_from_public_key(&peer1_pub));
        let peer1_id = hex_encode(&peer1_vip.octets()[8..]);
        std::fs::write(
            devices_dir.join("deadbeef01020304/device.toml"),
            format!(
                r#"
generation = 1
[identity]
name = "lora1"
public_key = "{}"
vip6 = "{}"
device_type = "esp32c6"

[endpoints]
udp = "192.168.1.50:5228"
"#,
                hex_encode(&peer1_pub),
                peer1_vip
            ),
        )
        .unwrap();

        let peer2_pub = [0x03u8; PUBLIC_KEY_COMPRESSED_LEN];
        std::fs::write(
            nodes_dir.join("esp2.toml"),
            format!(
                r#"
name = "esp2"
domain = "lab"
public_key = "{}"
ipv4 = "10.0.0.22"
udp_port = 5228
"#,
                hex_encode(&peer2_pub)
            ),
        )
        .unwrap();

        // Discovery observation supplies a live endpoint for a record without static endpoints.
        std::fs::write(
            disc_dir.join("obs.json"),
            json!({
                "endpoint": "quic://10.0.0.99:5228",
                "identity": {
                    "name": "dyn1",
                    "public_key": hex_encode(&[0x02u8; 33]),
                }
            })
            .to_string(),
        )
        .unwrap();

        let reg = PeerRegistry::new(
            id,
            vec![],
            vec![devices_dir, nodes_dir, disc_dir],
            dir.path(),
            dir.path(),
        );

        // Resolve managed device by FQDN shorthand, bare name, device_id, VIP6, and endpoint.
        let p1 = reg.resolve("lora1.mesh").expect("resolve lora1.mesh");
        assert_eq!(p1.endpoint.as_deref(), Some("quic://192.168.1.50:5228"));
        assert_eq!(p1.public_key, Some(peer1_pub));
        assert_eq!(reg.resolve(&peer1_id).unwrap().name.as_deref(), Some("lora1"));
        assert_eq!(
            reg.resolve(&peer1_vip.to_string()).unwrap().name.as_deref(),
            Some("lora1")
        );
        assert_eq!(
            reg.resolve_by_endpoint("quic://192.168.1.50:5228")
                .unwrap()
                .name
                .as_deref(),
            Some("lora1")
        );

        // Resolve flat node record by explicit domain FQDN.
        let p2 = reg.resolve("esp2.lab").expect("resolve esp2.lab");
        assert_eq!(p2.endpoint.as_deref(), Some("quic://10.0.0.22:5228"));
        assert_eq!(p2.public_key, Some(peer2_pub));
    }
}
