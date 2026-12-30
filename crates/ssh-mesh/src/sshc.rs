/// SSH Client module using russh library.
///
/// Provides an SSH client with REST API for managing connections,
/// port forwarding (local and remote), and command execution.
/// Supports Trust-On-First-Use (TOFU) for server key verification.
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post},
};
use log::{error, info};
use russh::client;
use russh::keys::{Certificate, PrivateKey, PrivateKeyWithHashAlg, PublicKey as RusshPublicKey};
use russh::{ChannelMsg, Disconnect};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

// TODO: create a UDS for each connection, compatible with ssh client
// ControlPersist yes, ControlMaster auto, controlpath /tmp/ssh-%u-%n-%r@%h:%p

// ---------------------------------------------------------------------------
// Client Handler (TOFU key checking)
// ---------------------------------------------------------------------------

/// Holds forward metadata for cleanup/tracking.
#[derive(Debug, Clone, Serialize)]
pub struct ForwardInfo {
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    #[serde(default)]
    pub local_host: String, // Added for remote forwarding "to where"
    #[serde(rename = "type")]
    pub forward_type: String, // "local" or "remote"
}

/// A peer discovery entry, persisted as JSON under `discovery_dir`.
///
/// Created by TOFU on first connection or populated externally by DNS /
/// control-plane components. The format is intentionally extensible —
/// unknown fields are preserved on round-trip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryEntry {
    /// Logical hostname / peer name.
    pub host: String,
    /// Resolved IP address or network address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// Port number.
    pub port: u16,
    /// Server public key (OpenSSH one-line format).
    pub public_key: String,
    /// How this entry was discovered (e.g. `"tofu"`, `"dns"`, `"control-plane"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// ISO-8601 timestamp of first discovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_at: Option<String>,
}

/// Metadata about one SSH client connection.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionInfo {
    pub id: u64,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub forwards: Vec<ForwardInfo>,
}

/// russh client::Handler connects to a single client.
pub struct ClientHandler {
    /// Path to the JSON discovery file for this peer.
    discovery_file: Option<PathBuf>,
    /// Expected server keys (if provided or previously saved). Empty ⇒ TOFU.
    expected_keys: Vec<RusshPublicKey>,
    /// CA keys for validating server certificates.
    ca_keys: Arc<Vec<ssh_key::PublicKey>>,
    /// Shared forwards list to look up target for incoming channels.
    forwards: Arc<Mutex<Vec<ForwardInfo>>>,
    /// Hostname we are connecting to (used for certificate validation).
    host: String,
    /// Port we are connecting to (recorded in discovery entries).
    port: u16,
    /// Connection ID for identifying this connection in callbacks.
    conn_id: u64,
    /// Listeners to notify about incoming channels.
    listeners: Arc<Mutex<Vec<Arc<dyn SshClientListener>>>>,
    /// Trusted transports such as vsock/UDS skip server key checks.
    trust_server_key: bool,
    /// Canonical OpenSSH public key verified during handshake (None for trusted transports).
    verified_server_key: Arc<std::sync::Mutex<Option<String>>>,
}

impl client::Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if self.trust_server_key {
            return Ok(true);
        }

        // 1. If we have CA keys, check if the server key is signed by one of them.
        if !self.ca_keys.is_empty() {
            // If it's a certificate, validate it
            if let Some(cert) = server_public_key.certificate() {
                let key_str = cert
                    .to_openssh()
                    .context("Failed to serialize server certificate")?;
                info!("Server presented a certificate. Validating against CA keys.");
                // We use self.host as the "principal" to validate.
                match crate::auth::validate_certificate(&key_str, &self.host, &self.ca_keys).await {
                    Ok(res) => {
                        if let russh::server::Auth::Accept = res.status {
                            info!(
                                "Server certificate validated successfully for host {}",
                                self.host
                            );
                            *self.verified_server_key.lock().unwrap() =
                                server_public_key.public_key().to_openssh().ok();
                            return Ok(true);
                        } else {
                            error!("Server certificate validation failed: {}", res.comment);
                            // If certificate validation fails, we should probably reject,
                            // unless we want to fall back to TOFU/Key check?
                            // Usually if a cert is presented but valid fails, it's a hard error.
                            return Ok(false);
                        }
                    }
                    Err(e) => {
                        error!("Error during certificate validation: {}", e);
                        // Fallthrough to standard key check? Or fail?
                        // Let's fail for now if it looked like a cert.
                        return Ok(false);
                    }
                }
            }
        }

        // 2. Fallback to standard Expected Key / TOFU logic
        let server_pk = server_public_key.public_key();
        if !self.expected_keys.is_empty() {
            // Validate against known keys: compare OpenSSH string representation
            let actual_str = server_pk
                .to_openssh()
                .context("Failed to serialize server key")?;
            for expected in &self.expected_keys {
                let expected_str = expected
                    .to_openssh()
                    .context("Failed to serialize expected key")?;
                if expected_str == actual_str {
                    *self.verified_server_key.lock().unwrap() = Some(actual_str);
                    return Ok(true);
                }
            }
            error!(
                "Server key mismatch! None of {} expected keys matched",
                self.expected_keys.len()
            );
            Ok(false)
        } else {
            // TOFU: save the key for future connections
            let actual_str = server_pk
                .to_openssh()
                .context("Failed to serialize server key for TOFU persistence")?;
            if let Some(ref path) = self.discovery_file {
                let entry = DiscoveryEntry {
                    host: self.host.clone(),
                    addr: Some(self.host.clone()),
                    port: self.port,
                    public_key: actual_str.clone(),
                    source: Some("tofu".to_string()),
                    discovered_at: Some(
                        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    ),
                };
                let json = serde_json::to_string_pretty(&entry)
                    .context("Failed to serialize discovery entry")?;
                match std::fs::write(path, json) {
                    Ok(()) => {
                        info!(
                            "TOFU: Trusting server key on first use, saved to {:?}",
                            path
                        );
                    }
                    Err(e) => {
                        error!(
                            "TOFU: failed to persist discovery entry to {:?}: {}. \
                             Rejecting connection to avoid silent trust-on-every-use.",
                            path, e
                        );
                        return Ok(false);
                    }
                }
            } else {
                info!(
                    "TOFU: Trusting server key on first use (no discovery_dir configured, not persisted)"
                );
            }
            *self.verified_server_key.lock().unwrap() = Some(actual_str);
            Ok(true)
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        info!(
            "Forwarded-tcpip channel opened: {}:{} from {}:{}",
            connected_address, connected_port, originator_address, originator_port
        );

        let listeners = self.listeners.lock().await;
        if !listeners.is_empty() {
            let (s1, s2) = tokio::io::duplex(64 * 1024);
            let conn_id = self.conn_id;
            let host = connected_address.to_string();
            let port = connected_port as u16;

            reply.accept().await;

            if let Some(l) = listeners.first() {
                l.on_forwarded_tcpip(conn_id, &host, port, s1);
            }

            // Bridge s2 to SSH channel
            let mut channel = channel;
            let (mut reader, mut writer) = tokio::io::split(s2);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        r = reader.read(&mut buf) => {
                            match r {
                                Ok(0) => { let _ = channel.eof().await; break; }
                                Ok(n) => { if let Err(_) = channel.data(&buf[..n]).await { break; } }
                                Err(_) => break,
                            }
                        }
                        msg = channel.wait() => {
                            match msg {
                                Some(russh::ChannelMsg::Data { data }) => {
                                    if let Err(_) = writer.write_all(&data).await { break; }
                                }
                                Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => break,
                                _ => {}
                            }
                        }
                    }
                }
                let _ = channel.close().await;
            });
            return Ok(());
        }
        drop(listeners);

        // Find the matching forward configuration (Default behavior)
        let forwards = self.forwards.lock().await;
        let forward_info = match_remote_forward(&forwards, connected_address, connected_port as u16);

        if let Some(info) = forward_info {
            let target_host = info.local_host.clone();
            let target_port = info.local_port;

            info!(
                "Connecting forwarded channel to {}:{}",
                target_host, target_port
            );

            reply.accept().await;

            // Spawn a task to handle the connection effectively bridging the channel and local TCP
            tokio::spawn(async move {
                // Connect to the local target
                match TcpStream::connect(format!("{}:{}", target_host, target_port)).await {
                    Ok(tcp_stream) => {
                        let channel_stream = channel.into_stream();
                        crate::utils::bridge(channel_stream, tcp_stream, "Remote Forward").await;
                    }
                    Err(e) => {
                        error!(
                            "Failed to connect to local target {}:{}: {}",
                            target_host, target_port, e
                        );
                        let _ = channel.close().await;
                    }
                }
            });
            Ok(())
        } else {
            error!(
                "No remote forward found for port {}. Rejecting channel.",
                connected_port
            );
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// SSH Client Connection wrapper
// ---------------------------------------------------------------------------

/// One SSH client connection.
struct SshClientConnection {
    id: u64,
    host: String,
    port: u16,
    user: String,
    verified_server_key: Arc<std::sync::Mutex<Option<String>>>,
    session: Arc<Mutex<client::Handle<ClientHandler>>>,
    forwards: Arc<Mutex<Vec<ForwardInfo>>>,
    /// Abort handles for local forward listener tasks.
    _forward_tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Mux server for this connection (if mux_dir is configured).
    mux_server: Option<Arc<crate::mux::MuxServer>>,
}

fn normalize_bind_addr(addr: &str) -> String {
    let trimmed = addr.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

fn is_wildcard_bind(addr: &str) -> bool {
    matches!(addr, "" | "0.0.0.0" | "::" | "*")
}

fn is_loopback_bind(addr: &str) -> bool {
    matches!(addr, "localhost" | "127.0.0.1" | "::1")
}

fn match_remote_forward<'a>(
    forwards: &'a [ForwardInfo],
    connected_address: &str,
    connected_port: u16,
) -> Option<&'a ForwardInfo> {
    let connected = normalize_bind_addr(connected_address);
    let port_matches = |f: &&ForwardInfo| f.forward_type == "remote" && f.remote_port == connected_port;
    forwards
        .iter()
        .filter(port_matches)
        .find(|f| normalize_bind_addr(&f.remote_host) == connected)
        .or_else(|| {
            forwards
                .iter()
                .filter(port_matches)
                .find(|f| is_wildcard_bind(&normalize_bind_addr(&f.remote_host)))
        })
        .or_else(|| {
            if is_loopback_bind(&connected) {
                forwards
                    .iter()
                    .filter(port_matches)
                    .find(|f| normalize_bind_addr(&f.remote_host) == "localhost")
            } else {
                None
            }
        })
}

impl SshClientConnection {
    async fn info(&self) -> ConnectionInfo {
        ConnectionInfo {
            id: self.id,
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            forwards: self.forwards.lock().await.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// SSH Client Manager
// ---------------------------------------------------------------------------

pub trait SshClientListener: Send + Sync {
    fn on_forwarded_tcpip(
        &self,
        conn_id: u64,
        host: &str,
        port: u16,
        stream: tokio::io::DuplexStream,
    );
}

/// PTY settings for routed interactive shell sessions.
#[derive(Clone, Debug)]
pub struct ShellPty {
    pub term: String,
    pub col_width: u32,
    pub row_height: u32,
    pub pix_width: u32,
    pub pix_height: u32,
}

/// Manages multiple SSH client connections.
pub struct SshClientManager {
    connections: Mutex<HashMap<u64, SshClientConnection>>,
    next_id: Mutex<u64>,
    /// Private key used for client authentication (same as server key).
    private_key: Arc<PrivateKey>,
    /// Optional OpenSSH user certificate paired with `private_key`.
    certificate: Option<Certificate>,
    /// CA keys for verifying server certificates
    ca_keys: Arc<Vec<ssh_key::PublicKey>>,
    /// Optional path to an SSH config file (~/.ssh/config format).
    ssh_config_path: Option<PathBuf>,
    /// Optional directory for mux sockets.
    mux_dir: Option<PathBuf>,
    /// Directory for peer discovery entries (TOFU keys, DNS, control-plane).
    ///
    /// When set, TOFU server keys are persisted as JSON files here and
    /// external components may populate it with richer peer metadata.
    discovery_dir: Option<PathBuf>,
    pub(crate) listeners: Arc<Mutex<Vec<Arc<dyn SshClientListener>>>>,
}

impl SshClientManager {
    pub fn new(
        private_key: PrivateKey,
        ca_keys: Vec<ssh_key::PublicKey>,
        ssh_config_path: Option<PathBuf>,
        mux_dir: Option<PathBuf>,
    ) -> Self {
        Self::new_with_certificate(private_key, ca_keys, ssh_config_path, mux_dir, None)
    }

    pub fn new_with_certificate(
        private_key: PrivateKey,
        ca_keys: Vec<ssh_key::PublicKey>,
        ssh_config_path: Option<PathBuf>,
        mux_dir: Option<PathBuf>,
        certificate: Option<Certificate>,
    ) -> Self {
        Self {
            connections: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
            private_key: Arc::new(private_key),
            certificate,
            ca_keys: Arc::new(ca_keys),
            ssh_config_path,
            mux_dir,
            discovery_dir: None,
            listeners: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Set the directory used for peer discovery entries.
    pub fn with_discovery_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.discovery_dir = dir;
        self
    }

    /// Load server public keys from a discovery entry file.
    ///
    /// Reads JSON `DiscoveryEntry` format first. If the file does not exist
    /// or cannot be parsed, falls back to a legacy `.pub` file (bare OpenSSH
    /// key) at the same stem for backward compatibility.
    fn load_discovery_keys(path: &std::path::Path) -> Vec<RusshPublicKey> {
        if path.exists() {
            if let Ok(data) = std::fs::read_to_string(path) {
                // Try JSON discovery format
                if let Ok(entry) = serde_json::from_str::<DiscoveryEntry>(&data) {
                    if let Ok(k) = RusshPublicKey::from_openssh(&entry.public_key) {
                        return vec![k];
                    }
                }
                // Fall back: maybe it's a bare OpenSSH key (legacy format)
                if let Ok(k) = RusshPublicKey::from_openssh(data.trim()) {
                    return vec![k];
                }
            }
        }
        // Also try legacy .pub file at the same stem
        let legacy = path.with_extension("pub");
        if legacy.exists() {
            if let Ok(data) = std::fs::read_to_string(&legacy) {
                if let Ok(k) = RusshPublicKey::from_openssh(data.trim()) {
                    return vec![k];
                }
            }
        }
        vec![]
    }

    pub fn add_listener(&self, listener: Arc<dyn SshClientListener>) {
        let mut listeners = self.listeners.blocking_lock();
        listeners.push(listener);
    }

    /// Look up host configuration from the SSH config file.
    /// Returns (resolved_host, resolved_port, resolved_user) if found.
    fn lookup_ssh_config(&self, host: &str) -> Option<(String, u16, String)> {
        let path = self.ssh_config_path.as_ref()?;
        match ssh_config::parse_path(path, host) {
            Ok(cfg) => {
                let resolved_host = cfg.host().to_string();
                let resolved_port = cfg.port();
                let resolved_user = cfg.user();
                info!(
                    "SSH config for '{}': host={}, port={}, user={}",
                    host, resolved_host, resolved_port, resolved_user
                );
                Some((resolved_host, resolved_port, resolved_user))
            }
            Err(e) => {
                info!("No SSH config match for '{}': {}", host, e);
                None
            }
        }
    }

    /// List all hosts defined in the SSH config file.
    /// Uses `ssh_config::parse_ssh_config` to iterate over parsed host entries
    /// directly, skipping wildcard-only and negated patterns.
    pub fn list_config_hosts(&self) -> Vec<NodeConfig> {
        let path = match self.ssh_config_path.as_ref() {
            Some(p) => p,
            None => return Vec::new(),
        };

        let contents = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                error!("Failed to read SSH config {:?}: {}", path, e);
                return Vec::new();
            }
        };

        let ssh_config = ssh_config::parse_ssh_config(&contents);

        let mut hosts = Vec::new();
        for entry in &ssh_config.entries {
            for hp in &entry.host_patterns {
                // Skip wildcards and negated patterns
                if hp.negated
                    || hp.pattern == "*"
                    || hp.pattern.contains('*')
                    || hp.pattern.contains('?')
                {
                    continue;
                }
                let cfg = ssh_config.query(&hp.pattern);
                hosts.push(NodeConfig {
                    name: hp.pattern.clone(),
                    hostname: cfg.hostname.as_deref().unwrap_or(&hp.pattern).to_string(),
                    port: cfg.port.unwrap_or(22),
                    user: cfg.user.unwrap_or_default(),
                    public_keys: Vec::new(),
                });
            }
        }

        hosts
    }

    /// Connect to an SSH server with public key authentication.
    ///
    /// Uses the server's own private key for client authentication.
    ///
    /// * `host` / `port` – target SSH server
    /// * `user` – username
    /// * `server_key` – optional known server public key (OpenSSH format).
    ///   If empty and `discovery_dir` is set, TOFU: accept and save a
    ///   JSON [`DiscoveryEntry`] to `<discovery_dir>/<host>_<port>.json`.
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        user: &str,
        server_key: &str,
    ) -> Result<u64> {
        // Resolve host/port/user from SSH config if available
        let ssh_cfg = self.lookup_ssh_config(host);
        let (connect_host, connect_port, connect_user) =
            if let Some((cfg_host, cfg_port, cfg_user)) = ssh_cfg {
                // SSH config provides defaults; explicit caller values override
                let h = cfg_host;
                let p = if port != 0 { port } else { cfg_port };
                let u = if !user.is_empty() {
                    user.to_string()
                } else {
                    cfg_user
                };
                (h, p, u)
            } else {
                (host.to_string(), port, user.to_string())
            };

        let discovery_file = self
            .discovery_dir
            .as_ref()
            .map(|dir| dir.join(format!("{}_{}.json", connect_host, connect_port)));

        // Determine expected server key(s)
        let expected_keys = if !server_key.is_empty() {
            vec![
                RusshPublicKey::from_openssh(server_key)
                    .context("Failed to parse supplied server key")?,
            ]
        } else if let Some(ref path) = discovery_file {
            // Try loading a previously saved discovery entry (JSON)
            Self::load_discovery_keys(path)
        } else {
            vec![]
        };

        let forwards = Arc::new(Mutex::new(Vec::new()));

        let mut next_id_lock = self.next_id.lock().await;
        let id = *next_id_lock;
        *next_id_lock += 1;
        drop(next_id_lock);

        let verified_server_key = Arc::new(std::sync::Mutex::new(None));
        let handler = ClientHandler {
            discovery_file,
            expected_keys,
            ca_keys: self.ca_keys.clone(),
            forwards: forwards.clone(),
            host: connect_host.clone(),
            port: connect_port,
            conn_id: id,
            listeners: self.listeners.clone(),
            trust_server_key: false,
            verified_server_key: verified_server_key.clone(),
        };

        let config = Arc::new(client::Config {
            nodelay: true,
            ..Default::default()
        });

        let mut session =
            client::connect(config, (connect_host.as_str(), connect_port), handler).await?;

        let auth_res = if let Some(cert) = self.certificate.clone() {
            session
                .authenticate_openssh_cert(&connect_user, self.private_key.clone(), cert)
                .await?
        } else {
            let key_with_alg = PrivateKeyWithHashAlg::new(self.private_key.clone(), None);
            session
                .authenticate_publickey(&connect_user, key_with_alg)
                .await?
        };
        if auth_res != client::AuthResult::Success {
            anyhow::bail!("Authentication failed");
        }

        let session = Arc::new(Mutex::new(session));

        // Start mux server if mux_dir is configured
        let mux_server = if let Some(ref mux_dir) = self.mux_dir {
            let socket_path = crate::mux::mux_socket_path(mux_dir, &connect_user, host);
            match crate::mux::MuxServer::start(socket_path, session.clone()) {
                Ok(server) => Some(server),
                Err(e) => {
                    error!("Failed to start mux server: {}", e);
                    None
                }
            }
        } else {
            None
        };

        let conn = SshClientConnection {
            id,
            host: connect_host.clone(),
            port: connect_port,
            user: connect_user.clone(),
            verified_server_key,
            session,
            forwards,
            _forward_tasks: Vec::new(),
            mux_server,
        };

        self.connections.lock().await.insert(id, conn);
        info!(
            "SSH client connected to {}:{} as {} (id={})",
            connect_host, connect_port, connect_user, id
        );
        Ok(id)
    }

    /// List all active connections.
    pub async fn list_connections(&self) -> Vec<ConnectionInfo> {
        let conns = self.connections.lock().await;
        let mut infos = Vec::new();
        for c in conns.values() {
            infos.push(c.info().await);
        }
        infos
    }

    /// Disconnect a connection by id.
    pub async fn disconnect(&self, id: u64) -> Result<()> {
        let mut conns = self.connections.lock().await;
        if let Some(mut conn) = conns.remove(&id) {
            // Stop mux server first
            if let Some(ref mux) = conn.mux_server {
                mux.stop();
            }
            // Abort local forward listener tasks: they hold the bound local
            // sockets, and a reconnect must be able to re-add the same
            // forwards without EADDRINUSE.
            for task in conn._forward_tasks.drain(..) {
                task.abort();
            }
            let session = conn.session.lock().await;
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            info!("SSH client disconnected (id={})", id);
            Ok(())
        } else {
            anyhow::bail!("Connection {} not found", id);
        }
    }

    /// Resolve an existing live connection by `id`, or reuse/open one for
    /// `target_host` (honoring SSH config defaults when `target_port == 0` or
    /// `user` is empty).
    pub async fn resolve_or_connect(
        &self,
        id: Option<u64>,
        target_host: Option<&str>,
        target_port: u16,
        user: &str,
        server_key: &str,
    ) -> Result<u64> {
        let expected_server_key = if !server_key.trim().is_empty() {
            Some(
                RusshPublicKey::from_openssh(server_key.trim())
                    .context("Failed to parse supplied server key")?
                    .to_openssh()
                    .context("Failed to serialize expected server key")?,
            )
        } else {
            None
        };
        if let Some(id) = id.filter(|v| *v != 0) {
            let conns = self.connections.lock().await;
            let conn = conns
                .get(&id)
                .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;
            if let Some(ref expected) = expected_server_key {
                let actual = conn.verified_server_key.lock().unwrap();
                anyhow::ensure!(
                    actual.as_deref() == Some(expected.as_str()),
                    "Connection {} server key mismatch",
                    id
                );
            }
            return Ok(id);
        }
        let host = target_host
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("requires connection `id` or `target_host`")?;
        let (resolved_host, resolved_port, resolved_user) =
            if let Some((cfg_host, cfg_port, cfg_user)) = self.lookup_ssh_config(host) {
                let p = if target_port != 0 {
                    target_port
                } else {
                    cfg_port
                };
                let u = if !user.is_empty() {
                    user.to_string()
                } else {
                    cfg_user
                };
                (cfg_host, p, u)
            } else {
                let p = if target_port != 0 { target_port } else { 22 };
                (host.to_string(), p, user.to_string())
            };
        let candidates: Vec<u64> = {
            let conns = self.connections.lock().await;
            conns
                .values()
                .filter_map(|c| {
                    let host_ok = c.host == resolved_host && c.port == resolved_port;
                    let user_ok = resolved_user.is_empty() || c.user == resolved_user;
                    let key_ok = expected_server_key.is_none()
                        || c.verified_server_key.lock().unwrap().as_deref()
                            == expected_server_key.as_deref();
                    (host_ok && user_ok && key_ok).then_some(c.id)
                })
                .collect()
        };
        for existing_id in candidates {
            if self.is_alive(existing_id).await {
                return Ok(existing_id);
            }
            let _ = self.disconnect(existing_id).await;
        }
        self.connect(host, resolved_port, &resolved_user, server_key)
            .await
    }

    /// Add a local port forward bound to `bind_address` (defaults to `"127.0.0.1"`
    /// when empty) and return the actual bound local port.
    pub async fn add_local_forward_with_bind(
        &self,
        id: u64,
        bind_address: &str,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
    ) -> Result<u16> {
        let bind_addr = if bind_address.trim().is_empty() {
            "127.0.0.1"
        } else {
            bind_address.trim()
        };
        let mut conns = self.connections.lock().await;
        let conn = conns
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;

        let listener =
            tokio::net::TcpListener::bind(format!("{}:{}", bind_addr, local_port)).await?;
        let actual_port = listener.local_addr()?.port();

        let session = conn.session.clone();
        let rhost = remote_host.to_string();
        let rport = remote_port;

        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((tcp_stream, _peer)) => {
                        let session_clone = session.clone();
                        let rhost_clone = rhost.clone();
                        tokio::spawn(async move {
                            if let Err(e) =
                                handle_local_forward(tcp_stream, session_clone, &rhost_clone, rport)
                                    .await
                            {
                                error!("Local forward error: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        error!("Accept error on local forward: {}", e);
                        break;
                    }
                }
            }
        });

        let mut forwards = conn.forwards.lock().await;
        forwards.push(ForwardInfo {
            local_port: actual_port,
            remote_host: remote_host.to_string(),
            remote_port,
            local_host: bind_addr.to_string(),
            forward_type: "local".to_string(),
        });
        conn._forward_tasks.push(task);

        info!(
            "Local forward: {}:{} -> {}:{} (conn={})",
            bind_addr, actual_port, remote_host, remote_port, id
        );
        Ok(actual_port)
    }

    /// Add a local port forward.
    ///
    /// Listens on `127.0.0.1:local_port` locally; each connection is forwarded
    /// through the SSH tunnel to `remote_host:remote_port`.
    pub async fn add_local_forward(
        &self,
        id: u64,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
    ) -> Result<()> {
        self.add_local_forward_with_bind(id, "127.0.0.1", local_port, remote_host, remote_port)
            .await
            .map(|_| ())
    }

    /// Add a remote port forward bound on the server to `bind_address`
    /// (defaults to `"127.0.0.1"` when empty).
    pub async fn add_remote_forward_with_bind(
        &self,
        id: u64,
        bind_address: &str,
        remote_port: u16,
        local_host: &str,
        local_port: u16,
    ) -> Result<u32> {
        let bind_addr = if bind_address.trim().is_empty() {
            "127.0.0.1"
        } else {
            bind_address.trim()
        };
        let mut conns = self.connections.lock().await;
        let conn = conns
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;

        let actual_port = {
            let session = conn.session.lock().await;
            let port = session
                .tcpip_forward(bind_addr, remote_port as u32)
                .await
                .context("tcpip_forward failed")?;
            if port == 0 && remote_port != 0 {
                remote_port as u32
            } else {
                port
            }
        };

        let mut forwards = conn.forwards.lock().await;
        forwards.push(ForwardInfo {
            local_port,
            remote_host: bind_addr.to_string(),
            remote_port: actual_port as u16,
            local_host: local_host.to_string(),
            forward_type: "remote".to_string(),
        });

        info!(
            "Remote forward: {}:{} -> {}:{} (conn={})",
            bind_addr, actual_port, local_host, local_port, id
        );
        Ok(actual_port)
    }

    /// Add a remote port forward.
    ///
    /// Asks the SSH server to listen on `127.0.0.1:remote_port` and forward
    /// connections back through the tunnel.
    pub async fn add_remote_forward(
        &self,
        id: u64,
        remote_port: u16,
        local_host: &str,
        local_port: u16,
    ) -> Result<u32> {
        self.add_remote_forward_with_bind(id, "127.0.0.1", remote_port, local_host, local_port)
            .await
    }

    /// Open a remote SSH session channel matching ControlMaster mux semantics
    /// (optional PTY, subsystem, command exec, or interactive shell).
    pub async fn open_session_channel(
        &self,
        id: u64,
        spec: &ExecSessionSpec<'_>,
    ) -> Result<russh::Channel<client::Msg>> {
        let channel = {
            let conns = self.connections.lock().await;
            let conn = conns
                .get(&id)
                .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;
            let session = conn.session.lock().await;
            session.channel_open_session().await?
        };
        if spec.pty {
            let term = if spec.term.is_empty() {
                "xterm"
            } else {
                spec.term
            };
            let cols = if spec.col_width == 0 {
                80
            } else {
                spec.col_width
            };
            let rows = if spec.row_height == 0 {
                24
            } else {
                spec.row_height
            };
            channel
                .request_pty(false, term, cols, rows, 0, 0, &[])
                .await?;
        }
        if !spec.command.is_empty() {
            if spec.subsystem {
                channel.request_subsystem(true, spec.command).await?;
            } else {
                channel.exec(true, spec.command).await?;
            }
        } else {
            channel.request_shell(true).await?;
        }
        Ok(channel)
    }

    /// Run a remote SSH session bridged to 1 shared stdio/PTY FD or 3 separate
    /// `(stdin, stdout, stderr)` FDs received via `SCM_RIGHTS` (ControlMaster
    /// mux equivalent). Returns the remote exit code.
    pub async fn run_session_with_fds(
        &self,
        id: u64,
        spec: &ExecSessionSpec<'_>,
        mut fds: Vec<std::os::fd::OwnedFd>,
    ) -> Result<u32> {
        let (stdin_fd, stdout_fd, stderr_fd) = match fds.len() {
            1 => {
                let io_fd = fds.pop().unwrap();
                let stdout_dup = io_fd.try_clone().context("clone shared stdio fd")?;
                let stderr_dup = io_fd.try_clone().context("clone shared stdio fd for stderr")?;
                (io_fd, stdout_dup, stderr_dup)
            }
            3 => {
                let stderr_fd = fds.pop().unwrap();
                let stdout_fd = fds.pop().unwrap();
                let stdin_fd = fds.pop().unwrap();
                (stdin_fd, stdout_fd, stderr_fd)
            }
            other => anyhow::bail!("sshc_exec expects 1 or 3 SCM_RIGHTS FDs, got {other}"),
        };

        let mut channel = self.open_session_channel(id, spec).await?;
        let mut stdin = SessionFd::from_owned(stdin_fd)?;
        let mut stdout = SessionFd::from_owned(stdout_fd)?;
        let mut stderr = SessionFd::from_owned(stderr_fd)?;

        let mut buf = [0u8; 32768];
        let mut stdin_closed = false;
        let mut exit_code: u32 = 0;

        loop {
            tokio::select! {
                r = stdin.read_chunk(&mut buf), if !stdin_closed => {
                    match r {
                        Ok(0) => {
                            stdin_closed = true;
                            let _ = channel.eof().await;
                        }
                        Ok(n) => {
                            if channel.data(&buf[..n]).await.is_err() {
                                stdin_closed = true;
                            }
                        }
                        Err(_) => {
                            stdin_closed = true;
                            let _ = channel.eof().await;
                        }
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { ref data }) => {
                            let _ = stdout.write_all(data).await;
                        }
                        Some(ChannelMsg::ExtendedData { ref data, ext }) if ext == 1 => {
                            let _ = stderr.write_all(data).await;
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            exit_code = exit_status;
                        }
                        Some(ChannelMsg::Eof) => {}
                        Some(ChannelMsg::Close) | None => break,
                        _ => {}
                    }
                }
            }
        }
        let _ = channel.close().await;
        Ok(exit_code)
    }

    /// Execute a command on the remote server, returning `(stdout, stderr, exit_code)`.
    ///
    /// Deprecated: buffers unbounded `stdout`/`stderr` in memory. Prefer
    /// [`Self::run_session_with_fds`] (1 or 3 `SCM_RIGHTS` FDs) or
    /// [`Self::open_session_channel`] (streaming) for new callers.
    pub async fn exec(&self, id: u64, command: &str) -> Result<ExecResult> {
        let conns = self.connections.lock().await;
        let conn = conns
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;

        let mut channel = {
            let session = conn.session.lock().await;
            session.channel_open_session().await?
        };
        channel.exec(true, command).await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<u32> = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { ref data } => {
                    stdout.extend_from_slice(data);
                }
                ChannelMsg::ExtendedData { ref data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = Some(exit_status);
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }

        Ok(ExecResult {
            stdout: String::from_utf8_lossy(&stdout).to_string(),
            stderr: String::from_utf8_lossy(&stderr).to_string(),
            exit_code: exit_code.unwrap_or(0),
        })
    }

    /// Open a bidirectional stream to a remote host:port through the SSH tunnel.
    pub async fn open_stream(
        &self,
        id: u64,
        host: &str,
        port: u16,
    ) -> Result<tokio::io::DuplexStream> {
        let conns = self.connections.lock().await;
        let conn = conns
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;

        let mut channel = {
            let session = conn.session.lock().await;
            session
                .channel_open_direct_tcpip(host, port as u32, "127.0.0.1", 0)
                .await?
        };

        let (s1, s2) = tokio::io::duplex(64 * 1024);

        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(s2);
            let mut stream_closed = false;
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    r = reader.read(&mut buf), if !stream_closed => {
                        match r {
                            Ok(0) => {
                                stream_closed = true;
                                let _ = channel.eof().await;
                            }
                            Ok(n) => {
                                if let Err(_) = channel.data(&buf[..n]).await {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(russh::ChannelMsg::Data { ref data }) => {
                                if let Err(_) = writer.write_all(data).await {
                                    break;
                                }
                            }
                            Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            let _ = channel.close().await;
        });

        Ok(s1)
    }

    /// Open a bidirectional stream to a remote Unix domain socket through the SSH tunnel.
    pub async fn open_streamlocal(
        &self,
        id: u64,
        socket_path: &str,
    ) -> Result<tokio::io::DuplexStream> {
        let conns = self.connections.lock().await;
        let conn = conns
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;

        let mut channel = {
            let session = conn.session.lock().await;
            session.channel_open_direct_streamlocal(socket_path).await?
        };

        let (s1, s2) = tokio::io::duplex(64 * 1024);

        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(s2);
            let mut stream_closed = false;
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    r = reader.read(&mut buf), if !stream_closed => {
                        match r {
                            Ok(0) => {
                                stream_closed = true;
                                let _ = channel.eof().await;
                            }
                            Ok(n) => {
                                if channel.data(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(russh::ChannelMsg::Data { ref data }) => {
                                if writer.write_all(data).await.is_err() {
                                    break;
                                }
                            }
                            Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => break,
                            _ => {}
                        }
                    }
                }
            }
            let _ = channel.close().await;
        });

        Ok(s1)
    }

    /// Open a remote shell as a bidirectional stream through the SSH tunnel.
    pub async fn open_shell(&self, id: u64) -> Result<tokio::io::DuplexStream> {
        self.open_shell_with_pty(id, None).await
    }

    /// Open a remote shell as a bidirectional stream with optional PTY settings.
    pub async fn open_shell_with_pty(
        &self,
        id: u64,
        pty: Option<ShellPty>,
    ) -> Result<tokio::io::DuplexStream> {
        let conns = self.connections.lock().await;
        let conn = conns
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("Connection {} not found", id))?;

        let mut channel = {
            let session = conn.session.lock().await;
            session.channel_open_session().await?
        };
        if let Some(pty) = pty {
            channel
                .request_pty(
                    false,
                    &pty.term,
                    pty.col_width,
                    pty.row_height,
                    pty.pix_width,
                    pty.pix_height,
                    &[],
                )
                .await?;
        }
        channel.request_shell(true).await?;

        let (s1, s2) = tokio::io::duplex(64 * 1024);

        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(s2);
            let mut stream_closed = false;
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    r = reader.read(&mut buf), if !stream_closed => {
                        match r {
                            Ok(0) => {
                                stream_closed = true;
                                let _ = channel.eof().await;
                            }
                            Ok(n) => {
                                if channel.data(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(russh::ChannelMsg::Data { ref data }) => {
                                if writer.write_all(data).await.is_err() {
                                    break;
                                }
                            }
                            Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => break,
                            _ => {}
                        }
                    }
                }
            }
            let _ = channel.close().await;
        });

        Ok(s1)
    }

    /// Connect to an SSH server using a `SshClientConfig`.
    ///
    /// Resolves hostname from the config name if not explicitly set.
    /// Uses the `keys` list for host key verification; falls back to TOFU
    /// if no keys are specified. Sets up local and remote forwards.
    ///
    /// Returns the connection ID on success.
    pub async fn connect_with_config(
        &self,
        name: &str,
        cfg: &crate::SshClientConfig,
    ) -> Result<u64> {
        let connect_host = cfg.hostname.as_deref().unwrap_or(name).to_string();
        let connect_port = cfg.port;
        let connect_user = if cfg.user.is_empty() {
            "root".to_string()
        } else {
            cfg.user.clone()
        };

        let discovery_file = self
            .discovery_dir
            .as_ref()
            .map(|dir| dir.join(format!("{}_{}.json", connect_host, connect_port)));

        // Parse expected host keys from config
        let mut expected_keys = Vec::new();
        for key_str in &cfg.keys {
            match RusshPublicKey::from_openssh(key_str) {
                Ok(k) => expected_keys.push(k),
                Err(e) => {
                    error!(
                        "Failed to parse host key for '{}': {} - {}",
                        name, key_str, e
                    );
                }
            }
        }

        // If no keys configured, try discovery file
        if expected_keys.is_empty() {
            if let Some(ref path) = discovery_file {
                expected_keys = Self::load_discovery_keys(path);
            }
        }

        let forwards = Arc::new(Mutex::new(Vec::new()));

        let mut next_id_lock = self.next_id.lock().await;
        let id = *next_id_lock;
        *next_id_lock += 1;
        drop(next_id_lock);

        let verified_server_key = Arc::new(std::sync::Mutex::new(None));
        let mut handler = ClientHandler {
            discovery_file,
            expected_keys,
            ca_keys: self.ca_keys.clone(),
            forwards: forwards.clone(),
            host: connect_host.clone(),
            port: connect_port,
            conn_id: id,
            listeners: self.listeners.clone(),
            trust_server_key: false,
            verified_server_key: verified_server_key.clone(),
        };

        let transport = cfg.transport.to_ascii_lowercase();
        let session = match transport.as_str() {
            "tcp" | "" => {
                let config = Arc::new(client::Config {
                    nodelay: true,
                    ..Default::default()
                });
                let mut session =
                    client::connect(config, (connect_host.as_str(), connect_port), handler).await?;

                let auth_res = if let Some(cert) = self.certificate.clone() {
                    session
                        .authenticate_openssh_cert(&connect_user, self.private_key.clone(), cert)
                        .await?
                } else {
                    let key_with_alg = PrivateKeyWithHashAlg::new(self.private_key.clone(), None);
                    session
                        .authenticate_publickey(&connect_user, key_with_alg)
                        .await?
                };
                if auth_res != client::AuthResult::Success {
                    anyhow::bail!("Authentication failed for '{}'", name);
                }
                session
            }
            "vsock" => {
                handler.trust_server_key = true;
                let vsock_port = cfg.vsock_port.unwrap_or(connect_port as u32);
                #[cfg(target_os = "linux")]
                let vsock_cid = cfg
                    .vsock_cid
                    .unwrap_or(crate::trusted_transport::VMADDR_CID_HOST);
                #[cfg(not(target_os = "linux"))]
                let vsock_cid = cfg.vsock_cid.unwrap_or(2);
                let mut stream =
                    crate::trusted_transport::VsockStream::connect(vsock_cid, vsock_port)
                        .await
                        .with_context(|| {
                            format!(
                                "connect trusted vsock cid={} port={} for '{}'",
                                vsock_cid, vsock_port, name
                            )
                        })?;
                crate::trusted_transport::apply_client_line_handshake(
                    &mut stream,
                    cfg,
                    &connect_user,
                    connect_port,
                    name,
                )
                .await?;
                let config = Arc::new(crate::trusted_transport::trusted_client_config());
                let mut session = client::connect_stream(config, stream, handler).await?;
                let auth_res = session.authenticate_none(&connect_user).await?;
                if auth_res != client::AuthResult::Success {
                    anyhow::bail!("Trusted vsock none-auth failed for '{}'", name);
                }
                session
            }
            "uds" | "unix" => {
                handler.trust_server_key = true;
                let socket_path = cfg.uds_path.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("Client '{}' uses transport=uds without uds_path", name)
                })?;
                let mut stream = crate::trusted_transport::connect_trusted_uds(socket_path).await?;
                crate::trusted_transport::apply_client_line_handshake(
                    &mut stream,
                    cfg,
                    &connect_user,
                    connect_port,
                    name,
                )
                .await?;
                let config = Arc::new(crate::trusted_transport::trusted_client_config());
                let mut session = client::connect_stream(config, stream, handler).await?;
                let auth_res = session.authenticate_none(&connect_user).await?;
                if auth_res != client::AuthResult::Success {
                    anyhow::bail!("Trusted UDS none-auth failed for '{}'", name);
                }
                session
            }
            other => {
                anyhow::bail!(
                    "Unsupported client transport '{}' for '{}'; expected tcp, vsock, or uds",
                    other,
                    name
                );
            }
        };

        let session = Arc::new(Mutex::new(session));

        // Start mux server if mux_dir is configured
        let mux_server = if let Some(ref mux_dir) = self.mux_dir {
            let socket_path = crate::mux::mux_socket_path(mux_dir, &connect_user, name);
            match crate::mux::MuxServer::start(socket_path, session.clone()) {
                Ok(server) => Some(server),
                Err(e) => {
                    error!("Failed to start mux server for '{}': {}", name, e);
                    None
                }
            }
        } else {
            None
        };

        let conn = SshClientConnection {
            id,
            host: connect_host.clone(),
            port: connect_port,
            user: connect_user.clone(),
            verified_server_key,
            session,
            forwards,
            _forward_tasks: Vec::new(),
            mux_server,
        };

        self.connections.lock().await.insert(id, conn);
        info!(
            "SSH client '{}' connected to {}:{} as {} (id={})",
            name, connect_host, connect_port, connect_user, id
        );

        // Set up local forwards
        for lf in &cfg.local_forward {
            if let Err(e) = self
                .add_local_forward_with_bind(id, &lf.bind_address, lf.port, &lf.host, lf.host_port)
                .await
            {
                error!(
                    "Failed to add local forward {}:{} -> {}:{} for '{}': {}",
                    lf.bind_address, lf.port, lf.host, lf.host_port, name, e
                );
            }
        }

        // Set up remote forwards
        for rf in &cfg.remote_forward {
            if let Err(e) = self
                .add_remote_forward_with_bind(id, &rf.bind_address, rf.port, &rf.host, rf.host_port)
                .await
            {
                error!(
                    "Failed to add remote forward {}:{} -> {}:{} for '{}': {}",
                    rf.bind_address, rf.port, rf.host, rf.host_port, name, e
                );
            }
        }

        Ok(id)
    }

    /// Check if a connection is still alive by executing a no-op.
    pub async fn is_alive(&self, id: u64) -> bool {
        let conns = self.connections.lock().await;
        if let Some(conn) = conns.get(&id) {
            let session = conn.session.lock().await;
            // Try opening and immediately closing a session channel
            match session.channel_open_session().await {
                Ok(channel) => {
                    let _ = channel.close().await;
                    true
                }
                Err(_) => false,
            }
        } else {
            false
        }
    }
}

/// Start all configured SSH client connections from `MeshNodeConfig.clients`.
///
/// For each entry, spawns a task that connects and (optionally) keeps the
/// connection alive with automatic reconnection.
pub async fn start_configured_clients(
    manager: Arc<SshClientManager>,
    clients: std::collections::HashMap<String, crate::SshClientConfig>,
) {
    for (name, cfg) in clients {
        let manager = manager.clone();
        let name = name.clone();
        let cfg = cfg.clone();

        tokio::spawn(async move {
            if cfg.keep_alive {
                // Keep-alive loop: connect, monitor, reconnect on failure.
                let interval = std::time::Duration::from_secs(if cfg.reconnect_interval_secs > 0 {
                    cfg.reconnect_interval_secs
                } else {
                    5
                });

                loop {
                    info!("Connecting to configured client '{}'...", name);
                    match manager.connect_with_config(&name, &cfg).await {
                        Ok(id) => {
                            info!("Client '{}' connected (id={}), monitoring...", name, id);
                            // Monitor the connection
                            loop {
                                tokio::time::sleep(interval).await;
                                if !manager.is_alive(id).await {
                                    info!(
                                        "Client '{}' (id={}) connection lost, reconnecting...",
                                        name, id
                                    );
                                    let _ = manager.disconnect(id).await;
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            error!("Failed to connect to '{}': {}", name, e);
                        }
                    }
                    info!("Retrying '{}' in {} seconds...", name, interval.as_secs());
                    tokio::time::sleep(interval).await;
                }
            } else {
                // One-shot connection, no reconnect.
                info!("Connecting to configured client '{}' (one-shot)...", name);
                match manager.connect_with_config(&name, &cfg).await {
                    Ok(id) => {
                        info!("Client '{}' connected (id={})", name, id);
                    }
                    Err(e) => {
                        error!("Failed to connect to '{}': {}", name, e);
                    }
                }
            }
        });
    }
}

/// Handles one local-forward connection by piping TCP⇄SSH channel.
pub async fn handle_local_forward(
    mut tcp_stream: TcpStream,
    session: Arc<Mutex<client::Handle<ClientHandler>>>,
    remote_host: &str,
    remote_port: u16,
) -> Result<()> {
    let mut channel = {
        let session_guard = session.lock().await;
        session_guard
            .channel_open_direct_tcpip(remote_host, remote_port as u32, "127.0.0.1", 0)
            .await?
    };

    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            // TCP → SSH
            r = tcp_stream.read(&mut buf) => {
                match r {
                    Ok(0) => {
                        let _ = channel.close().await;
                        break;
                    }
                    Ok(n) => channel.data(&buf[..n]).await?,
                    Err(e) => return Err(e.into()),
                }
            }
            // SSH → TCP
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Data { ref data }) => {
                        tcp_stream.write_all(data).await?;
                    }
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// REST API types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize)]
pub struct ConnectRequest {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Optional server public key (OpenSSH format). If empty, TOFU.
    #[serde(default)]
    pub server_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConnectResponse {
    pub id: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct LocalForwardRequest {
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct RemoteForwardRequest {
    pub remote_port: u16,
    pub local_host: String,
    pub local_port: u16,
}

// Add local_host to ForwardInfo to support tracking remote forwards properly
// Update ForwardInfo definition (need to do this first or in same step)

#[derive(Debug, Deserialize, Serialize)]
pub struct RemoteForwardResponse {
    pub actual_port: u32,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ExecRequest {
    pub command: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: u32,
}

/// A node configuration entry, typically loaded from SSH config or config files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// The alias name from the `Host` directive.
    pub name: String,
    /// The resolved hostname (from `Hostname` or same as name).
    pub hostname: String,
    /// The resolved port (from `Port` or default 22).
    pub port: u16,
    /// The resolved user (from `User` or system default).
    pub user: String,
    /// Public keys associated with this node (OpenSSH format).
    #[serde(default)]
    pub public_keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// REST API Handlers
// ---------------------------------------------------------------------------

/// Parameters for opening a ControlMaster-equivalent SSH session channel.
#[derive(Clone, Debug)]
pub struct ExecSessionSpec<'a> {
    /// Command to execute, or subsystem name when `subsystem` is true; empty opens a shell.
    pub command: &'a str,
    pub pty: bool,
    pub subsystem: bool,
    pub term: &'a str,
    pub col_width: u32,
    pub row_height: u32,
}

enum SessionFd {
    Async(tokio::io::unix::AsyncFd<std::fs::File>),
    Regular(std::fs::File),
}

impl SessionFd {
    fn from_owned(fd: std::os::fd::OwnedFd) -> Result<Self> {
        use std::os::fd::AsRawFd;
        let raw = fd.as_raw_fd();
        let is_regular = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            libc::fstat(raw, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        };
        let file = std::fs::File::from(fd);
        if is_regular {
            return Ok(Self::Regular(file));
        }
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags >= 0 && (flags & libc::O_NONBLOCK) == 0 {
                let _ = libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        // SAFETY: `AsyncFd` takes exclusive ownership of `file` and deregisters it before closing.
        match unsafe { tokio::io::unix::AsyncFd::register(file) } {
            Ok(afd) => Ok(Self::Async(afd)),
            Err(e) => Err(e).context("register fd with async reactor"),
        }
    }

    async fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Read;
        match self {
            Self::Regular(file) => loop {
                match file.read(buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    other => return other,
                }
            },
            Self::Async(afd) => loop {
                let mut guard = afd.readable().await?;
                match guard.try_io(|inner| inner.get_ref().read(buf)) {
                    Ok(Ok(n)) => return Ok(n),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            },
        }
    }

    async fn write_all(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        match self {
            Self::Regular(file) => file.write_all(data),
            Self::Async(afd) => {
                while !data.is_empty() {
                    let mut guard = afd.writable().await?;
                    match guard.try_io(|inner| inner.get_ref().write(data)) {
                        Ok(Ok(0)) => {
                            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
                        }
                        Ok(Ok(n)) => data = &data[n..],
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Ok(Err(e)) => return Err(e),
                        Err(_would_block) => continue,
                    }
                }
                Ok(())
            }
        }
    }
}

/// Build the deprecated manual SSH client REST API router.
///
/// All manual `sshc` REST endpoints (including buffered `/connections/:id/exec`)
/// are deprecated in favor of auto-translated JSON-to-FVal calls against
/// `proto/ssh-mesh.proto` (`sshc_connect`, `sshc_exec`, `sshc_forward`).
#[deprecated(
    note = "Manual sshc REST API is deprecated; migrate to auto-translated FVal RPCs in proto/ssh-mesh.proto"
)]
pub fn sshc_routes(manager: Arc<SshClientManager>) -> Router {
    Router::new()
        .route("/connect", post(handle_connect))
        .route("/connections", get(handle_list_connections))
        .route("/connections/:id", delete(handle_disconnect))
        .route(
            "/connections/:id/forward/local",
            post(handle_add_local_forward),
        )
        .route(
            "/connections/:id/forward/remote",
            post(handle_add_remote_forward),
        )
        .route("/connections/:id/exec", post(sshc_handle_exec))
        .route("/config/hosts", get(handle_list_config_hosts))
        .with_state(manager)
}

/// List all hosts from the SSH config file.
async fn handle_list_config_hosts(
    State(manager): State<Arc<SshClientManager>>,
) -> impl IntoResponse {
    let hosts = manager.list_config_hosts();
    (StatusCode::OK, Json(hosts))
}

/// Connect to a remote SSH server.
///
/// * `req` — Connection parameters (host, port, user, optional server_key).
async fn handle_connect(
    State(manager): State<Arc<SshClientManager>>,
    Json(req): Json<ConnectRequest>,
) -> impl IntoResponse {
    match manager
        .connect(&req.host, req.port, &req.user, &req.server_key)
        .await
    {
        Ok(id) => (StatusCode::OK, Json(serde_json::json!({"id": id}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// List all active SSH client connections.
async fn handle_list_connections(
    State(manager): State<Arc<SshClientManager>>,
) -> impl IntoResponse {
    let conns = manager.list_connections().await;
    (StatusCode::OK, Json(conns))
}

/// Disconnect an SSH client connection by ID.
///
/// * `id` — Connection ID to disconnect.
async fn handle_disconnect(
    State(manager): State<Arc<SshClientManager>>,
    AxumPath(id): AxumPath<u64>,
) -> impl IntoResponse {
    match manager.disconnect(id).await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({"status": "disconnected"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// Add a local port forward to a connection.
///
/// * `id` — Connection ID.
/// * `req` — Local port, remote host, and remote port.
async fn handle_add_local_forward(
    State(manager): State<Arc<SshClientManager>>,
    AxumPath(id): AxumPath<u64>,
    Json(req): Json<LocalForwardRequest>,
) -> impl IntoResponse {
    match manager
        .add_local_forward(id, req.local_port, &req.remote_host, req.remote_port)
        .await
    {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"status": "ok"}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// Add a remote port forward to a connection.
///
/// * `id` — Connection ID.
/// * `req` — Remote port, local host, and local port.
async fn handle_add_remote_forward(
    State(manager): State<Arc<SshClientManager>>,
    AxumPath(id): AxumPath<u64>,
    Json(req): Json<RemoteForwardRequest>,
) -> impl IntoResponse {
    match manager
        .add_remote_forward(id, req.remote_port, &req.local_host, req.local_port)
        .await
    {
        Ok(port) => (
            StatusCode::OK,
            Json(serde_json::json!({"actual_port": port})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// Execute a command on a remote SSH connection.
///
/// Deprecated: buffers unbounded `stdout`/`stderr` in memory. Migrate to the
/// `sshc_exec` FVal RPC (3-FD, 1-FD, or stream mode) in `proto/ssh-mesh.proto`.
///
/// * `id` — Connection ID.
/// * `req` — Command to execute.
async fn sshc_handle_exec(
    State(manager): State<Arc<SshClientManager>>,
    AxumPath(id): AxumPath<u64>,
    Json(req): Json<ExecRequest>,
) -> impl IntoResponse {
    match manager.exec(id, &req.command).await {
        Ok(result) => (
            StatusCode::OK,
            [(axum::http::header::HeaderName::from_static("deprecation"), "true")],
            Json(result),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(axum::http::header::HeaderName::from_static("deprecation"), "true")],
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remote(bind: &str, remote_port: u16, local_host: &str, local_port: u16) -> ForwardInfo {
        ForwardInfo {
            local_port,
            remote_host: bind.to_string(),
            remote_port,
            local_host: local_host.to_string(),
            forward_type: "remote".to_string(),
        }
    }

    #[test]
    fn match_remote_forward_distinguishes_binds_on_same_port() {
        let forwards = vec![
            remote("127.0.0.1", 8080, "127.0.0.1", 9001),
            remote("127.0.0.2", 8080, "127.0.0.1", 9002),
        ];
        assert_eq!(
            match_remote_forward(&forwards, "127.0.0.1", 8080).map(|f| f.local_port),
            Some(9001)
        );
        assert_eq!(
            match_remote_forward(&forwards, "127.0.0.2", 8080).map(|f| f.local_port),
            Some(9002)
        );
        assert!(match_remote_forward(&forwards, "127.0.0.3", 8080).is_none());
    }

    #[test]
    fn match_remote_forward_prefers_exact_over_wildcard_and_supports_localhost_alias() {
        let wildcard_and_exact = vec![
            remote("0.0.0.0", 8080, "127.0.0.1", 9000),
            remote("127.0.0.1", 8080, "127.0.0.1", 9001),
            remote("::", 8081, "127.0.0.1", 9002),
            remote("", 8082, "127.0.0.1", 9003),
        ];
        assert_eq!(
            match_remote_forward(&wildcard_and_exact, "127.0.0.1", 8080).map(|f| f.local_port),
            Some(9001)
        );
        assert_eq!(
            match_remote_forward(&wildcard_and_exact, "10.0.0.5", 8080).map(|f| f.local_port),
            Some(9000)
        );
        assert_eq!(
            match_remote_forward(&wildcard_and_exact, "[::1]", 8081).map(|f| f.local_port),
            Some(9002)
        );
        assert_eq!(
            match_remote_forward(&wildcard_and_exact, "127.0.0.1", 8082).map(|f| f.local_port),
            Some(9003)
        );

        let localhost_only = vec![remote("localhost", 9090, "127.0.0.1", 7000)];
        assert_eq!(
            match_remote_forward(&localhost_only, "127.0.0.1", 9090).map(|f| f.local_port),
            Some(7000)
        );
        assert_eq!(
            match_remote_forward(&localhost_only, "::1", 9090).map(|f| f.local_port),
            Some(7000)
        );
        assert_eq!(
            match_remote_forward(&localhost_only, "LOCALHOST", 9090).map(|f| f.local_port),
            Some(7000)
        );
        assert!(match_remote_forward(&localhost_only, "10.0.0.5", 9090).is_none());
    }
}
