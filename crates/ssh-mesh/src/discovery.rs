//! Control-plane discovery client and live peer inventory for `ssh-mesh`.
//!
//! `ssh-mesh` does not own Wi-Fi radios, UART/serial ports, or raw L2 multicast
//! sockets — those belong to `lmesh` / `mesh-uart` at the hardware edge.
//! Instead, `ssh-mesh` maintains a local verified peer database ([`DiscoveryInventory`])
//! and syncs observations from configured discovery servers (such as local `lmesh`
//! over UDS/qmux, a remote `ssh-mesh` gateway, or any other `discovery.nodes`
//! endpoint), merging verified identities into [`crate::peers::PeerRegistry`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use fval::wire::{Decoder as WireDecoder, Encoder as WireEncoder, op as wire_op};
use mesh::mesh_api::envelope::{self as api_envelope, Name as ApiName};
use mesh::tagged::{NameOrTag, TaggedRecord};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use quic_link::{PUBLIC_KEY_COMPRESSED_LEN, vip6_from_public_key};
use ring::digest::{SHA256, digest as sha256_digest};
use russh::keys::PrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::debug;

/// Component ID for discovery/presence records (`dmesh_discovery::announce::ANNOUNCE_COMPONENT`).
pub const DISCOVERY_COMPONENT: u64 = 6;
/// Method ID for presence announce datagrams (`ANNOUNCE_DISCOVERY`).
pub const ANNOUNCE_METHOD: u64 = 2;
/// Method ID for the shared observation stream (`discovery.nodes`).
pub const DISCOVERY_NODES_METHOD: u64 = 9;
/// Method ID for active discovery trigger (`discovery.active`).
pub const DISCOVERY_ACTIVE_METHOD: u64 = 10;
/// Canonical terminal wire map `{0: 0}` ending a `discovery.nodes` stream.
pub const DISCOVERY_NODES_END: &[u8] = &[wire_op::MAP, 0x00, 0x00, wire_op::BREAK];
/// Maximum `discovery.nodes` window accepted on the wire (matches `dmesh_discovery`).
pub const MAX_DISCOVERY_DURATION_MS: u32 = 300_000;
/// Environment variable overriding configured discovery servers (comma-separated).
pub const ENV_DISCOVERY_SERVERS: &str = "SSH_MESH_DISCOVERY_SERVERS";
/// Environment variable overriding the local discovery database directory.
pub const ENV_DISCOVERY_DIR: &str = "SSH_MESH_DISCOVERY_DIR";
/// Shared cross-service discovery directory env var read by both `ssh-mesh` and `lmesh`.
pub const ENV_DMESH_DISCOVERY_DIR: &str = "DMESH_DISCOVERY_DIR";

const FIELD_DEVICE_ID: u64 = 1;
const FIELD_UPTIME_SECS: u64 = 2;
const FIELD_PUBLIC_KEY: u64 = 5;
const FIELD_SIGNATURE: u64 = 6;
const FIELD_DEVICE_CLASS: u64 = 7;
const FIELD_PROBE_CAPABILITIES: u64 = 8;
const FIELD_DEVICE_NAME: u64 = 9;
const FIELD_NETWORK_NAME: u64 = 10;
const FIELD_STA_LINK_LOCAL_V6: u64 = 11;
const FIELD_WIFI_CHANNEL: u64 = 13;
const FIELD_UDP_PORT: u64 = 14;
const FIELD_UDP_LINK_LOCAL_V6: u64 = 15;
const FIELD_DEVICE_DOMAIN: u64 = 16;
const FIELD_RECOVERY: u64 = 17;

/// Discovery server and local database settings in [`crate::MeshNodeConfig`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Discovery server endpoints speaking `discovery.nodes` (e.g.
    /// `qmux:///run/mesh/lmesh/mesh.mux.sock`, `/run/mesh/lmesh/mesh.sock.fval`,
    /// `quic://host:5228`, `qmux://host:5229`, `via://...`, or a peer FQDN).
    ///
    /// When empty (and `SSH_MESH_DISCOVERY_SERVERS` is unset), defaults to the local
    /// `lmesh` service socket if present.
    #[serde(default)]
    pub servers: Vec<String>,
    /// When `true` and `servers` is empty, skip probing the default local `lmesh` socket.
    #[serde(default)]
    pub disable_default_servers: bool,
    /// Optional directory where verified discovery observations are persisted as `<id>.json`
    /// and same-UID local observers (e.g. `lmesh`) may write `<dir>/<writer>/<id>.json`.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// When `true`, `peers.resolve` and egress forwarding run an on-demand discovery scan
    /// automatically if the destination is not found in the local catalog or discovery DB.
    #[serde(default)]
    pub auto_discover_on_miss: bool,
}

/// Decoded bearer-neutral DMesh presence announce (`{1:6, 2:2, 5:{...}}`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnounceRecord {
    pub kind: u64,
    pub id: Option<u64>,
    pub device_id: Vec<u8>,
    pub uptime_secs: u32,
    pub device_class: u8,
    pub probe_capabilities: u32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub device_name: Option<String>,
    pub device_domain: Option<String>,
    pub network_name: Option<String>,
    pub wifi_channel: u8,
    pub sta_link_local_v6: Option<[u8; 16]>,
    pub udp_port: u16,
    pub udp_link_local_v6: Option<[u8; 16]>,
    pub recovery: bool,
}

impl AnnounceRecord {
    pub fn has_identity(&self) -> bool {
        !self.public_key.is_empty() || !self.signature.is_empty()
    }

    pub fn compressed_public_key(&self) -> Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]> {
        self.public_key.as_slice().try_into().ok()
    }

    pub fn vip6(&self) -> Option<Ipv6Addr> {
        self.compressed_public_key()
            .map(|pk| Ipv6Addr::from(vip6_from_public_key(&pk)))
    }

    /// Canonical 16-hex device ID derived from the VIP6 suffix when a compressed P-256 key
    /// is present, or from the first 8 bytes of `device_id`.
    pub fn canonical_id(&self) -> Option<String> {
        if let Some(vip) = self.vip6() {
            return Some(hex_encode(&vip.octets()[8..]));
        }
        if self.device_id.len() >= 8 {
            return Some(hex_encode(&self.device_id[..8]));
        }
        (!self.device_id.is_empty()).then(|| hex_encode(&self.device_id))
    }

    /// Encode this announce in the canonical `dmesh-discovery` tagged-CBOR wire format.
    pub fn encode(&self, include_signature: bool) -> Option<Vec<u8>> {
        if self.device_id.is_empty() {
            return None;
        }
        let has_key = !self.public_key.is_empty();
        let supplied_sig = !self.signature.is_empty();
        if (include_signature && supplied_sig != has_key)
            || (!include_signature && supplied_sig && !has_key)
        {
            return None;
        }
        let has_udp_port = self.udp_port != 0;
        if has_udp_port && self.udp_link_local_v6.is_none() {
            return None;
        }
        let has_signature = include_signature && supplied_sig;
        let has_descriptor = self.device_class != 0 || self.probe_capabilities != 0;

        let mut buf = [0u8; 512];
        let mut e = WireEncoder::from_slice(&mut buf);
        let id = if include_signature { self.id } else { None };
        e.begin_tagged().ok()?;
        e.u64(1).ok()?;
        e.u64(DISCOVERY_COMPONENT).ok()?;
        e.u64(2).ok()?;
        e.u64(self.kind).ok()?;
        if let Some(id) = id {
            e.u64(3).ok()?;
            e.u64(id).ok()?;
        }
        e.u64(5).ok()?;
        e.begin_tagged().ok()?;
        e.u64(FIELD_DEVICE_ID).ok()?;
        e.bytes(&self.device_id).ok()?;
        e.u64(FIELD_UPTIME_SECS).ok()?;
        e.u64(u64::from(self.uptime_secs)).ok()?;
        if has_key {
            e.u64(FIELD_PUBLIC_KEY).ok()?;
            e.bytes(&self.public_key).ok()?;
        }
        if has_signature {
            e.u64(FIELD_SIGNATURE).ok()?;
            e.bytes(&self.signature).ok()?;
        }
        if has_descriptor {
            e.u64(FIELD_DEVICE_CLASS).ok()?;
            e.u64(u64::from(self.device_class)).ok()?;
            e.u64(FIELD_PROBE_CAPABILITIES).ok()?;
            e.u64(u64::from(self.probe_capabilities)).ok()?;
        }
        if let Some(name) = &self.device_name {
            e.u64(FIELD_DEVICE_NAME).ok()?;
            e.bytes(name.as_bytes()).ok()?;
        }
        if let Some(network) = &self.network_name {
            e.u64(FIELD_NETWORK_NAME).ok()?;
            e.bytes(network.as_bytes()).ok()?;
        }
        if let Some(v6) = &self.sta_link_local_v6 {
            e.u64(FIELD_STA_LINK_LOCAL_V6).ok()?;
            e.bytes(v6).ok()?;
        }
        if self.wifi_channel != 0 {
            e.u64(FIELD_WIFI_CHANNEL).ok()?;
            e.u64(u64::from(self.wifi_channel)).ok()?;
        }
        if has_udp_port {
            e.u64(FIELD_UDP_PORT).ok()?;
            e.u64(u64::from(self.udp_port)).ok()?;
        }
        if let Some(v6) = &self.udp_link_local_v6 {
            e.u64(FIELD_UDP_LINK_LOCAL_V6).ok()?;
            e.bytes(v6).ok()?;
        }
        if let Some(domain) = &self.device_domain {
            e.u64(FIELD_DEVICE_DOMAIN).ok()?;
            e.bytes(domain.as_bytes()).ok()?;
        }
        if self.recovery {
            e.u64(FIELD_RECOVERY).ok()?;
            e.bool(true).ok()?;
        }
        e.end().ok()?;
        e.end().ok()?;
        let len = e.len();
        Some(buf[..len].to_vec())
    }

    /// Decode a bearer-neutral tagged wire announce packet.
    pub fn decode(packet: &[u8]) -> Option<Self> {
        let rec = api_envelope::decode(packet)?;
        if rec.to.is_some()
            || rec.component != Some(ApiName::Tag(DISCOVERY_COMPONENT))
            || rec.error.is_some()
            || rec.result.is_some()
        {
            return None;
        }
        let kind = match rec.method {
            Some(ApiName::Tag(k)) => k,
            _ => return None,
        };
        let fields = rec.fields?;
        let mut d = WireDecoder::new(fields);
        d.begin_tagged_or_map().ok()?;
        let mut out = Self {
            kind,
            id: rec.id,
            ..Default::default()
        };
        let mut prev_tag: Option<u64> = None;
        while !d.consume_break() {
            let key = d.u64().ok()?;
            if key == 0 || prev_tag.is_some_and(|p| key <= p) {
                return None;
            }
            prev_tag = Some(key);
            match key {
                FIELD_DEVICE_ID => out.device_id = d.bytes().ok()?.to_vec(),
                FIELD_UPTIME_SECS => out.uptime_secs = u32::try_from(d.u64().ok()?).ok()?,
                FIELD_PUBLIC_KEY => out.public_key = d.bytes().ok()?.to_vec(),
                FIELD_SIGNATURE => out.signature = d.bytes().ok()?.to_vec(),
                FIELD_DEVICE_CLASS => out.device_class = u8::try_from(d.u64().ok()?).ok()?,
                FIELD_PROBE_CAPABILITIES => {
                    out.probe_capabilities = u32::try_from(d.u64().ok()?).ok()?
                }
                FIELD_DEVICE_NAME => {
                    out.device_name =
                        Some(std::str::from_utf8(d.bytes().ok()?).ok()?.to_owned())
                }
                FIELD_DEVICE_DOMAIN => {
                    out.device_domain =
                        Some(std::str::from_utf8(d.bytes().ok()?).ok()?.to_owned())
                }
                FIELD_NETWORK_NAME => {
                    out.network_name =
                        Some(std::str::from_utf8(d.bytes().ok()?).ok()?.to_owned())
                }
                FIELD_STA_LINK_LOCAL_V6 => {
                    out.sta_link_local_v6 = Some(d.bytes().ok()?.try_into().ok()?);
                }
                FIELD_WIFI_CHANNEL => out.wifi_channel = u8::try_from(d.u64().ok()?).ok()?,
                FIELD_UDP_PORT => out.udp_port = u16::try_from(d.u64().ok()?).ok()?,
                FIELD_UDP_LINK_LOCAL_V6 => {
                    out.udp_link_local_v6 = Some(d.bytes().ok()?.try_into().ok()?);
                }
                FIELD_RECOVERY => out.recovery = d.bool().ok()?,
                _ => d.validate_value().ok()?,
            }
        }
        if !d.is_finished() || out.device_id.is_empty() {
            return None;
        }
        Some(out)
    }

    /// Verify that a signed announce carries a valid P-256 ECDSA signature over the
    /// received `fields` bytes (with field `6` removed), requiring strictly ascending
    /// tags and matching `public_key` / `device_id`.
    pub fn verify_signature(&self, raw_packet: &[u8]) -> bool {
        if !self.has_identity() {
            return false;
        }
        if self.public_key.len() != PUBLIC_KEY_COMPRESSED_LEN || self.signature.len() != 64 {
            return false;
        }
        if Self::decode(raw_packet).as_ref() != Some(self) {
            return false;
        }
        let Some(rec) = api_envelope::decode(raw_packet) else {
            return false;
        };
        if rec.to.is_some()
            || rec.component != Some(ApiName::Tag(DISCOVERY_COMPONENT))
            || rec.method != Some(ApiName::Tag(self.kind))
            || rec.error.is_some()
            || rec.result.is_some()
        {
            return false;
        }
        let Some(fields) = rec.fields else {
            return false;
        };
        let hash = sha256_digest(&SHA256, &self.public_key);
        let hash_bytes = hash.as_ref();
        if self.device_id.is_empty()
            || self.device_id.len() > hash_bytes.len()
            || self.device_id.as_slice() != &hash_bytes[..self.device_id.len()]
        {
            return false;
        }
        let Ok(sig) = Signature::from_slice(&self.signature) else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_sec1_bytes(&self.public_key) else {
            return false;
        };
        let Some(signing_bytes) = signing_bytes_from_fields(self.kind, fields) else {
            return false;
        };
        vk.verify(&signing_bytes, &sig).is_ok()
    }
}

/// Construct announce signing bytes `{1: 6, 2: kind, 5: <fields without tag 6>}`
/// directly from received field bytes, requiring `TAGGED` (`0xF4`) and strictly
/// ascending unique tags (`> 0`).
pub fn signing_bytes_from_fields(kind: u64, fields: &[u8]) -> Option<Vec<u8>> {
    let mut d = WireDecoder::new(fields);
    d.begin_tagged().ok()?;
    let mut prev_tag: Option<u64> = None;
    let mut sig_span: Option<(usize, usize)> = None;
    while !d.consume_break() {
        let start = d.position();
        let tag = d.u64().ok()?;
        if tag == 0 || prev_tag.is_some_and(|p| tag <= p) {
            return None;
        }
        prev_tag = Some(tag);
        d.validate_value().ok()?;
        let end = d.position();
        if tag == FIELD_SIGNATURE {
            sig_span = Some((start, end));
        }
    }
    if !d.is_finished() {
        return None;
    }
    let (sig_start, sig_end) = sig_span?;
    let mut e = WireEncoder::to_vec();
    e.begin_tagged().ok()?;
    e.u64(1).ok()?;
    e.u64(DISCOVERY_COMPONENT).ok()?;
    e.u64(2).ok()?;
    e.u64(kind).ok()?;
    e.u64(5).ok()?;
    e.raw(&fields[..sig_start]).ok()?;
    e.raw(&fields[sig_end..]).ok()?;
    e.end().ok()?;
    Some(e.finish_vec())
}

/// Sign a local presence announce using `ssh-mesh`'s P-256 host key (`id_ecdsa`).
pub fn sign_local_announce(
    host_key: &PrivateKey,
    name: Option<&str>,
    domain: Option<&str>,
    udp_port: u16,
    udp_link_local_v6: Option<[u8; 16]>,
    uptime_secs: u32,
) -> Result<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let ecdsa = host_key
        .key_data()
        .ecdsa()
        .context("host key is not P-256 ECDSA")?;
    let secret = p256::SecretKey::from_slice(ecdsa.private_key_bytes())
        .context("invalid P-256 private scalar")?;
    let pub_compressed = secret.public_key().to_sec1_point(true);
    let pub_bytes = pub_compressed.as_bytes().to_vec();
    let hash = sha256_digest(&SHA256, &pub_bytes);
    let mut rec = AnnounceRecord {
        kind: ANNOUNCE_METHOD,
        device_id: hash.as_ref()[..16].to_vec(),
        uptime_secs,
        public_key: pub_bytes,
        device_name: name.map(str::to_owned),
        device_domain: domain.map(str::to_owned),
        udp_port: if udp_link_local_v6.is_some() {
            udp_port
        } else {
            0
        },
        udp_link_local_v6,
        ..Default::default()
    };
    let signing_bytes = rec
        .encode(false)
        .context("failed to encode announce signing bytes")?;
    let signing_key = SigningKey::from(&secret);
    let sig: Signature = signing_key.sign(&signing_bytes);
    rec.signature = sig.to_bytes().to_vec();
    rec.encode(true)
        .context("failed to encode signed announce")
}

/// One decoded item from a `discovery.nodes` observation stream (matches
/// `dmesh_discovery::discovery_nodes::Observation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryObservation {
    pub record: Vec<u8>,
    pub peer_mac: Option<[u8; 6]>,
    pub rssi_dbm: Option<i16>,
    pub channel: Option<u8>,
    pub received_us: Option<u64>,
    pub bearer: String,
    pub last_seen_ms: Option<u64>,
    pub age_ms: Option<u64>,
    pub origin_crawled: bool,
    pub retained: bool,
    pub via: Option<Vec<u8>>,
}

impl DiscoveryObservation {
    pub fn decode(data: &[u8]) -> Option<Self> {
        let mut d = WireDecoder::new(data);
        d.begin_tagged_or_map().ok()?;
        let mut kind = None;
        let mut obs = Self {
            record: Vec::new(),
            peer_mac: None,
            rssi_dbm: None,
            channel: None,
            received_us: None,
            bearer: String::new(),
            last_seen_ms: None,
            age_ms: None,
            origin_crawled: false,
            retained: false,
            via: None,
        };
        while !d.at_container_end() {
            let key = d.u64().ok()?;
            match key {
                0 => kind = Some(d.u64().ok()?),
                1 => obs.peer_mac = Some(d.bytes().ok()?.try_into().ok()?),
                2 => obs.rssi_dbm = Some(i16::try_from(d.i64().ok()?).ok()?),
                3 => obs.channel = Some(u8::try_from(d.u64().ok()?).ok()?),
                4 => obs.received_us = Some(d.u64().ok()?),
                6 => obs.record = d.bytes().ok()?.to_vec(),
                7 => obs.last_seen_ms = Some(d.u64().ok()?),
                8 => {
                    obs.origin_crawled = match d.u64().ok()? {
                        0 => false,
                        1 => true,
                        _ => return None,
                    }
                }
                9 => obs.bearer = std::str::from_utf8(d.bytes().ok()?).ok()?.to_owned(),
                10 => obs.retained = d.bool().ok()?,
                11 => obs.via = Some(d.bytes().ok()?.to_vec()),
                12 => obs.age_ms = Some(d.u64().ok()?),
                _ => d.skip().ok()?,
            }
        }
        (d.is_finished() && kind == Some(1) && !obs.record.is_empty() && !obs.bearer.is_empty())
            .then_some(obs)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.record.is_empty() || self.bearer.is_empty() {
            return None;
        }
        let mut buf = vec![0u8; self.record.len() + 192];
        let mut e = WireEncoder::from_slice(&mut buf);
        e.begin_map().ok()?;
        e.u64(0).ok()?;
        e.u64(1).ok()?;
        if let Some(mac) = self.peer_mac {
            e.u64(1).ok()?;
            e.bytes(&mac).ok()?;
        }
        if let Some(rssi) = self.rssi_dbm {
            e.u64(2).ok()?;
            e.i64(i64::from(rssi)).ok()?;
        }
        if let Some(ch) = self.channel {
            e.u64(3).ok()?;
            e.u64(u64::from(ch)).ok()?;
        }
        if let Some(us) = self.received_us {
            e.u64(4).ok()?;
            e.u64(us).ok()?;
        }
        e.u64(6).ok()?;
        e.bytes(&self.record).ok()?;
        if let Some(ts) = self.last_seen_ms {
            e.u64(7).ok()?;
            e.u64(ts).ok()?;
        }
        e.u64(8).ok()?;
        e.u64(u64::from(self.origin_crawled)).ok()?;
        e.u64(9).ok()?;
        e.bytes(self.bearer.as_bytes()).ok()?;
        e.u64(10).ok()?;
        e.bool(self.retained).ok()?;
        if let Some(via) = &self.via {
            e.u64(11).ok()?;
            e.bytes(via).ok()?;
        }
        if let Some(age) = self.age_ms {
            e.u64(12).ok()?;
            e.u64(age).ok()?;
        }
        e.end().ok()?;
        let len = e.len();
        buf.truncate(len);
        Some(buf)
    }
}

/// Encode a `discovery.nodes` request (`{1:6, 2:9, 3:id, 5:{1:duration_ms, 2:retained, 3:active}}`).
pub fn encode_discovery_nodes_request(
    id: u64,
    duration_ms: u32,
    retained: bool,
    active: bool,
) -> Result<Vec<u8>> {
    let mut buf = [0u8; 64];
    let mut e = WireEncoder::from_slice(&mut buf);
    e.begin_tagged().context("encode map")?;
    e.u64(1).context("k1")?;
    e.u64(DISCOVERY_COMPONENT).context("v1")?;
    e.u64(2).context("k2")?;
    e.u64(DISCOVERY_NODES_METHOD).context("v2")?;
    e.u64(3).context("k3")?;
    e.u64(id).context("v3")?;
    e.u64(5).context("k5")?;
    e.begin_tagged().context("fields")?;
    e.u64(1).context("f1")?;
    e.u64(u64::from(duration_ms.min(MAX_DISCOVERY_DURATION_MS)))
        .context("v_dur")?;
    e.u64(2).context("f2")?;
    e.bool(retained).context("v_ret")?;
    e.u64(3).context("f3")?;
    e.bool(active).context("v_act")?;
    e.end().context("fields end")?;
    e.end().context("map end")?;
    let len = e.len();
    Ok(buf[..len].to_vec())
}

/// Encode the `discovery.nodes` stream header (`{1:6, 2:9, 3:id, 6:{1:1}}`).
pub fn encode_discovery_nodes_header(id: u64) -> Option<Vec<u8>> {
    let mut buf = [0u8; 64];
    let n = api_envelope::encode_numeric_response(
        DISCOVERY_COMPONENT,
        DISCOVERY_NODES_METHOD,
        id,
        &[wire_op::TAGGED, 1, 1, wire_op::BREAK],
        &mut buf,
    )?;
    Some(buf[..n].to_vec())
}

/// Decode a complete `discovery.nodes` CBOR byte sequence (`header + observations* + {0:0}`).
pub fn decode_discovery_nodes_stream(data: &[u8]) -> Result<Vec<DiscoveryObservation>> {
    let mut pos = 0usize;
    let header_slice = next_cbor_item(data, &mut pos).context("missing discovery.nodes header")?;
    let header = api_envelope::decode(header_slice).context("invalid discovery.nodes header")?;
    if header.component != Some(ApiName::Tag(DISCOVERY_COMPONENT))
        || header.method != Some(ApiName::Tag(DISCOVERY_NODES_METHOD))
        || header.error.is_some()
    {
        bail!("unexpected discovery.nodes response header");
    }
    let mut rows = Vec::new();
    while pos < data.len() {
        let item = next_cbor_item(data, &mut pos).context("truncated discovery.nodes stream")?;
        if item == DISCOVERY_NODES_END {
            return Ok(rows);
        }
        let obs = DiscoveryObservation::decode(item)
            .context("invalid discovery.nodes observation item")?;
        rows.push(obs);
    }
    bail!("discovery.nodes stream missing terminal {{0:0}} record")
}

fn next_cbor_item<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos >= data.len() {
        return None;
    }
    let slice = &data[*pos..];
    let mut d = WireDecoder::new(slice);
    d.skip().ok()?;
    let consumed = d.position();
    if consumed == 0 {
        return None;
    }
    let start = *pos;
    *pos += consumed;
    Some(&data[start..*pos])
}

/// One observed transport path for a discovered peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObservedPath {
    /// Discovery server endpoint that reported this observation.
    pub source: String,
    /// Observer identity or label (e.g. `lmesh`, remote gateway name).
    pub reporter: String,
    /// Radio/network bearer (`now`, `nan`, `ble`, `udp`, `udp_multicast`, `uart`).
    pub bearer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi_dbm: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    pub last_seen_ms: u64,
    pub origin_crawled: bool,
    pub retained: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_observer: Option<String>,
}

/// One peer held in `ssh-mesh`'s local discovery database.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObservedPeer {
    pub key: String,
    pub device_id: Option<String>,
    pub vip6: Option<String>,
    pub public_key: Option<String>,
    pub authenticated: bool,
    pub name: Option<String>,
    pub domain: Option<String>,
    pub fqdn: Option<String>,
    pub network_name: Option<String>,
    pub device_class: u8,
    pub probe_capabilities: u32,
    pub uptime_secs: u32,
    pub wifi_channel: u8,
    pub udp_port: u16,
    pub sta_link_local_v6: Option<String>,
    pub udp_link_local_v6: Option<String>,
    pub recovery: bool,
    pub last_seen_ms: u64,
    /// Monotonic local DB update timestamp (epoch ms) used for incremental `discovery.sync`.
    #[serde(default)]
    pub updated_ms: u64,
    /// Original wire bytes of the latest accepted announce (for re-serving `discovery.nodes`).
    #[serde(skip)]
    pub raw_announce: Vec<u8>,
    pub paths: Vec<ObservedPath>,
}

impl ObservedPeer {
    /// Convert this live inventory entry into a [`crate::peers::PeerConfig`] so
    /// [`crate::peers::PeerRegistry`] resolves and routes to it uniformly.
    pub fn to_peer_config(&self) -> crate::peers::PeerConfig {
        let mut endpoints = BTreeMap::new();
        for path in &self.paths {
            if let Some(ep) = &path.endpoint {
                let kind = if ep.starts_with("quic://") || ep.starts_with("udp://") {
                    "quic"
                } else if ep.starts_with("via://") {
                    "via"
                } else if ep.starts_with("qmux://") || ep.starts_with("mux+unix://") {
                    "qmux"
                } else if ep.starts_with("espnow://") {
                    "espnow"
                } else {
                    path.bearer.as_str()
                };
                endpoints.entry(kind.to_owned()).or_insert_with(|| ep.clone());
            }
        }
        crate::peers::PeerConfig {
            name: self.name.clone(),
            domain: self.domain.clone(),
            device_id: self.device_id.clone(),
            public_key: self.authenticated.then(|| self.public_key.clone()).flatten(),
            vip6: self.vip6.clone(),
            home_address: self
                .udp_link_local_v6
                .clone()
                .or_else(|| self.sta_link_local_v6.clone()),
            udp_port: (self.udp_port != 0).then_some(self.udp_port),
            endpoints,
            ..Default::default()
        }
    }

    pub fn public_json(&self) -> Value {
        json!({
            "key": self.key,
            "device_id": self.device_id,
            "vip6": self.vip6,
            "public_key": self.public_key,
            "authenticated": self.authenticated,
            "name": self.name,
            "domain": self.domain,
            "fqdn": self.fqdn,
            "network_name": self.network_name,
            "device_class": self.device_class,
            "uptime_secs": self.uptime_secs,
            "wifi_channel": self.wifi_channel,
            "udp_port": self.udp_port,
            "recovery": self.recovery,
            "last_seen_ms": self.last_seen_ms,
            "updated_ms": self.updated_ms,
            "paths": self.paths,
        })
    }

    /// Full record JSON suitable for disk persistence, `discovery.get`, and `discovery.sync`
    /// (includes hex-encoded `raw_announce` so receivers can cryptographically verify identity).
    pub fn record_json(&self) -> Value {
        let endpoint = self.paths.iter().find_map(|p| p.endpoint.clone());
        let mut obj = self.public_json();
        if let Some(map) = obj.as_object_mut() {
            map.insert("observed_at".into(), json!(self.last_seen_ms / 1000));
            map.insert("endpoint".into(), json!(endpoint));
            map.insert(
                "identity".into(),
                json!({
                    "name": self.name,
                    "domain": self.domain,
                    "public_key": self.public_key,
                    "vip6": self.vip6,
                }),
            );
            if !self.raw_announce.is_empty() {
                map.insert("raw_announce".into(), json!(hex_encode(&self.raw_announce)));
            }
        }
        obj
    }

    fn matches_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return false;
        }
        self.key.eq_ignore_ascii_case(q)
            || self
                .device_id
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(q))
            || self
                .vip6
                .as_deref()
                .is_some_and(|ip| ip.eq_ignore_ascii_case(q))
            || self
                .fqdn
                .as_deref()
                .is_some_and(|fqdn| fqdn.eq_ignore_ascii_case(q))
            || self
                .name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(q))
    }
}

/// Summary of one discovery server sync attempt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderScanReport {
    pub server: String,
    pub status: String,
    pub observations: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parameters for on-demand discovery (`discovery.active` / `discovery.scan`).
#[derive(Clone, Debug)]
pub struct OnDemandDiscoveryRequest {
    pub duration_ms: u32,
    pub retained: bool,
    pub active: bool,
    pub medium: Option<String>,
    pub to: Option<String>,
    pub target: Option<String>,
    pub servers: Option<Vec<String>>,
}

impl Default for OnDemandDiscoveryRequest {
    fn default() -> Self {
        Self {
            duration_ms: 1_000,
            retained: true,
            active: true,
            medium: None,
            to: None,
            target: None,
            servers: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DiskFileTrack {
    stamp: (u64, u128),
    peer_key: String,
    writer: Option<String>,
}

/// Thread-safe local discovery database shared by `ssh-mesh` discovery RPCs and
/// [`crate::peers::PeerRegistry`].
///
/// Verified peers live as ordinary JSON files under `<files_root>/discovery/<device_id>.json`
/// (or `<state_dir>` when explicitly overridden), so they are managed and synced through the
/// generic [`crate::files::FileStore`] (`files` component 15) alongside other host/ESP files.
/// Same-UID local observers such as `lmesh` may write `<state_dir>/<writer>/<device_id>.json`
/// directly without lock contention; `ssh-mesh` reloads and cryptographically verifies those
/// files transparently on read and sync.
#[derive(Clone, Debug)]
pub struct DiscoveryInventory {
    config: DiscoveryConfig,
    state_dir: Option<PathBuf>,
    peers: Arc<RwLock<HashMap<String, ObservedPeer>>>,
    disk_files: Arc<RwLock<HashMap<PathBuf, DiskFileTrack>>>,
    last_scan_ms: Arc<RwLock<Option<u64>>>,
    last_sources: Arc<RwLock<Vec<ProviderScanReport>>>,
}

impl DiscoveryInventory {
    pub fn new(config: DiscoveryConfig) -> Self {
        let state_dir = resolve_state_dir(&config, None);
        let inv = Self {
            config,
            state_dir,
            peers: Arc::new(RwLock::new(HashMap::new())),
            disk_files: Arc::new(RwLock::new(HashMap::new())),
            last_scan_ms: Arc::new(RwLock::new(None)),
            last_sources: Arc::new(RwLock::new(Vec::new())),
        };
        let _ = inv.reload_from_disk();
        inv
    }

    /// Construct a discovery database rooted under `default_dir` (normally `<files_root>/discovery`)
    /// unless overridden by `config.state_dir` or `SSH_MESH_DISCOVERY_DIR` / `DMESH_DISCOVERY_DIR`.
    pub fn new_in_dir(config: DiscoveryConfig, default_dir: &Path) -> Self {
        let state_dir = resolve_state_dir(&config, Some(default_dir));
        let inv = Self {
            config,
            state_dir,
            peers: Arc::new(RwLock::new(HashMap::new())),
            disk_files: Arc::new(RwLock::new(HashMap::new())),
            last_scan_ms: Arc::new(RwLock::new(None)),
            last_sources: Arc::new(RwLock::new(Vec::new())),
        };
        let _ = inv.reload_from_disk();
        inv
    }

    pub fn config(&self) -> &DiscoveryConfig {
        &self.config
    }

    /// Effective on-disk discovery database directory, if enabled.
    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    /// Ingest a raw signed/unsigned announce record observed via `source`/`bearer`.
    ///
    /// Returns `Ok(true)` if accepted into inventory, or `Ok(false)` if the record carried
    /// a public key/signature that failed verification (tampered signatures are rejected).
    pub fn observe_announce(
        &self,
        raw_announce: &[u8],
        source: &str,
        reporter: &str,
        bearer: &str,
        peer_mac: Option<[u8; 6]>,
        endpoint: Option<String>,
        rssi_dbm: Option<i16>,
        channel: Option<u8>,
        origin_crawled: bool,
        retained: bool,
        via_observer: Option<String>,
    ) -> Result<bool> {
        self.observe_announce_internal(
            raw_announce,
            source,
            reporter,
            bearer,
            peer_mac,
            endpoint,
            rssi_dbm,
            channel,
            origin_crawled,
            retained,
            via_observer,
            None,
            true,
        )
        .map(|opt| opt.is_some())
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_announce_internal(
        &self,
        raw_announce: &[u8],
        source: &str,
        reporter: &str,
        bearer: &str,
        peer_mac: Option<[u8; 6]>,
        endpoint: Option<String>,
        rssi_dbm: Option<i16>,
        channel: Option<u8>,
        origin_crawled: bool,
        retained: bool,
        via_observer: Option<String>,
        observed_ms_override: Option<u64>,
        persist: bool,
    ) -> Result<Option<String>> {
        let Some(ann) = AnnounceRecord::decode(raw_announce) else {
            return Ok(None);
        };
        let verified = if ann.has_identity() {
            if !ann.verify_signature(raw_announce) {
                debug!(source, bearer, "rejecting announce with invalid P-256 signature");
                return Ok(None);
            }
            true
        } else {
            false
        };

        let now_ms = epoch_ms();
        let seen_ms = observed_ms_override.filter(|&t| t > 0).unwrap_or(now_ms);
        let canonical_id = ann.canonical_id();
        let key = if verified {
            canonical_id
                .clone()
                .unwrap_or_else(|| format!("verified:{}", hex_encode(&ann.public_key)))
        } else {
            let mac_part = peer_mac.map(mac_encode).unwrap_or_else(|| "nomac".into());
            format!(
                "unsigned:{}:{}:{bearer}",
                canonical_id.as_deref().unwrap_or("unknown"),
                mac_part
            )
        };

        let mac_text = peer_mac.map(mac_encode);
        let derived_endpoint = endpoint.or_else(|| {
            if bearer == "now" || bearer == "nan" {
                mac_text.as_ref().map(|m| format!("espnow://{m}"))
            } else {
                None
            }
        });

        let new_path = ObservedPath {
            source: source.to_owned(),
            reporter: reporter.to_owned(),
            bearer: bearer.to_owned(),
            peer_mac: mac_text,
            endpoint: derived_endpoint,
            rssi_dbm,
            channel: channel.or((ann.wifi_channel != 0).then_some(ann.wifi_channel)),
            last_seen_ms: seen_ms,
            origin_crawled,
            retained,
            via_observer,
        };

        let fqdn = match (&ann.device_name, &ann.device_domain) {
            (Some(n), Some(d)) if !n.contains('.') => Some(format!("{n}.{d}")),
            (Some(n), _) if n.contains('.') => Some(n.clone()),
            _ => None,
        };

        let persisted_snapshot = {
            let mut guard = self.peers.write().expect("discovery inventory write lock");
            let entry = guard.entry(key.clone()).or_insert_with(|| ObservedPeer {
                key: key.clone(),
                device_id: canonical_id.clone(),
                vip6: ann.vip6().map(|ip| ip.to_string()),
                public_key: verified.then(|| hex_encode(&ann.public_key)),
                authenticated: verified,
                name: ann.device_name.clone(),
                domain: ann.device_domain.clone(),
                fqdn: fqdn.clone(),
                network_name: ann.network_name.clone(),
                device_class: ann.device_class,
                probe_capabilities: ann.probe_capabilities,
                uptime_secs: ann.uptime_secs,
                wifi_channel: ann.wifi_channel,
                udp_port: ann.udp_port,
                sta_link_local_v6: ann.sta_link_local_v6.map(|b| Ipv6Addr::from(b).to_string()),
                udp_link_local_v6: ann.udp_link_local_v6.map(|b| Ipv6Addr::from(b).to_string()),
                recovery: ann.recovery,
                last_seen_ms: seen_ms,
                updated_ms: now_ms,
                raw_announce: raw_announce.to_vec(),
                paths: Vec::new(),
            });

            entry.last_seen_ms = entry.last_seen_ms.max(seen_ms);
            entry.updated_ms = entry.updated_ms.max(now_ms);
            entry.uptime_secs = ann.uptime_secs;
            entry.recovery = ann.recovery;
            if verified {
                entry.authenticated = true;
                entry.public_key = Some(hex_encode(&ann.public_key));
                entry.vip6 = ann.vip6().map(|ip| ip.to_string());
                entry.device_id = canonical_id;
            }
            if ann.device_name.is_some() {
                entry.name = ann.device_name;
            }
            if ann.device_domain.is_some() {
                entry.domain = ann.device_domain;
            }
            if fqdn.is_some() {
                entry.fqdn = fqdn;
            }
            if ann.network_name.is_some() {
                entry.network_name = ann.network_name;
            }
            if ann.wifi_channel != 0 {
                entry.wifi_channel = ann.wifi_channel;
            }
            if ann.udp_port != 0 {
                entry.udp_port = ann.udp_port;
            }
            if let Some(v6) = ann.sta_link_local_v6 {
                entry.sta_link_local_v6 = Some(Ipv6Addr::from(v6).to_string());
            }
            if let Some(v6) = ann.udp_link_local_v6 {
                entry.udp_link_local_v6 = Some(Ipv6Addr::from(v6).to_string());
            }
            entry.raw_announce = raw_announce.to_vec();

            if let Some(existing) = entry.paths.iter_mut().find(|p| {
                p.source == new_path.source
                    && p.bearer == new_path.bearer
                    && p.peer_mac == new_path.peer_mac
                    && p.endpoint == new_path.endpoint
            }) {
                if new_path.last_seen_ms >= existing.last_seen_ms {
                    *existing = new_path;
                }
            } else {
                entry.paths.push(new_path);
            }
            (persist && verified).then(|| entry.clone())
        };

        if let (Some(state_dir), Some(peer)) = (&self.state_dir, persisted_snapshot) {
            if let Ok(Some((path, stamp))) = persist_observed_peer(state_dir, &peer) {
                self.disk_files
                    .write()
                    .expect("disk_files write lock")
                    .insert(
                        path,
                        DiskFileTrack {
                            stamp,
                            peer_key: key.clone(),
                            writer: None,
                        },
                    );
            }
        }
        Ok(Some(key))
    }

    /// Ingest a decoded [`DiscoveryObservation`] returned by a discovery server.
    pub fn observe_row(
        &self,
        obs: &DiscoveryObservation,
        source: &str,
        reporter: &str,
        endpoint_override: Option<String>,
    ) -> Result<bool> {
        self.observe_announce(
            &obs.record,
            source,
            reporter,
            &obs.bearer,
            obs.peer_mac,
            endpoint_override,
            obs.rssi_dbm,
            obs.channel,
            obs.origin_crawled,
            obs.retained,
            obs.via.as_ref().map(|v| hex_encode(v)),
        )
    }

    fn load_json_entry(
        &self,
        value: &Value,
        default_source: &str,
        override_source: bool,
    ) -> Result<Option<String>> {
        let Some(obj) = value.as_object() else {
            return Ok(None);
        };
        let Some(raw_record) = obj
            .get("raw_announce")
            .or_else(|| obj.get("record"))
            .or_else(|| obj.get("6"))
            .and_then(decode_json_bytes)
        else {
            return Ok(None);
        };

        let top_source = if override_source {
            default_source
        } else {
            obj.get("source")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_source)
        };
        let top_reporter = obj
            .get("reporter")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(top_source);
        let top_endpoint = obj
            .get("endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(paths) = obj.get("paths").and_then(Value::as_array)
            && !paths.is_empty()
        {
            let mut accepted_key = None;
            for path_val in paths {
                let Some(path_obj) = path_val.as_object() else {
                    continue;
                };
                let source = if override_source {
                    default_source
                } else {
                    path_obj
                        .get("source")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(top_source)
                };
                let reporter = path_obj
                    .get("reporter")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(top_reporter);
                let bearer = path_obj
                    .get("bearer")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("udp");
                let peer_mac = path_obj
                    .get("peer_mac")
                    .or_else(|| path_obj.get("peer"))
                    .and_then(|v| {
                        decode_json_bytes(v)
                            .and_then(|b| b.try_into().ok())
                            .or_else(|| v.as_str().and_then(parse_mac))
                    });
                let endpoint = path_obj
                    .get("endpoint")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| top_endpoint.clone());
                let rssi_dbm = path_obj
                    .get("rssi_dbm")
                    .or_else(|| path_obj.get("rssi"))
                    .and_then(Value::as_i64)
                    .and_then(|n| i16::try_from(n).ok());
                let channel = path_obj
                    .get("channel")
                    .and_then(Value::as_u64)
                    .and_then(|n| u8::try_from(n).ok());
                let origin_crawled = path_obj
                    .get("origin_crawled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let retained = path_obj
                    .get("retained")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let via_observer = path_obj
                    .get("via_observer")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let seen_ms = path_obj.get("last_seen_ms").and_then(Value::as_u64);
                if let Some(key) = self.observe_announce_internal(
                    &raw_record,
                    source,
                    reporter,
                    bearer,
                    peer_mac,
                    endpoint,
                    rssi_dbm,
                    channel,
                    origin_crawled,
                    retained,
                    via_observer,
                    seen_ms,
                    false,
                )? {
                    accepted_key = Some(key);
                }
            }
            return Ok(accepted_key);
        }

        let bearer = obj
            .get("bearer")
            .or_else(|| obj.get("9"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("udp");
        let peer_mac = obj
            .get("peer_mac")
            .or_else(|| obj.get("peer"))
            .or_else(|| obj.get("1"))
            .and_then(|v| {
                decode_json_bytes(v)
                    .and_then(|b| b.try_into().ok())
                    .or_else(|| v.as_str().and_then(parse_mac))
            });
        let rssi_dbm = obj
            .get("rssi_dbm")
            .or_else(|| obj.get("rssi"))
            .or_else(|| obj.get("2"))
            .and_then(Value::as_i64)
            .and_then(|n| i16::try_from(n).ok());
        let channel = obj
            .get("channel")
            .or_else(|| obj.get("3"))
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok());
        let origin_crawled = obj
            .get("origin_crawled")
            .and_then(Value::as_bool)
            .or_else(|| {
                obj.get("origin")
                    .or_else(|| obj.get("8"))
                    .and_then(Value::as_u64)
                    .map(|v| v == 1)
            })
            .unwrap_or(false);
        let retained = obj
            .get("retained")
            .or_else(|| obj.get("10"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let via_observer = obj
            .get("via_observer")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let seen_ms = obj.get("last_seen_ms").and_then(Value::as_u64);

        self.observe_announce_internal(
            &raw_record,
            top_source,
            top_reporter,
            bearer,
            peer_mac,
            top_endpoint,
            rssi_dbm,
            channel,
            origin_crawled,
            retained,
            via_observer,
            seen_ms,
            false,
        )
    }

    /// Scan `state_dir` (and one level of writer subdirectories `<state_dir>/<writer>/*.json`,
    /// such as `<state_dir>/lmesh/<id>.json` written directly by same-UID `lmesh`) and merge
    /// any new, updated, or deleted files into memory.
    ///
    /// Returns the number of files loaded or pruned on this call.
    pub fn reload_from_disk(&self) -> usize {
        let Some(state_dir) = self.state_dir.as_deref() else {
            return 0;
        };
        if !state_dir.is_dir() {
            return 0;
        }

        let mut seen_paths = HashSet::new();
        let mut to_load: Vec<(PathBuf, (u64, u128), Option<String>)> = Vec::new();
        let tracked_snapshot = self
            .disk_files
            .read()
            .expect("disk_files read lock")
            .clone();

        let mut scan_dir = |dir: &Path, writer: Option<String>| {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                if !path.is_file() || !name.ends_with(".json") {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let stamp = file_stamp(&meta);
                seen_paths.insert(path.clone());
                let unchanged = tracked_snapshot
                    .get(&path)
                    .is_some_and(|t| t.stamp == stamp);
                if !unchanged {
                    to_load.push((path, stamp, writer.clone()));
                }
            }
        };

        scan_dir(state_dir, None);
        if let Ok(entries) = std::fs::read_dir(state_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') || !path.is_dir() {
                    continue;
                }
                scan_dir(&path, Some(name.to_owned()));
            }
        }

        let mut changed = 0usize;

        // 1. Handle deleted files (both top-level files removed via `files.remove` and
        //    writer-owned `<dir>/lmesh/<id>.json` pruned by same-UID `lmesh`).
        let removed_tracks: Vec<(PathBuf, DiskFileTrack)> = tracked_snapshot
            .into_iter()
            .filter(|(path, _)| !seen_paths.contains(path))
            .collect();
        if !removed_tracks.is_empty() {
            let mut peers = self.peers.write().expect("discovery inventory write lock");
            let mut files = self.disk_files.write().expect("disk_files write lock");
            for (path, track) in removed_tracks {
                files.remove(&path);
                if let Some(writer) = &track.writer {
                    if let Some(peer) = peers.get_mut(&track.peer_key) {
                        let before = peer.paths.len();
                        peer.paths.retain(|p| !p.source.eq_ignore_ascii_case(writer));
                        if peer.paths.len() != before {
                            changed += 1;
                            if peer.paths.is_empty() {
                                peers.remove(&track.peer_key);
                            }
                        }
                    }
                } else {
                    let still_backed = files
                        .values()
                        .any(|other| other.peer_key == track.peer_key);
                    if !still_backed && peers.remove(&track.peer_key).is_some() {
                        changed += 1;
                    }
                }
            }
        }

        // 2. Load added/modified files (verifying signatures via `load_json_entry`).
        to_load.sort_by(|a, b| a.0.cmp(&b.0));
        for (path, stamp, writer) in to_load {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&text) else {
                debug!(path = %path.display(), "skipping unreadable discovery json");
                continue;
            };
            let default_source = writer.as_deref().unwrap_or("disk");
            match self.load_json_entry(&value, default_source, writer.is_some()) {
                Ok(Some(peer_key)) => {
                    self.disk_files
                        .write()
                        .expect("disk_files write lock")
                        .insert(
                            path,
                            DiskFileTrack {
                                stamp,
                                peer_key,
                                writer,
                            },
                        );
                    changed += 1;
                }
                Ok(None) => {
                    debug!(path = %path.display(), "ignoring unverified or non-announce discovery json");
                }
                Err(err) => {
                    debug!(path = %path.display(), error = %err, "failed loading discovery json");
                }
            }
        }

        changed
    }

    /// Record sync metadata after querying configured discovery servers.
    pub fn record_scan_result(&self, reports: Vec<ProviderScanReport>) {
        *self.last_scan_ms.write().expect("last_scan_ms lock") = Some(epoch_ms());
        *self.last_sources.write().expect("last_sources lock") = reports;
    }

    /// Look up one peer in the local discovery database by `key`, `device_id`, `vip6`,
    /// `fqdn`, or `name`.
    pub fn get(&self, query: &str) -> Option<ObservedPeer> {
        let _ = self.reload_from_disk();
        self.peers
            .read()
            .expect("discovery inventory read lock")
            .values()
            .find(|peer| peer.matches_query(query))
            .cloned()
    }

    /// Snapshot all currently observed peers (reloading any on-disk writer updates first).
    pub fn list(&self) -> Vec<ObservedPeer> {
        self.list_since(None, false)
    }

    /// Snapshot observed peers optionally filtered by `updated_ms >= since_ms` and
    /// `authenticated`.
    pub fn list_since(&self, since_ms: Option<u64>, authenticated_only: bool) -> Vec<ObservedPeer> {
        let _ = self.reload_from_disk();
        let mut items: Vec<ObservedPeer> = self
            .peers
            .read()
            .expect("discovery inventory read lock")
            .values()
            .filter(|peer| {
                since_ms.is_none_or(|since| peer.updated_ms >= since || peer.last_seen_ms >= since)
                    && (!authenticated_only || peer.authenticated)
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| a.key.cmp(&b.key));
        items
    }

    /// Export live observed peers as [`crate::peers::PeerConfig`] entries for merging into
    /// [`crate::peers::PeerRegistry`].
    pub fn as_peer_configs(&self) -> Vec<crate::peers::PeerConfig> {
        self.list().iter().map(ObservedPeer::to_peer_config).collect()
    }

    /// Encode the current inventory as a standard `discovery.nodes` CBOR stream
    /// (`header + observations* + {0:0}`) for interoperability with `lmesh`, `dmesh-cli`,
    /// Android, and peer `ssh-mesh` gateways.
    pub fn encode_nodes_stream(&self, id: u64) -> Result<Vec<u8>> {
        let mut out = encode_discovery_nodes_header(id)
            .context("encode discovery.nodes stream header")?;
        for peer in self.list() {
            if peer.raw_announce.is_empty() {
                continue;
            }
            for path in &peer.paths {
                let mac = path.peer_mac.as_deref().and_then(parse_mac);
                let obs = DiscoveryObservation {
                    record: peer.raw_announce.clone(),
                    peer_mac: mac,
                    rssi_dbm: path.rssi_dbm,
                    channel: path.channel,
                    received_us: None,
                    bearer: path.bearer.clone(),
                    last_seen_ms: Some(path.last_seen_ms),
                    age_ms: Some(epoch_ms().saturating_sub(path.last_seen_ms)),
                    origin_crawled: path.origin_crawled,
                    retained: true,
                    via: None,
                };
                if let Some(encoded) = obs.encode() {
                    out.extend_from_slice(&encoded);
                }
            }
        }
        out.extend_from_slice(DISCOVERY_NODES_END);
        Ok(out)
    }

    /// JSON status summary for `discovery.status`.
    pub fn status_json(&self) -> Value {
        let peers = self.list();
        let last_scan_ms = *self.last_scan_ms.read().expect("last_scan_ms lock");
        let last_sources = self.last_sources.read().expect("last_sources lock").clone();
        json!({
            "observed_peers": peers.len(),
            "authenticated_peers": peers.iter().filter(|p| p.authenticated).count(),
            "state_dir": self.state_dir.as_ref().map(|p| p.display().to_string()),
            "auto_discover_on_miss": self.config.auto_discover_on_miss,
            "last_scan_ms": last_scan_ms,
            "sources": last_sources,
            "servers": resolve_discovery_servers(&self.config),
        })
    }
}

fn resolve_state_dir(config: &DiscoveryConfig, default_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = &config.state_dir {
        return Some(dir.clone());
    }
    for key in [ENV_DISCOVERY_DIR, ENV_DMESH_DISCOVERY_DIR] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    default_dir.map(Path::to_path_buf)
}

fn file_stamp(meta: &std::fs::Metadata) -> (u64, u128) {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    (meta.len(), mtime_ns)
}

fn persist_observed_peer(dir: &Path, peer: &ObservedPeer) -> Result<Option<(PathBuf, (u64, u128))>> {
    let Some(id) = peer.device_id.as_deref() else {
        return Ok(None);
    };
    std::fs::create_dir_all(dir)?;
    let payload = peer.record_json();
    let tmp = dir.join(format!(".{id}.json.tmp"));
    let final_path = dir.join(format!("{id}.json"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(&payload)?)?;
    std::fs::rename(&tmp, &final_path)?;
    let stamp = std::fs::metadata(&final_path)
        .map(|m| file_stamp(&m))
        .unwrap_or((0, 0));
    Ok(Some((final_path, stamp)))
}

/// Resolve the list of discovery servers to query (`SSH_MESH_DISCOVERY_SERVERS`,
/// `cfg.servers`, or default local `lmesh` socket when present).
pub fn resolve_discovery_servers(cfg: &DiscoveryConfig) -> Vec<String> {
    if let Ok(env_val) = std::env::var(ENV_DISCOVERY_SERVERS) {
        return env_val
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if !cfg.servers.is_empty() {
        return cfg.servers.clone();
    }
    if cfg.disable_default_servers {
        return Vec::new();
    }
    let mux = PathBuf::from("/run/mesh/lmesh/mesh.mux.sock");
    if mux.exists() {
        return vec![format!("qmux://{}", mux.display())];
    }
    let sock = mesh::paths::resolve_service_socket("lmesh");
    vec![sock.display().to_string()]
}

/// Sync `node.discovery` from all configured discovery servers (`discovery.nodes`).
///
/// Missing or unreachable discovery servers report `status = "unavailable"` / `"error"`
/// without aborting the remaining servers.
pub async fn run_discovery_scan(
    node: &crate::MeshNode,
    duration_ms: u32,
    retained: bool,
    active: bool,
) -> Vec<ProviderScanReport> {
    run_on_demand_discovery(
        node,
        OnDemandDiscoveryRequest {
            duration_ms,
            retained,
            active,
            ..Default::default()
        },
    )
    .await
}

/// Trigger on-demand discovery across configured (or caller-specified) discovery servers,
/// optionally scoped to a specific `medium` or directed `to` target, and reload any direct
/// shared-directory updates written by same-UID local observers (`lmesh`).
pub async fn run_on_demand_discovery(
    node: &crate::MeshNode,
    req: OnDemandDiscoveryRequest,
) -> Vec<ProviderScanReport> {
    let cfg = node.discovery.config().clone();
    let duration_ms = req.duration_ms.min(MAX_DISCOVERY_DURATION_MS);
    let servers = req
        .servers
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| resolve_discovery_servers(&cfg));
    let mut reports = Vec::with_capacity(servers.len());

    let _ = node.discovery.reload_from_disk();
    for server in servers {
        if req.active && (req.medium.is_some() || req.to.is_some()) {
            let _ = trigger_server_active_discovery(
                node,
                &server,
                req.medium.as_deref(),
                req.to.as_deref(),
                duration_ms,
            )
            .await;
        }
        reports.push(
            sync_discovery_server(node, &server, duration_ms, req.retained, req.active).await,
        );
    }
    let _ = node.discovery.reload_from_disk();

    node.discovery.record_scan_result(reports.clone());
    reports
}

fn local_uds_path(server: &str) -> Option<&str> {
    server
        .strip_prefix("qmux://")
        .or_else(|| server.strip_prefix("mux+unix://"))
        .or_else(|| server.strip_prefix("uds://"))
        .or_else(|| server.starts_with('/').then_some(server))
        .filter(|p| p.starts_with('/') || p.starts_with("./"))
}

async fn call_discovery_rpc(
    node: &crate::MeshNode,
    server: &str,
    record: &TaggedRecord,
    timeout: Duration,
) -> Result<TaggedRecord> {
    let local_uds = local_uds_path(server);
    tokio::time::timeout(timeout, async {
        if let Some(path) = local_uds
            && !server.starts_with("qmux://")
            && !server.starts_with("mux+unix://")
            && mesh::paths::seqpacket_is_connectable(Path::new(path))
        {
            return mesh::rpc::call_seqpacket_record(Path::new(path), record)
                .await?
                .context("discovery server returned no response");
        }
        let mut stream =
            crate::quic::open_egress_stream_for_discovery(node, server, record).await?;
        mesh::rpc::call_stream(
            &mut stream,
            record,
            None,
            &mesh::rpc::RpcEncoding::TaggedCbor,
        )
        .await?
        .context("discovery server closed stream without response")
    })
    .await
    .map_err(|_| anyhow::anyhow!("discovery RPC to {server:?} timed out"))?
}

async fn trigger_server_active_discovery(
    node: &crate::MeshNode,
    server: &str,
    medium: Option<&str>,
    to: Option<&str>,
    duration_ms: u32,
) -> Result<()> {
    if local_uds_path(server).is_some_and(|p| !Path::new(p).exists()) {
        return Ok(());
    }
    let mut env = BTreeMap::new();
    if let Some(medium) = medium {
        env.insert(NameOrTag::Name("medium".into()), json!(medium));
    }
    if let Some(to) = to {
        env.insert(NameOrTag::Name("to".into()), json!(to));
    }
    if duration_ms > 0 {
        env.insert(NameOrTag::Name("duration_ms".into()), json!(duration_ms));
    }
    let req = TaggedRecord {
        component: NameOrTag::Name("discovery".into()),
        method: NameOrTag::Name("active".into()),
        id: Some(json!(1)),
        env,
        ..Default::default()
    };
    let timeout = Duration::from_millis(u64::from(duration_ms).saturating_add(4_000));
    let _ = call_discovery_rpc(node, server, &req, timeout).await?;
    Ok(())
}

async fn sync_discovery_server(
    node: &crate::MeshNode,
    server: &str,
    duration_ms: u32,
    retained: bool,
    active: bool,
) -> ProviderScanReport {
    // Detect absent local Unix socket early so it reports cleanly as `unavailable`.
    let local_uds = local_uds_path(server);
    if let Some(path) = local_uds
        && !std::path::Path::new(path).exists()
    {
        return ProviderScanReport {
            server: server.to_owned(),
            status: "unavailable".into(),
            observations: 0,
            error: None,
        };
    }

    let timeout_dur = Duration::from_millis(u64::from(duration_ms).saturating_add(4_000));
    let outcome = tokio::time::timeout(timeout_dur, async {
        // Local SOCK_SEQPACKET discovery server (unary CBOR response).
        if let Some(path) = local_uds
            && !server.starts_with("qmux://")
            && !server.starts_with("mux+unix://")
            && mesh::paths::seqpacket_is_connectable(std::path::Path::new(path))
        {
            let req = TaggedRecord {
                component: NameOrTag::Tag(DISCOVERY_COMPONENT as u32),
                method: NameOrTag::Tag(DISCOVERY_NODES_METHOD as u32),
                id: Some(json!(1)),
                env: [
                    (NameOrTag::Tag(1), json!(duration_ms)),
                    (NameOrTag::Tag(2), json!(retained)),
                    (NameOrTag::Tag(3), json!(active)),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            };
            let reply = mesh::rpc::call_seqpacket_record(std::path::Path::new(path), &req)
                .await?
                .context("discovery server returned no response")?;
            return ingest_structured_nodes_reply(node, server, server, &reply);
        }

        // Stream-based discovery server (`qmux://`, `mux+unix://`, `quic://`, `via://`,
        // `uds://`, `/path`, or peer FQDN resolved via `PeerRegistry`).
        let req_bytes = encode_discovery_nodes_request(1, duration_ms, retained, active)?;
        let dummy_record = TaggedRecord {
            component: NameOrTag::Tag(DISCOVERY_COMPONENT as u32),
            method: NameOrTag::Tag(DISCOVERY_NODES_METHOD as u32),
            id: Some(json!(1)),
            ..Default::default()
        };
        let mut stream =
            crate::quic::open_egress_stream_for_discovery(node, server, &dummy_record).await?;
        tokio::io::AsyncWriteExt::write_all(&mut stream, &req_bytes).await?;
        tokio::io::AsyncWriteExt::shutdown(&mut stream).await?;
        let mut raw = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut raw).await?;

        let rows = decode_discovery_nodes_stream(&raw)?;
        let mut count = 0usize;
        for row in &rows {
            if node.discovery.observe_row(row, server, server, None)? {
                count += 1;
            }
        }
        Ok::<usize, anyhow::Error>(count)
    })
    .await;

    match outcome {
        Ok(Ok(count)) => ProviderScanReport {
            server: server.to_owned(),
            status: "ok".into(),
            observations: count,
            error: None,
        },
        Ok(Err(err)) => ProviderScanReport {
            server: server.to_owned(),
            status: "error".into(),
            observations: 0,
            error: Some(format!("{err:#}")),
        },
        Err(_) => ProviderScanReport {
            server: server.to_owned(),
            status: "timeout".into(),
            observations: 0,
            error: Some("discovery.nodes timed out".into()),
        },
    }
}

fn ingest_structured_nodes_reply(
    node: &crate::MeshNode,
    source: &str,
    reporter: &str,
    reply: &TaggedRecord,
) -> Result<usize> {
    if let Some(err) = &reply.error {
        bail!("discovery.nodes error from {source}: {err}");
    }
    let Some(result) = reply.result.as_ref() else {
        return Ok(0);
    };
    let rows = result
        .get("observations")
        .or_else(|| result.get("2"))
        .or_else(|| result.get("nodes"))
        .and_then(Value::as_array);
    let Some(rows) = rows else {
        return Ok(0);
    };
    let mut count = 0usize;
    for row in rows {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let Some(raw_record) = obj
            .get("record")
            .or_else(|| obj.get("6"))
            .and_then(decode_json_bytes)
        else {
            continue;
        };
        let bearer = obj
            .get("bearer")
            .or_else(|| obj.get("9"))
            .and_then(Value::as_str)
            .unwrap_or("now");
        let peer_mac = obj
            .get("peer")
            .or_else(|| obj.get("peer_mac"))
            .or_else(|| obj.get("1"))
            .and_then(|v| {
                decode_json_bytes(v)
                    .and_then(|b| b.try_into().ok())
                    .or_else(|| v.as_str().and_then(parse_mac))
            });
        let rssi_dbm = obj
            .get("rssi_dbm")
            .or_else(|| obj.get("rssi"))
            .or_else(|| obj.get("2"))
            .and_then(Value::as_i64)
            .and_then(|n| i16::try_from(n).ok());
        let channel = obj
            .get("channel")
            .or_else(|| obj.get("3"))
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok());
        let retained = obj
            .get("retained")
            .or_else(|| obj.get("10"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let origin_crawled = obj
            .get("origin")
            .or_else(|| obj.get("8"))
            .and_then(Value::as_u64)
            .is_some_and(|v| v == 1);
        let endpoint = obj
            .get("endpoint")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if node.discovery.observe_announce(
            &raw_record,
            source,
            reporter,
            bearer,
            peer_mac,
            endpoint,
            rssi_dbm,
            channel,
            origin_crawled,
            retained,
            None,
        )? {
            count += 1;
        }
    }
    Ok(count)
}

fn decode_json_bytes(val: &Value) -> Option<Vec<u8>> {
    if let Some(s) = val.as_str() {
        if let Some(hex) = s.strip_prefix("hex:") {
            return hex_decode(hex);
        }
        if let Some(b64) = s.strip_prefix("base64:") {
            return decode_base64_std(b64);
        }
        return hex_decode(s);
    }
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect();
    }
    None
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let clean = text.trim();
    if clean.is_empty() || !clean.len().is_multiple_of(2) || !clean.is_ascii() {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

fn mac_encode(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let clean = text.replace(':', "");
    let bytes = hex_decode(&clean)?;
    bytes.try_into().ok()
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::load_or_generate_keys_save;

    #[test]
    fn signed_announce_round_trips_verifies_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let key = load_or_generate_keys_save(dir.path());
        let v6 = "fe80::1234".parse::<Ipv6Addr>().unwrap().octets();
        let wire = sign_local_announce(&key, Some("lora1"), Some("mesh"), 5228, Some(v6), 42)
            .unwrap();

        let decoded = AnnounceRecord::decode(&wire).expect("decode signed announce");
        assert!(decoded.verify_signature(&wire));
        assert_eq!(decoded.device_name.as_deref(), Some("lora1"));
        assert_eq!(decoded.device_domain.as_deref(), Some("mesh"));
        assert_eq!(decoded.udp_port, 5228);
        assert_eq!(decoded.uptime_secs, 42);
        assert!(decoded.vip6().is_some());

        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let inv = DiscoveryInventory::new(DiscoveryConfig::default());
        assert!(!inv
            .observe_announce(
                &tampered,
                "test",
                "test",
                "now",
                Some([2; 6]),
                None,
                Some(-50),
                Some(6),
                false,
                false,
                None,
            )
            .unwrap());
        assert!(inv.list().is_empty());

        assert!(inv
            .observe_announce(
                &wire,
                "lmesh",
                "lmesh",
                "now",
                Some([2; 6]),
                Some("quic://10.0.0.5:5228".into()),
                Some(-44),
                Some(6),
                false,
                false,
                None,
            )
            .unwrap());
        assert_eq!(inv.list().len(), 1);
        let stream = inv.encode_nodes_stream(77).unwrap();
        let rows = decode_discovery_nodes_stream(&stream).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bearer, "now");
        assert_eq!(rows[0].peer_mac, Some([2; 6]));
        assert_eq!(rows[0].rssi_dbm, Some(-44));
    }

    #[test]
    fn announce_signature_preserves_unknown_fields_and_requires_ascending_tags() {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let dir = tempfile::tempdir().unwrap();
        let key = load_or_generate_keys_save(dir.path());
        let ecdsa = key.key_data().ecdsa().unwrap();
        let secret = p256::SecretKey::from_slice(ecdsa.private_key_bytes()).unwrap();
        let pub_bytes = secret.public_key().to_sec1_point(true).as_bytes().to_vec();
        let dev_id = sha256_digest(&SHA256, &pub_bytes).as_ref()[..16].to_vec();

        // Build an unsigned announce containing an unknown future field 99.
        let mut unsigned = WireEncoder::to_vec();
        unsigned.begin_tagged().unwrap();
        unsigned.u64(1).unwrap();
        unsigned.u64(DISCOVERY_COMPONENT).unwrap();
        unsigned.u64(2).unwrap();
        unsigned.u64(ANNOUNCE_METHOD).unwrap();
        unsigned.u64(5).unwrap();
        unsigned.begin_tagged().unwrap();
        unsigned.u64(FIELD_DEVICE_ID).unwrap();
        unsigned.bytes(&dev_id).unwrap();
        unsigned.u64(FIELD_UPTIME_SECS).unwrap();
        unsigned.u64(12).unwrap();
        unsigned.u64(FIELD_PUBLIC_KEY).unwrap();
        unsigned.bytes(&pub_bytes).unwrap();
        unsigned.u64(99).unwrap();
        unsigned.bytes(b"future").unwrap();
        unsigned.end().unwrap();
        unsigned.end().unwrap();
        let unsigned_wire = unsigned.finish_vec();
        let sig: Signature = SigningKey::from(&secret).sign(&unsigned_wire);

        // Insert field 6 (signature) in ascending tag order before tag 99.
        let mut signed = WireEncoder::to_vec();
        signed.begin_tagged().unwrap();
        signed.u64(1).unwrap();
        signed.u64(DISCOVERY_COMPONENT).unwrap();
        signed.u64(2).unwrap();
        signed.u64(ANNOUNCE_METHOD).unwrap();
        signed.u64(5).unwrap();
        signed.begin_tagged().unwrap();
        signed.u64(FIELD_DEVICE_ID).unwrap();
        signed.bytes(&dev_id).unwrap();
        signed.u64(FIELD_UPTIME_SECS).unwrap();
        signed.u64(12).unwrap();
        signed.u64(FIELD_PUBLIC_KEY).unwrap();
        signed.bytes(&pub_bytes).unwrap();
        signed.u64(FIELD_SIGNATURE).unwrap();
        signed.bytes(&sig.to_bytes()).unwrap();
        signed.u64(99).unwrap();
        signed.bytes(b"future").unwrap();
        signed.end().unwrap();
        signed.end().unwrap();
        let signed_wire = signed.finish_vec();
        let dec = AnnounceRecord::decode(&signed_wire).unwrap();
        assert!(dec.verify_signature(&signed_wire));

        // Appending an unsigned field 99 onto an already-signed announce must fail verification.
        let base_wire = sign_local_announce(&key, None, None, 0, None, 12).unwrap();
        let base_rec = api_envelope::decode(&base_wire).unwrap();
        let bf = base_rec.fields.unwrap();
        let mut injected = WireEncoder::to_vec();
        injected.begin_tagged().unwrap();
        injected.u64(1).unwrap();
        injected.u64(DISCOVERY_COMPONENT).unwrap();
        injected.u64(2).unwrap();
        injected.u64(ANNOUNCE_METHOD).unwrap();
        injected.u64(5).unwrap();
        injected.raw(&bf[..bf.len() - 1]).unwrap();
        injected.u64(99).unwrap();
        injected.bytes(b"tamper").unwrap();
        injected.end().unwrap();
        injected.end().unwrap();
        let injected_wire = injected.finish_vec();
        let injected_dec = AnnounceRecord::decode(&injected_wire).unwrap();
        assert!(!injected_dec.verify_signature(&injected_wire));

        // Out-of-order tags (2 before 1) and duplicate tags (1, 1) fail decode & verify.
        let mut ooo = WireEncoder::to_vec();
        ooo.begin_tagged().unwrap();
        ooo.u64(1).unwrap();
        ooo.u64(DISCOVERY_COMPONENT).unwrap();
        ooo.u64(2).unwrap();
        ooo.u64(ANNOUNCE_METHOD).unwrap();
        ooo.u64(5).unwrap();
        ooo.begin_tagged().unwrap();
        ooo.u64(FIELD_UPTIME_SECS).unwrap();
        ooo.u64(1).unwrap();
        ooo.u64(FIELD_DEVICE_ID).unwrap();
        ooo.bytes(&dev_id).unwrap();
        ooo.end().unwrap();
        ooo.end().unwrap();
        assert!(AnnounceRecord::decode(&ooo.finish_vec()).is_none());

        let mut dup = WireEncoder::to_vec();
        dup.begin_tagged().unwrap();
        dup.u64(1).unwrap();
        dup.u64(DISCOVERY_COMPONENT).unwrap();
        dup.u64(2).unwrap();
        dup.u64(ANNOUNCE_METHOD).unwrap();
        dup.u64(5).unwrap();
        dup.begin_tagged().unwrap();
        dup.u64(FIELD_DEVICE_ID).unwrap();
        dup.bytes(&dev_id).unwrap();
        dup.u64(FIELD_DEVICE_ID).unwrap();
        dup.bytes(&dev_id).unwrap();
        dup.end().unwrap();
        dup.end().unwrap();
        assert!(AnnounceRecord::decode(&dup.finish_vec()).is_none());
    }

    #[test]
    fn discovery_persists_reloads_and_tracks_writer_subdirs_and_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("files/discovery");
        let peer_a_key = load_or_generate_keys_save(&dir.path().join("peer_a"));
        let peer_b_key = load_or_generate_keys_save(&dir.path().join("peer_b"));
        let wire_a = sign_local_announce(&peer_a_key, Some("alpha"), Some("mesh"), 5228, None, 10)
            .unwrap();
        let wire_b = sign_local_announce(&peer_b_key, Some("beta"), Some("mesh"), 5228, None, 20)
            .unwrap();
        let ann_a = AnnounceRecord::decode(&wire_a).unwrap();
        let id_a = ann_a.canonical_id().unwrap();
        let ann_b = AnnounceRecord::decode(&wire_b).unwrap();
        let id_b = ann_b.canonical_id().unwrap();

        let cfg = DiscoveryConfig {
            state_dir: Some(state_dir.clone()),
            disable_default_servers: true,
            ..Default::default()
        };
        let inv = DiscoveryInventory::new(cfg.clone());
        assert!(inv
            .observe_announce(
                &wire_a,
                "scan",
                "scan",
                "udp",
                None,
                Some("quic://127.0.0.1:5228".into()),
                None,
                None,
                false,
                true,
                None,
            )
            .unwrap());

        // Persisted atomically to `<state_dir>/<id_a>.json` and survives reload.
        let file_a = state_dir.join(format!("{id_a}.json"));
        assert!(file_a.is_file());
        let reloaded = DiscoveryInventory::new(cfg.clone());
        let fetched = reloaded.get("alpha.mesh").expect("reloaded alpha");
        assert!(fetched.authenticated);
        assert_eq!(fetched.device_id.as_deref(), Some(id_a.as_str()));
        assert!(!fetched.raw_announce.is_empty());

        // Same-UID local observer (`lmesh`) writes directly into `<state_dir>/lmesh/<id_b>.json`.
        let lmesh_dir = state_dir.join("lmesh");
        std::fs::create_dir_all(&lmesh_dir).unwrap();
        let lmesh_file = lmesh_dir.join(format!("{id_b}.json"));
        std::fs::write(
            &lmesh_file,
            serde_json::to_vec_pretty(&json!({
                "device_id": id_b,
                "raw_announce": hex_encode(&wire_b),
                "endpoint": "espnow://aa:bb:cc:dd:ee:02",
                "paths": [{
                    "source": "lmesh",
                    "reporter": "lmesh",
                    "bearer": "now",
                    "peer_mac": "aa:bb:cc:dd:ee:02",
                    "endpoint": "espnow://aa:bb:cc:dd:ee:02",
                    "rssi_dbm": -41,
                    "channel": 6,
                    "last_seen_ms": epoch_ms(),
                    "origin_crawled": false,
                    "retained": true,
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        // Tampered writer file must be ignored.
        let mut bad_wire = wire_b.clone();
        let last = bad_wire.len() - 1;
        bad_wire[last] ^= 0x55;
        std::fs::write(
            lmesh_dir.join("deadbeef00000001.json"),
            serde_json::to_vec_pretty(&json!({
                "raw_announce": hex_encode(&bad_wire),
                "bearer": "now",
            }))
            .unwrap(),
        )
        .unwrap();

        // Transparently picked up without any RPC call.
        let beta = reloaded.get("beta.mesh").expect("picked up from lmesh dir");
        assert!(beta.authenticated);
        assert_eq!(beta.paths.len(), 1);
        assert_eq!(beta.paths[0].source, "lmesh");
        assert_eq!(reloaded.list().len(), 2);

        // Removing `<state_dir>/lmesh/<id_b>.json` prunes `beta` cleanly on next read.
        std::fs::remove_file(&lmesh_file).unwrap();
        assert!(reloaded.get("beta.mesh").is_none());
        assert_eq!(reloaded.list().len(), 1);

        // Removing the generic file `<state_dir>/<id_a>.json` prunes `alpha` as well.
        std::fs::remove_file(&file_a).unwrap();
        assert!(reloaded.get("alpha.mesh").is_none());
        assert!(reloaded.list().is_empty());
    }
}
