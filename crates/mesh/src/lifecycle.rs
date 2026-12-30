//! Common supervisor lifecycle notifications for mesh services.
//!
//! mesh-init delivers freeze/thaw requests over the service's mesh Unix
//! socket. For the freeze handshake (phase 2c) the reply carries `ready` or
//! `busy`: the service pauses its accept loop, re-checks its counters and
//! either confirms the epoch or cancels the freeze when a request is in
//! flight.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, Result};
use serde_json::json;
use tokio::sync::broadcast;
use tokio::time::{Duration, timeout};

use crate::generated_api_ids::{
    COMPONENT_MESH, FIELD_MESH_LIFECYCLE_ACTION, FIELD_MESH_LIFECYCLE_CAUSE,
    FIELD_MESH_LIFECYCLE_EPOCH, FIELD_MESH_LIFECYCLE_OBSERVED, FIELD_MESH_LIFECYCLE_TRIM_LEVEL,
    METHOD_MESH_LIFECYCLE,
};
use crate::tagged::{NameOrTag, TaggedRecord};

/// One memory reclaim trim level, in the spirit of Android onTrimMemory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrimLevel {
    /// Release caches that are cheap to rebuild.
    Background,
    /// Release larger caches, still inexpensive.
    Ui,
    /// Drop everything reclaimable, e.g. before a code stop.
    Complete,
}

/// Linux supervisor transition delivered to a managed mesh service.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleAction {
    Freeze,
    Unfreeze,
    /// Ask the application to prepare for an upcoming freeze of the given
    /// epoch; the reply must be `ready` or `busy`.
    PrepareFreeze {
        epoch: u64,
    },
    /// Ask the application to drop caches it can rebuild.
    Trim {
        level: TrimLevel,
    },
    /// Tell the application the supervisor is shutting it down cleanly.
    Stop,
}

/// Why a Linux supervisor reported a lifecycle transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleCause {
    Requested,
    External,
    /// Idle policy drove the transition.
    Idle,
    /// Pressure policy drove the transition.
    Pressure,
    /// An incoming connection or request woke the service.
    Activity,
}

/// Linux supervisor lifecycle event delivered over the local mesh service API.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct LifecycleEvent {
    pub action: LifecycleAction,
    pub cause: LifecycleCause,
    pub observed: bool,
}

impl LifecycleEvent {
    /// Encode this lifecycle event into tagged wire fields matching `proto/mesh.proto`.
    pub fn to_tagged_env(&self) -> Result<BTreeMap<NameOrTag, serde_json::Value>> {
        let mut env = BTreeMap::new();
        match &self.action {
            LifecycleAction::Freeze => {
                env.insert(NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION), json!("freeze"));
            }
            LifecycleAction::Unfreeze => {
                env.insert(
                    NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION),
                    json!("unfreeze"),
                );
            }
            LifecycleAction::Stop => {
                env.insert(NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION), json!("stop"));
            }
            LifecycleAction::PrepareFreeze { epoch } => {
                env.insert(
                    NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION),
                    json!("prepare_freeze"),
                );
                env.insert(NameOrTag::Tag(FIELD_MESH_LIFECYCLE_EPOCH), json!(epoch));
            }
            LifecycleAction::Trim { level } => {
                env.insert(NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION), json!("trim"));
                env.insert(
                    NameOrTag::Tag(FIELD_MESH_LIFECYCLE_TRIM_LEVEL),
                    serde_json::to_value(level)?,
                );
            }
        }
        env.insert(
            NameOrTag::Tag(FIELD_MESH_LIFECYCLE_CAUSE),
            serde_json::to_value(self.cause)?,
        );
        env.insert(
            NameOrTag::Tag(FIELD_MESH_LIFECYCLE_OBSERVED),
            json!(self.observed),
        );
        Ok(env)
    }

    /// Decode a lifecycle event from flat typed fields (`action`, `cause`,
    /// `observed`, `epoch`, `trim_level`), while accepting the legacy
    /// externally-tagged object form for `prepare_freeze` and `trim`.
    pub fn from_fields(fields: &serde_json::Map<String, serde_json::Value>) -> Result<Self> {
        let raw_action = fields
            .get("action")
            .context("missing mesh.lifecycle field `action`")?;
        let action = match raw_action {
            serde_json::Value::String(name) => match name.as_str() {
                "freeze" => LifecycleAction::Freeze,
                "unfreeze" => LifecycleAction::Unfreeze,
                "stop" => LifecycleAction::Stop,
                "prepare_freeze" => {
                    let epoch = fields
                        .get("epoch")
                        .and_then(serde_json::Value::as_u64)
                        .context("prepare_freeze requires integer field `epoch`")?;
                    LifecycleAction::PrepareFreeze { epoch }
                }
                "trim" => {
                    let level_value = fields
                        .get("trim_level")
                        .context("trim requires string field `trim_level`")?;
                    let level: TrimLevel = serde_json::from_value(level_value.clone())
                        .context("invalid mesh.lifecycle field `trim_level`")?;
                    LifecycleAction::Trim { level }
                }
                other => anyhow::bail!("unknown mesh.lifecycle action {other:?}"),
            },
            serde_json::Value::Object(_) => serde_json::from_value::<LifecycleAction>(
                raw_action.clone(),
            )
            .context("invalid legacy mesh.lifecycle action object")?,
            other => anyhow::bail!("invalid mesh.lifecycle action value {other}"),
        };
        let cause: LifecycleCause = serde_json::from_value(
            fields
                .get("cause")
                .cloned()
                .context("missing mesh.lifecycle field `cause`")?,
        )
        .context("invalid mesh.lifecycle field `cause`")?;
        let observed = fields
            .get("observed")
            .and_then(serde_json::Value::as_bool)
            .context("missing or non-boolean mesh.lifecycle field `observed`")?;
        Ok(Self {
            action,
            cause,
            observed,
        })
    }

    /// Decode a lifecycle event directly from a tagged wire record.
    pub fn from_tagged_record(record: &TaggedRecord) -> Result<Self> {
        let mut fields = serde_json::Map::new();
        for (name, tag) in [
            ("action", FIELD_MESH_LIFECYCLE_ACTION),
            ("cause", FIELD_MESH_LIFECYCLE_CAUSE),
            ("observed", FIELD_MESH_LIFECYCLE_OBSERVED),
            ("epoch", FIELD_MESH_LIFECYCLE_EPOCH),
            ("trim_level", FIELD_MESH_LIFECYCLE_TRIM_LEVEL),
        ] {
            if let Some(value) = record
                .env
                .get(&NameOrTag::Tag(tag))
                .or_else(|| record.env.get(&NameOrTag::Name(name.to_owned())))
            {
                fields.insert(name.to_owned(), value.clone());
            }
        }
        Self::from_fields(&fields)
    }
}

/// A service's answer to `PrepareFreeze`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FreezeRequestReply {
    /// The service paused accepting and confirms the freeze epoch.
    Ready,
    /// The service is active; the freeze is cancelled.
    Busy,
}

/// The parsed result of a lifecycle notification round trip.
#[derive(Debug, Clone, PartialEq)]
pub struct LifecycleReply {
    pub success: bool,
    pub error: Option<String>,
    /// Echoed freeze epoch, when present.
    pub epoch: Option<u64>,
    /// The service's verdict, when it replied to a freeze handshake.
    pub reply: Option<FreezeRequestReply>,
}

fn lifecycle_bus() -> &'static broadcast::Sender<LifecycleEvent> {
    static BUS: OnceLock<broadcast::Sender<LifecycleEvent>> = OnceLock::new();
    BUS.get_or_init(|| broadcast::channel(32).0)
}

/// Subscribe to lifecycle events accepted by this process's mesh service.
pub fn subscribe() -> broadcast::Receiver<LifecycleEvent> {
    lifecycle_bus().subscribe()
}

pub fn publish(event: LifecycleEvent) -> usize {
    lifecycle_bus().send(event).unwrap_or(0)
}

/// Deliver one correlated lifecycle request to a service's FVal4
/// `SOCK_SEQPACKET` mesh socket (`.fval`), falling back to a `SOCK_STREAM`
/// Tagged-CBOR endpoint when only the stream socket is connectable.
///
/// A missing socket is reported as a delivery failure, not an error, because
/// services without mesh endpoints cannot participate in handshakes.
pub async fn notify(socket_path: &Path, event: &LifecycleEvent) -> Result<LifecycleReply> {
    let request_id = json!("mesh-init-lifecycle");
    let env = event.to_tagged_env()?;
    let request = TaggedRecord {
        component: NameOrTag::Tag(COMPONENT_MESH),
        method: NameOrTag::Tag(METHOD_MESH_LIFECYCLE),
        id: Some(request_id.clone()),
        env,
        ..Default::default()
    };
    let reply = timeout(Duration::from_millis(500), async {
        let fval_path = crate::seqpacket::seqpacket_path(socket_path);
        match crate::seqpacket::UnixSeqpacket::connect(&fval_path).await {
            Ok(stream) => {
                stream.send_fval_record(&request, &[]).await?;
                let (reply, _) = stream
                    .recv_fval_record()
                    .await?
                    .context("service closed lifecycle seqpacket socket")?;
                Ok::<_, anyhow::Error>(reply)
            }
            Err(seq_err) if fval_path != socket_path => {
                if let Ok(mut stream) = tokio::net::UnixStream::connect(socket_path).await {
                    crate::wire::write_cbor_record(&mut stream, &request).await?;
                    let reply = crate::wire::read_cbor_record(&mut stream)
                        .await?
                        .context("service closed lifecycle stream socket")?;
                    Ok::<_, anyhow::Error>(reply)
                } else {
                    Err(seq_err).with_context(|| format!("connect {}", fval_path.display()))
                }
            }
            Err(seq_err) => {
                Err(seq_err).with_context(|| format!("connect {}", fval_path.display()))
            }
        }
    })
    .await
    .context("lifecycle notification timed out")??;
    if reply.id.as_ref() != Some(&request_id) {
        anyhow::bail!("service returned an uncorrelated lifecycle response");
    }
    if let Some(error) = reply.error {
        let message = error
            .get("message")
            .and_then(|m| m.as_str())
            .map(str::to_string)
            .or_else(|| error.as_str().map(str::to_string))
            .unwrap_or_else(|| error.to_string());
        return Ok(LifecycleReply {
            success: false,
            error: Some(message),
            epoch: None,
            reply: None,
        });
    }
    let pane = reply
        .result
        .context("service lifecycle response has no result")?;
    let verdict = match pane
        .get("2")
        .or_else(|| pane.get("freeze"))
        .and_then(|f| f.as_str())
    {
        Some("ready") => Some(FreezeRequestReply::Ready),
        Some("busy") => Some(FreezeRequestReply::Busy),
        _ => None,
    };
    Ok(LifecycleReply {
        success: true,
        error: pane
            .get("4")
            .or_else(|| pane.get("error"))
            .and_then(|e| e.as_str())
            .map(str::to_string),
        epoch: pane
            .get("3")
            .or_else(|| pane.get("epoch"))
            .and_then(serde_json::Value::as_u64),
        reply: verdict,
    })
}

/// Convenience wrapper used by callers that only need delivery success.
pub async fn notified(socket_path: &Path, event: &LifecycleEvent) -> bool {
    matches!(notify(socket_path, event).await, Ok(reply) if reply.success)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn notify_sends_correlated_fval4_to_service_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mesh.sock");
        let fval_socket = dir.path().join("mesh.sock.fval");
        let listener = crate::seqpacket::UnixSeqpacketListener::bind(&fval_socket).unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let stream = listener.accept().await.unwrap();
                let (request, _) = stream.recv_fval_record().await.unwrap().unwrap();
                assert_eq!(request.component, NameOrTag::Tag(COMPONENT_MESH));
                assert_eq!(request.method, NameOrTag::Tag(METHOD_MESH_LIFECYCLE));
                assert_eq!(
                    request.env.get(&NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION)),
                    Some(&json!("unfreeze"))
                );
                let reply = crate::wire::response_ok(request.id.unwrap(), json!({}));
                stream.send_fval_record(&reply, &[]).await.unwrap();
            }
        });

        for target in [&socket, &fval_socket] {
            let reply = notify(
                target,
                &LifecycleEvent {
                    action: LifecycleAction::Unfreeze,
                    cause: LifecycleCause::External,
                    observed: false,
                },
            )
            .await
            .unwrap();
            assert!(reply.success);
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn prepare_freeze_reads_ready_and_busy_replies() {
        let bodies: &[(serde_json::Value, Option<FreezeRequestReply>)] = &[
            (
                json!({"freeze": "ready", "epoch": 7}),
                Some(FreezeRequestReply::Ready),
            ),
            (
                json!({"freeze": "busy", "epoch": 7}),
                Some(FreezeRequestReply::Busy),
            ),
            (
                json!({"2": "ready", "3": 7}),
                Some(FreezeRequestReply::Ready),
            ),
            (
                json!({"2": "busy", "3": 7}),
                Some(FreezeRequestReply::Busy),
            ),
            (json!({}), None),
        ];
        for (body, expected) in bodies {
            let body = body.clone();
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("mesh.sock");
            let fval_socket = dir.path().join("mesh.sock.fval");
            let listener = crate::seqpacket::UnixSeqpacketListener::bind(&fval_socket).unwrap();
            let server = tokio::spawn(async move {
                let stream = listener.accept().await.unwrap();
                let (request, _) = stream.recv_fval_record().await.unwrap().unwrap();
                assert_eq!(request.component, NameOrTag::Tag(COMPONENT_MESH));
                assert_eq!(request.method, NameOrTag::Tag(METHOD_MESH_LIFECYCLE));
                assert_eq!(
                    request.env.get(&NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION)),
                    Some(&json!("prepare_freeze"))
                );
                assert_eq!(
                    request.env.get(&NameOrTag::Tag(FIELD_MESH_LIFECYCLE_EPOCH)),
                    Some(&json!(7))
                );
                let reply = crate::wire::response_ok(request.id.unwrap(), body);
                stream.send_fval_record(&reply, &[]).await.unwrap();
            });
            let reply = notify(
                &socket,
                &LifecycleEvent {
                    action: LifecycleAction::PrepareFreeze { epoch: 7 },
                    cause: LifecycleCause::Idle,
                    observed: false,
                },
            )
            .await
            .unwrap();
            assert_eq!(reply.reply, *expected);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn reject_pares_down_to_error_reply() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mesh.sock");
        let fval_socket = dir.path().join("mesh.sock.fval");
        let listener = crate::seqpacket::UnixSeqpacketListener::bind(&fval_socket).unwrap();
        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (request, _) = stream.recv_fval_record().await.unwrap().unwrap();
            let reply = crate::wire::response_error(request.id.unwrap(), json!({"message": "busy"}));
            stream.send_fval_record(&reply, &[]).await.unwrap();
        });
        let reply = notify(
            &socket,
            &LifecycleEvent {
                action: LifecycleAction::Freeze,
                cause: LifecycleCause::Requested,
                observed: false,
            },
        )
        .await
        .unwrap();
        assert!(!reply.success);
        assert_eq!(reply.error.as_deref(), Some("busy"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn notify_falls_back_to_cbor_unix_stream_when_fval_absent() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mesh.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = crate::wire::read_cbor_record(&mut stream)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.component, NameOrTag::Tag(COMPONENT_MESH));
            assert_eq!(request.method, NameOrTag::Tag(METHOD_MESH_LIFECYCLE));
            assert_eq!(
                request.env.get(&NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION)),
                Some(&json!("unfreeze"))
            );
            let reply = crate::wire::response_ok(request.id.unwrap(), json!({}));
            crate::wire::write_cbor_record(&mut stream, &reply)
                .await
                .unwrap();
        });

        let reply = notify(
            &socket,
            &LifecycleEvent {
                action: LifecycleAction::Unfreeze,
                cause: LifecycleCause::External,
                observed: false,
            },
        )
        .await
        .unwrap();
        assert!(reply.success);
        server.await.unwrap();
    }

    #[test]
    fn lifecycle_trim_round_trips_typed_and_accepts_legacy_object_form() {
        let trim = LifecycleEvent {
            action: LifecycleAction::Trim {
                level: TrimLevel::Ui,
            },
            cause: LifecycleCause::Pressure,
            observed: true,
        };
        let env = trim.to_tagged_env().unwrap();
        assert_eq!(
            env.get(&NameOrTag::Tag(FIELD_MESH_LIFECYCLE_ACTION)),
            Some(&json!("trim"))
        );
        assert_eq!(
            env.get(&NameOrTag::Tag(FIELD_MESH_LIFECYCLE_TRIM_LEVEL)),
            Some(&json!("ui"))
        );
        let decoded = LifecycleEvent::from_tagged_record(&TaggedRecord {
            component: NameOrTag::Tag(COMPONENT_MESH),
            method: NameOrTag::Tag(METHOD_MESH_LIFECYCLE),
            env,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(decoded, trim);

        let legacy = json!({
            "action": {"prepare_freeze": {"epoch": 9}},
            "cause": "idle",
            "observed": false
        });
        let legacy_decoded =
            LifecycleEvent::from_fields(legacy.as_object().unwrap()).unwrap();
        assert_eq!(
            legacy_decoded,
            LifecycleEvent {
                action: LifecycleAction::PrepareFreeze { epoch: 9 },
                cause: LifecycleCause::Idle,
                observed: false,
            }
        );

        let legacy_trim = json!({
            "action": {"trim": {"level": "complete"}},
            "cause": "pressure",
            "observed": false
        });
        let legacy_trim_decoded =
            LifecycleEvent::from_fields(legacy_trim.as_object().unwrap()).unwrap();
        assert_eq!(
            legacy_trim_decoded,
            LifecycleEvent {
                action: LifecycleAction::Trim {
                    level: TrimLevel::Complete,
                },
                cause: LifecycleCause::Pressure,
                observed: false,
            }
        );
    }

    #[tokio::test]
    async fn prepare_freeze_preserves_full_64bit_epoch() {
        let large_epoch = (1u64 << 40) + 7;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mesh.sock");
        let fval_socket = dir.path().join("mesh.sock.fval");
        let listener = crate::seqpacket::UnixSeqpacketListener::bind(&fval_socket).unwrap();
        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (request, _) = stream.recv_fval_record().await.unwrap().unwrap();
            assert_eq!(
                request.env.get(&NameOrTag::Tag(FIELD_MESH_LIFECYCLE_EPOCH)),
                Some(&json!(large_epoch))
            );
            let reply = crate::wire::response_ok(
                request.id.unwrap(),
                json!({"2": "ready", "3": large_epoch}),
            );
            stream.send_fval_record(&reply, &[]).await.unwrap();
        });
        let reply = notify(
            &socket,
            &LifecycleEvent {
                action: LifecycleAction::PrepareFreeze { epoch: large_epoch },
                cause: LifecycleCause::Idle,
                observed: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(reply.reply, Some(FreezeRequestReply::Ready));
        assert_eq!(reply.epoch, Some(large_epoch));
        server.await.unwrap();
    }
}
