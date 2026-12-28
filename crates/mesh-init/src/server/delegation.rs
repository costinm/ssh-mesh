//! Translate authenticated broker assertions into local control credentials.

use std::os::unix::fs::MetadataExt;

use anyhow::{Context, Result, ensure};
use mesh::auth::{AuthConfig, ssh_mesh_uid};
use mesh::tagged::TaggedRecord;

use super::{ControlRequest, Request, decode_tagged_request};

fn trusted_owner(uid: u32, euid: u32) -> bool {
    if euid == 0 {
        mesh::auth::is_admin_or_root(uid)
    } else {
        uid == 0 || uid == euid
    }
}

pub(super) fn load() -> Result<AuthConfig> {
    let path = mesh::paths::AppPaths::for_app("mesh-init")
        .etc
        .join("auth.toml");
    if !path.try_exists()? {
        return Ok(AuthConfig::default());
    }
    // When running as root, trust root and admin (ADMIN_UID) so auth.toml does
    // not require root ownership. Reject symlinks and group/other-writable paths.
    let path = std::path::absolute(path)?;
    let euid = unsafe { libc::geteuid() };
    let parts: Vec<_> = path.ancestors().collect();
    for part in parts.into_iter().rev() {
        let meta = std::fs::symlink_metadata(part)?;
        let expected_type = if part == path {
            meta.is_file()
        } else {
            meta.is_dir()
        };
        ensure!(
            expected_type && trusted_owner(meta.uid(), euid) && meta.mode() & 0o022 == 0,
            "untrusted mesh-init authorization path: {}",
            part.display()
        );
    }
    AuthConfig::load(&path).with_context(|| format!("load {}", path.display()))
}

// These are the broker's own activation, hook and terminal operations. Proxied
// records always carry a principal, including an explicit anonymous principal.
fn broker_operation(record: &TaggedRecord, fd_count: usize) -> bool {
    match decode_tagged_request(record) {
        Ok(ControlRequest::Core(Request::StartTerminal {
            home: Some(_),
            uid: Some(_),
            compartment: None,
            argv: None,
            ..
        })) => matches!(fd_count, 1 | 3),
        Ok(ControlRequest::Core(
            Request::Start { .. }
            | Request::Stop { .. }
            | Request::PrepareActivation { .. }
            | Request::TerminalResize { .. }
            | Request::TerminalCommand { .. },
        )) => fd_count == 0,
        _ => false,
    }
}

pub(super) fn credentials(
    auth: &AuthConfig,
    uid: u32,
    gid: u32,
    record: &TaggedRecord,
    fd_count: usize,
) -> Result<(u32, u32)> {
    // Direct peers (including compartment job clients) retain kernel credentials.
    if Some(uid) != ssh_mesh_uid() {
        return Ok((uid, gid));
    }
    let Some(asserted) = &record.from else {
        ensure!(
            broker_operation(record, fd_count),
            "missing broker identity"
        );
        return Ok((uid, gid));
    };
    let peer = auth
        .resolve_uds_peer(uid, unsafe { libc::getuid() }, Some(asserted))
        .map_err(anyhow::Error::msg)?;
    ensure!(!peer.is_anonymous(), "anonymous caller");
    ensure!(
        peer.id.as_ref().is_none_or(|id| !id.trim().is_empty())
            && peer.email.as_ref().is_none_or(|email| {
                email.split_once('@').is_some_and(|(name, domain)| {
                    !name.is_empty() && !domain.is_empty() && !domain.contains('@')
                })
            }),
        "invalid broker principal"
    );
    let mut matches = auth.peers.iter().filter_map(|rule| {
        if rule.delegate.is_none() && rule.id == peer.id && rule.email == peer.email {
            rule.uid
        } else {
            None
        }
    });
    let mapped = matches.next().context("unmapped broker identity")?;
    ensure!(matches.next().is_none(), "ambiguous broker identity");
    ensure!(mapped != uid && mapped != u32::MAX, "invalid delegated UID");
    // Numeric service accounts on InitOS can lack a passwd entry, as in config.rs.
    let primary_gid = crate::config::resolve_primary_gid(mapped).unwrap_or(mapped);
    Ok((mapped, primary_gid))
}

#[cfg(test)]
mod tests {
    use mesh::auth::{ADMIN_UID, PeerIdentity};
    use serde_json::json;

    use super::*;
    use crate::server::{
        Daemon, encode_tagged_request, is_admin_peer_authorized_for, serve_control,
    };

    fn mappings() -> AuthConfig {
        toml::from_str(
            r#"
            [[peer]]
            id = "admin"
            uid = 2900
            [[peer]]
            email = "owner@example.org"
            uid = 3101
            [[peer]]
            id = "user"
            uid = 3102
            "#,
        )
        .unwrap()
    }

    #[test]
    fn only_the_broker_can_delegate_and_only_exact_mappings_count() {
        let broker = ssh_mesh_uid().unwrap();
        let mut auth = mappings();
        let mut record = encode_tagged_request("status", json!({})).unwrap();
        let mut principal = PeerIdentity::from_name("admin");
        principal.uid = Some(0);
        record.from = Some(principal);
        assert_eq!(
            credentials(&auth, 3102, 99, &record, 0).unwrap(),
            (3102, 99)
        );
        let admin = credentials(&auth, broker, 99, &record, 0).unwrap();
        assert_eq!(admin.0, ADMIN_UID);
        assert!(is_admin_peer_authorized_for(admin.0, 0));
        auth.peers.push(auth.peers[0].clone());
        auth.peers.last_mut().unwrap().uid = Some(0);
        assert!(credentials(&auth, broker, 99, &record, 0).is_err());
        for peer in [
            None,
            Some(PeerIdentity::anon()),
            Some(PeerIdentity::from_uid(0)),
            Some(PeerIdentity::from_name("owner@elsewhere.org")),
            Some(PeerIdentity::from_name("local-uid:0")),
        ] {
            record.from = peer;
            assert!(credentials(&auth, broker, 99, &record, 0).is_err());
        }
    }

    #[test]
    fn broker_terminal_accepts_pty_and_split_stdio_only() {
        let terminal = encode_tagged_request(
            "start_terminal",
            json!({"name":"user", "uid":3102, "home":"/home/user"}),
        )
        .unwrap();
        for count in 0..=4 {
            assert_eq!(broker_operation(&terminal, count), matches!(count, 1 | 3));
        }
    }

    #[test]
    fn broker_exception_never_applies_to_an_asserted_caller() {
        let broker = ssh_mesh_uid().unwrap();
        let auth = mappings();
        let mut record = encode_tagged_request("stop", json!({"name":"worker"})).unwrap();
        assert_eq!(
            credentials(&auth, broker, 99, &record, 0).unwrap(),
            (broker, 99)
        );
        record.from = Some(PeerIdentity::anon());
        assert!(credentials(&auth, broker, 99, &record, 0).is_err());
        record.from = Some(PeerIdentity::from_name("user"));
        assert_eq!(credentials(&auth, broker, 99, &record, 0).unwrap().0, 3102);
    }

    #[test]
    fn trusted_owner_allows_admin_for_root_daemon_only() {
        assert!(trusted_owner(0, 0));
        assert!(trusted_owner(ADMIN_UID, 0));
        for uid in [150, 1000, 2000, 3101] {
            assert!(!trusted_owner(uid, 0), "uid={uid}");
        }
        assert!(trusted_owner(0, 3101));
        assert!(trusted_owner(3101, 3101));
        for uid in [ADMIN_UID, 1000, 3102] {
            assert!(!trusted_owner(uid, 3101), "uid={uid}");
        }
    }

    #[tokio::test]
    async fn each_packet_uses_its_own_mapped_service_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.fval");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: vec![],
            socket_path: path.display().to_string(),
        });
        let mut worker = crate::process::ManagedProcess::new(crate::config::AppConfig {
            name: "worker".into(),
            uid: Some(3101),
            gid: Some(crate::config::resolve_primary_gid(3101).unwrap_or(3101)),
            ..Default::default()
        });
        worker.state = crate::states::ServiceState::Running;
        worker.target_state = worker.state;
        daemon.services.lock().insert("worker".into(), worker);
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&path).unwrap();
        let task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            // Simulate the credentials returned by SO_PEERCRED without changing process UID.
            serve_control(stream, daemon, ssh_mesh_uid().unwrap(), 99, &mappings()).await
        });
        let client = mesh::seqpacket::UnixSeqpacket::connect(&path)
            .await
            .unwrap();
        for (name, expected) in [
            ("admin", "has no cgroup"),
            ("owner@example.org", "has no cgroup"),
            ("unknown", "invalid delegation"),
            ("user", "peer UID 3102"),
            ("owner@example.org", "has no cgroup"),
        ] {
            let mut req = encode_tagged_request("freeze", json!({"name":"worker"})).unwrap();
            req.from = Some(PeerIdentity::from_name(name));
            client.send_fval_record(&req, &[]).await.unwrap();
            let (reply, _) = client.recv_fval_record().await.unwrap().unwrap();
            assert_eq!(reply.id, req.id);
            // Only the owner reaches the no-cgroup check. No process is frozen.
            let error = reply
                .error
                .or_else(|| reply.result.map(|v| v["error"].clone()))
                .unwrap();
            assert!(
                error.as_str().unwrap().contains(expected),
                "{name}: {error}"
            );
        }
        drop(client);
        task.await.unwrap().unwrap();
    }
}
