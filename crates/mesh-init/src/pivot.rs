//! Client for a development supervisor replacement.
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use mesh_init::{protocol::Request, server};
use tokio::time::{sleep, timeout};

const RPC_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(serde::Deserialize)]
struct Service {
    name: String,
    state: String,
    pid: Option<u32>,
    autostart: Option<bool>,
}

impl Service {
    fn autostarts(&self) -> bool {
        // Older supervisors omit autostart. Never wait for transient NAME@N slots.
        self.autostart.unwrap_or_else(|| {
            !self.name.rsplit_once('@').is_some_and(|(_, slot)| {
                !slot.is_empty() && slot.bytes().all(|b| b.is_ascii_digit())
            })
        })
    }
}

async fn running(socket: &str) -> Result<BTreeMap<String, u32>> {
    let request = Request::Status { name: None };
    let response = timeout(RPC_TIMEOUT, server::send_request(socket, &request)).await??;
    if let Some(error) = response.error {
        bail!("{error}");
    }
    let services: Vec<Service> = serde_json::from_value(response.data.context("missing status")?)?;
    Ok(services
        .into_iter()
        .filter(|s| s.state == "running" && s.autostarts())
        .filter_map(|s| Some((s.name, s.pid?)))
        .collect())
}

fn socket_id(socket: &str) -> Result<(u64, u64)> {
    let metadata = std::fs::metadata(socket)?;
    Ok((metadata.dev(), metadata.ino()))
}

pub async fn run(socket: &str, target: &Path) -> Result<()> {
    let target = target
        .canonicalize()
        .with_context(|| target.display().to_string())?;
    let command = target.to_str().context("pivot path must be UTF-8")?;
    let version = std::process::Command::new(&target)
        .arg("--version")
        .status()?;
    ensure!(version.success(), "{command} --version failed");
    let seq_socket = server::seqpacket_socket_path(socket);
    let old_socket = socket_id(&seq_socket)?;
    let before = running(socket).await?;
    eprintln!("Restarting {before:?} with {command}");
    let reply = timeout(RPC_TIMEOUT, server::send_pivot(socket, command)).await??;
    if let Some(error) = reply.error {
        bail!("{error}");
    }

    // The response only acknowledges scheduling. Never retry the pivot itself.
    timeout(Duration::from_secs(45), async {
        loop {
            sleep(Duration::from_millis(250)).await;
            if socket_id(&seq_socket).is_ok_and(|id| id != old_socket)
                && let Ok(now) = running(socket).await
                && before
                    .iter()
                    .all(|(name, pid)| now.get(name).is_some_and(|new| new != pid))
            {
                return;
            }
        }
    })
    .await
    .context("restart timed out; check mesh-init logs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_autostart_takes_priority_over_legacy_slot_names() {
        let mut service = Service {
            name: "app@1".into(),
            state: "running".into(),
            pid: Some(42),
            autostart: None,
        };
        assert!(!service.autostarts());
        service.autostart = Some(true);
        assert!(service.autostarts());
        service.name = "manual".into();
        service.autostart = Some(false);
        assert!(!service.autostarts());
        service.autostart = None;
        assert!(service.autostarts());
    }

    #[test]
    fn socket_id_uses_seqpacket_path_when_only_fval_exists() {
        let dir = tempfile::tempdir().unwrap();
        let base_sock = dir.path().join("mesh.sock");
        let fval_sock = dir.path().join("mesh.sock.fval");
        std::fs::write(&fval_sock, b"").unwrap();
        assert!(!base_sock.exists());

        let seq_socket = server::seqpacket_socket_path(&base_sock.to_string_lossy());
        assert_eq!(seq_socket, fval_sock.to_string_lossy());
        assert_eq!(socket_id(&seq_socket).unwrap(), socket_id(&fval_sock.to_string_lossy()).unwrap());
    }
}
