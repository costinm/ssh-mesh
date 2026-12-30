use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::process::Command;
use tracing::{debug, error, info};

use super::config::{JobConfig, WorkItem};

/// Trait for executing scheduled jobs.
#[async_trait]
pub trait JobExecutor: Send + Sync {
    /// Execute a job with its pending work items.
    /// Returns Ok(()) if the job was started successfully.
    async fn execute(&self, job: &JobConfig, work_items: &[WorkItem]) -> Result<()>;
}

/// Executor that spawns jobs directly via standard tokio::process::Command.
/// Useful for standalone apps or tests without a running mesh-init daemon.
pub struct CommandExecutor;

#[async_trait]
impl JobExecutor for CommandExecutor {
    async fn execute(&self, job: &JobConfig, work_items: &[WorkItem]) -> Result<()> {
        info!("CommandExecutor starting job: {}", job.key);

        let (command, args): (&str, &[String]) = if let Some((cmd, rest)) = job.spec.argv.split_first() {
            (cmd.as_str(), rest)
        } else {
            let cmd = job.spec.service.as_deref().unwrap_or(&job.spec.name);
            (cmd, &[])
        };
        let mut cmd = Command::new(command);
        cmd.args(args);

        // Pass work item IDs via env var, or just ignore for simple jobs
        if !work_items.is_empty() {
            let ids: Vec<String> = work_items.iter().map(|w| w.id.clone()).collect();
            cmd.env("MESH_JOB_WORK_ITEMS", ids.join(","));
        }

        match cmd.spawn() {
            Ok(mut child) => {
                let name = job.key.clone();
                tokio::spawn(async move {
                    match child.wait().await {
                        Ok(status) => debug!("Job {} exited with status: {}", name, status),
                        Err(e) => error!("Job {} wait error: {}", name, e),
                    }
                });
                Ok(())
            }
            Err(e) => {
                error!("Failed to spawn job {}: {}", job.key, e);
                Err(anyhow::anyhow!("Failed to spawn job {}: {}", job.key, e))
            }
        }
    }
}

/// Executor that sends a start request over UDS to the mesh-init daemon.
/// External processes spawned this way are isolated, treated as services,
/// and may run as separate users.
pub struct MeshInitExecutor {
    pub socket_path: String,
}

impl MeshInitExecutor {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }
}

#[async_trait]
impl JobExecutor for MeshInitExecutor {
    async fn execute(&self, job: &JobConfig, work_items: &[WorkItem]) -> Result<()> {
        let target_name = job.spec.service.as_deref().unwrap_or(&job.spec.name);
        info!("MeshInitExecutor requesting start for job: {}", job.key);

        let mut env = std::collections::HashMap::new();
        if !work_items.is_empty() {
            let ids: Vec<String> = work_items.iter().map(|w| w.id.clone()).collect();
            env.insert("MESH_JOB_WORK_ITEMS".to_string(), ids.join(","));
        }

        let seqpacket_path = std::env::var("MESH_INIT_SEQPACKET_SOCK").unwrap_or_else(|_| {
            if self.socket_path.ends_with(".fval") {
                self.socket_path.clone()
            } else {
                format!("{}.fval", self.socket_path)
            }
        });
        let record = crate::tagged::TaggedRecord {
            component: crate::tagged::NameOrTag::Name("mesh-init".to_string()),
            method: crate::tagged::NameOrTag::Name("start".to_string()),
            id: Some(serde_json::json!(1)),
            env: [
                (
                    crate::tagged::NameOrTag::Name("name".to_string()),
                    serde_json::json!(target_name),
                ),
                (
                    crate::tagged::NameOrTag::Name("args".to_string()),
                    serde_json::json!(Vec::<String>::new()),
                ),
                (
                    crate::tagged::NameOrTag::Name("env".to_string()),
                    serde_json::json!(env),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let reply = crate::rpc::call_seqpacket_record(&seqpacket_path, &record)
            .await
            .context("failed to send start request to mesh-init seqpacket socket")?
            .context("mesh-init closed seqpacket socket without a response")?;
        crate::rpc::unwrap_rpc_result(&reply)
            .map(|_| ())
            .context("MeshInit daemon failed to start job")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tagged::{NameOrTag, TaggedRecord};

    #[tokio::test]
    async fn mesh_init_executor_sends_seqpacket_cbor_start() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let listener = crate::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();

        let server = tokio::spawn(async move {
            let sock = listener.accept().await.unwrap();
            let (record, fds) = sock.recv_cbor_record().await.unwrap().unwrap();
            assert!(fds.is_empty());
            assert_eq!(record.component, NameOrTag::Name("mesh-init".to_string()));
            assert_eq!(record.method, NameOrTag::Name("start".to_string()));
            assert_eq!(
                record.env.get(&NameOrTag::Name("name".to_string())),
                Some(&serde_json::json!("nightly-backup"))
            );
            let reply = TaggedRecord {
                id: record.id,
                result: Some(serde_json::json!({"success": true, "data": {}})),
                ..Default::default()
            };
            sock.send_cbor_record(&reply, &[]).await.unwrap();
        });

        let executor = MeshInitExecutor::new(sock_path.to_string_lossy().into_owned());
        let job = JobConfig {
            key: "nightly-backup".to_string(),
            spec: crate::jobs::config::JobSpec {
                name: "nightly-backup".to_string(),
                service: Some("nightly-backup".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        executor.execute(&job, &[]).await.unwrap();
        server.await.unwrap();
    }
}
