use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;
use tracing::{debug, error, info};

use super::config::{JobConfig, WorkItem};
use crate::protocol::Response;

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
        info!("CommandExecutor starting job: {}", job.name);

        let mut cmd = Command::new(&job.command);
        cmd.args(&job.args);

        // Pass environment variables
        for (k, v) in &job.env {
            cmd.env(k, v);
        }

        // Pass work item IDs via env var, or just ignore for simple jobs
        if !work_items.is_empty() {
            let ids: Vec<String> = work_items.iter().map(|w| w.id.clone()).collect();
            cmd.env("MESH_JOB_WORK_ITEMS", ids.join(","));
        }

        match cmd.spawn() {
            Ok(mut child) => {
                let name = job.name.clone();
                tokio::spawn(async move {
                    match child.wait().await {
                        Ok(status) => debug!("Job {} exited with status: {}", name, status),
                        Err(e) => error!("Job {} wait error: {}", name, e),
                    }
                });
                Ok(())
            }
            Err(e) => {
                error!("Failed to spawn job {}: {}", job.name, e);
                Err(anyhow::anyhow!("Failed to spawn job {}: {}", job.name, e))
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
        info!("MeshInitExecutor requesting start for job: {}", job.name);

        let mut env = job.env.clone();
        if !work_items.is_empty() {
            let ids: Vec<String> = work_items.iter().map(|w| w.id.clone()).collect();
            env.insert("MESH_JOB_WORK_ITEMS".to_string(), ids.join(","));
        }

        let cbor_socket = format!("{}.cbor", self.socket_path);
        if std::path::Path::new(&cbor_socket).exists() {
            let record = crate::tagged::TaggedRecord {
                component: crate::tagged::NameOrTag::Name("mesh-init".to_string()),
                method: crate::tagged::NameOrTag::Name("start".to_string()),
                id: Some(serde_json::json!(1)),
                env: [
                    (
                        crate::tagged::NameOrTag::Name("name".to_string()),
                        serde_json::json!(job.name),
                    ),
                    (
                        crate::tagged::NameOrTag::Name("args".to_string()),
                        serde_json::json!(job.args),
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
            let stream = crate::seqpacket::UnixSeqpacket::connect(&cbor_socket)
                .await
                .context("failed to connect to mesh-init seqpacket socket")?;
            stream.send_cbor_record(&record, &[]).await?;
            let (reply, _) = stream
                .recv_cbor_record()
                .await?
                .context("mesh-init closed seqpacket socket without a response")?;
            if let Some(error) = reply.error {
                anyhow::bail!("MeshInit daemon failed to start job: {}", error);
            }
            let result = reply
                .result
                .context("mesh-init seqpacket response missing result")?;
            let response: Response =
                serde_json::from_value(result).context("failed to parse daemon response")?;
            if !response.success {
                let err_msg = response
                    .error
                    .unwrap_or_else(|| "Unknown error".to_string());
                anyhow::bail!("MeshInit daemon failed to start job: {}", err_msg);
            }
            return Ok(());
        }

        let envelope = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "start",
            "params": {
                "name": job.name,
                "args": job.args,
                "env": env,
            }
        });

        let stream = UnixStream::connect(&self.socket_path)
            .await
            .context("failed to connect to mesh-init socket")?;

        let (reader, mut writer) = stream.into_split();
        let request_json = serde_json::to_vec(&envelope)?;

        writer.write_all(&request_json).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;

        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        reader.read_line(&mut line).await?;

        let val: serde_json::Value =
            serde_json::from_str(line.trim()).context("failed to parse daemon response")?;
        if val.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
            anyhow::bail!("mesh-init response is not JSON-RPC 2.0");
        }
        if let Some(error) = val.get("error") {
            let err_msg = error
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Unknown error");
            anyhow::bail!("MeshInit daemon failed to start job: {}", err_msg);
        }

        Ok(())
    }
}
