//! Generic mesh command client.
//!
//! The binary intentionally has no `mesh-init` or embedded SSH implementation.
//! Explicit RPC endpoints use mesh baseline codecs over UDS, TCP, or HTTP; a
//! bare host falls back to the system OpenSSH client, while `mux://` uses the
//! shared local ControlMaster implementation.

use std::io::Write as _;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use mesh::catalog::service_catalog_resolver;
use mesh::mux_client::MuxClient;
use mesh::rpc::{
    RpcEncoding, RpcEndpoint, RpcRegistry, RpcTransport, catalog_components_for_target,
    json_rpc_request, resolve_catalog_for_target,
};
use mesh::tagged::{TaggedCatalog, TaggedRecord, record_from_argv, to_json};
use mesh::wire::{read_cbor_header_bytes, read_cbor_record, write_cbor_stream_frame};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{Duration, timeout};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, clap::ValueEnum)]
enum OutputFormat {
    #[default]
    Json,
    Raw,
    Text,
    Tsv,
}

#[derive(Clone, Parser, Debug)]
#[command(name = "mesh", about = "Generic mesh and SSH-compatible client")]
struct Cli {
    /// OpenSSH ControlMaster socket. Selects native mux mode.
    #[arg(short = 'S')]
    control_path: Option<PathBuf>,
    /// Local port forward, using the OpenSSH `-L` spelling.
    #[arg(short = 'L')]
    local_forward: Vec<String>,
    /// Remote port forward, using the OpenSSH `-R` spelling.
    #[arg(short = 'R')]
    remote_forward: Vec<String>,
    /// Standard input/output forward, using the OpenSSH `-W` spelling.
    #[arg(short = 'W')]
    stdio_forward: Option<String>,
    /// Request a terminal for a mux session.
    #[arg(short = 't')]
    tty: bool,
    /// Do not start a command after establishing forwards.
    #[arg(short = 'N')]
    no_command: bool,
    /// Maximum time to wait for an RPC response or streaming subscription.
    #[arg(long, default_value_t = 9)]
    timeout_sec: u64,
    /// RPC codec: auto (selected by endpoint), fval, cbor, json-rpc, jsonl, or text.
    /// Environment `MESH_DEST_FORMAT` supplies the same default.
    #[arg(long, value_parser = ["auto", "fval", "cbor", "json-rpc", "jsonl", "text"])]
    rpc_format: Option<String>,
    /// Output format for RPC responses.
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    /// Read streaming responses continuously until EOF or timeout.
    #[arg(long)]
    stream: bool,
    /// Optional raw binary payload file (`-` for stdin) appended after a CBOR request header.
    #[arg(long = "in", alias = "input")]
    input_path: Option<PathBuf>,
    /// Optional raw binary payload output file (`-` for stdout) written after a CBOR reply header.
    #[arg(long = "out", alias = "output")]
    output_path: Option<PathBuf>,
    /// Optional API key sent as `X-Api-Key` on HTTP RPC requests (`MESH_API_KEY` fallback).
    #[arg(long)]
    api_key: Option<String>,
    /// Override local `ssh-mesh` gateway UDS socket for remote schemes (`MESH_GATEWAY_SOCKET` fallback).
    #[arg(long)]
    gateway: Option<PathBuf>,
    /// Relay circuit for remote targets (`FIRST_HOP:DCID`, `FIRST_HOP` with DCID destination, or hex DCID).
    #[arg(long)]
    via: Option<String>,
    /// Destination endpoint, host, service name, or URI.
    destination: String,
    /// SSH command for a host/mux endpoint, or COMPONENT METHOD arguments for
    /// an explicit RPC endpoint.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    arguments: Vec<String>,
}

#[derive(Debug)]
enum ForwardSpec {
    Tcp {
        listen_host: String,
        listen_port: u32,
        connect_host: String,
        connect_port: u32,
    },
    Unix {
        listen_path: String,
        connect_path: String,
    },
}

fn parse_forward(value: &str, remote: bool) -> Result<ForwardSpec> {
    if value.starts_with('/')
        && let Some((listen_path, connect_path)) = value.split_once(':')
    {
        return Ok(ForwardSpec::Unix {
            listen_path: listen_path.to_owned(),
            connect_path: connect_path.to_owned(),
        });
    }
    let parts: Vec<_> = value.split(':').collect();
    let (listen_host, listen_port, connect_host, connect_port) = match parts.as_slice() {
        [port, host, target_port] => (
            if remote { "0.0.0.0" } else { "127.0.0.1" },
            port.parse()?,
            *host,
            target_port.parse()?,
        ),
        [bind, port, host, target_port] => (*bind, port.parse()?, *host, target_port.parse()?),
        _ => anyhow::bail!("invalid forward specification {value}"),
    };
    Ok(ForwardSpec::Tcp {
        listen_host: listen_host.to_owned(),
        listen_port,
        connect_host: connect_host.to_owned(),
        connect_port,
    })
}

fn print_local_help(destination: &str, command: Option<&str>) -> Result<()> {
    let mut resolved = None;
    let mut lookup_error = None;
    for component in catalog_components_for_target(destination, None) {
        match service_catalog_resolver().resolve(&component) {
            Some(Ok(candidate)) => {
                resolved = Some(candidate);
                break;
            }
            Some(Err(error)) => lookup_error = Some(error),
            None => continue,
        }
    }
    let resolved = resolved
        .ok_or_else(|| lookup_error.unwrap_or_else(|| anyhow::anyhow!("missing catalog")))
        .with_context(|| format!("no installed tools catalog for {destination}"))?;
    let value = resolved.tools.as_ref();
    let tools = value
        .as_array()
        .or_else(|| value.get("tools").and_then(Value::as_array))
        .context("tools catalog must be an array or contain a tools array")?;
    if let Some(command) = command {
        let tool = tools
            .iter()
            .find(|tool| tool.get("name").and_then(Value::as_str) == Some(command))
            .with_context(|| format!("unknown command {command}"))?;
        let mut stdout = std::io::stdout().lock();
        if let Err(error) = writeln!(stdout, "{}", serde_json::to_string_pretty(tool)?)
            && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(error.into());
        }
        return Ok(());
    }
    let width = tools
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .map(str::len)
        .max()
        .unwrap_or(20)
        .clamp(20, 32);
    let mut stdout = std::io::stdout().lock();
    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let summary = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .lines()
            .next()
            .unwrap_or_default();
        if let Err(error) = writeln!(stdout, "{name:<width$} {summary}") {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(error.into());
        }
    }
    Ok(())
}

fn print_local_components_help() -> Result<()> {
    let components = service_catalog_resolver().list_components();
    let mut stdout = std::io::stdout().lock();
    if components.is_empty() {
        if let Err(error) = writeln!(
            stdout,
            "No installed component schemas found in MESH_SCHEMA_DIR, $HOME/var/schemas, or /var/schemas."
        ) && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(error.into());
        }
        return Ok(());
    }
    for component in components {
        if let Err(error) = writeln!(stdout, "{component}") {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(error.into());
        }
    }
    Ok(())
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn record_json(
    request: &TaggedRecord,
    response: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
) -> Value {
    match catalog {
        Some(catalog) => catalog.to_jsonl_response(request, response),
        None => to_json(response, None),
    }
}

fn format_error_value(err: &Value) -> String {
    if let Some(msg) = err.get("message").and_then(Value::as_str) {
        return msg.to_owned();
    }
    if let Some(msg) = err.get("error").and_then(Value::as_str) {
        return msg.to_owned();
    }
    if let Some(msg) = err.as_str() {
        return msg.to_owned();
    }
    err.to_string()
}

fn extract_rpc_value(envelope: &Value) -> Result<Value> {
    if let Some(error) = envelope.get("error").filter(|v| !v.is_null()) {
        anyhow::bail!("{}", format_error_value(error));
    }
    let payload = envelope
        .get("result")
        .cloned()
        .unwrap_or_else(|| envelope.clone());
    if let Some(success) = payload.get("success").and_then(Value::as_bool) {
        if !success {
            let msg = payload
                .get("error")
                .or_else(|| payload.get("message"))
                .map(format_error_value)
                .unwrap_or_else(|| "RPC failed".to_owned());
            anyhow::bail!("{msg}");
        }
        if let Some(data) = payload.get("data") {
            return Ok(data.clone());
        }
    }
    Ok(payload)
}

fn escape_tsv(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn flatten_tsv(value: &Value, path: &str, out: &mut String) {
    match value {
        Value::Object(values) if values.is_empty() => {
            out.push_str("value\t");
            out.push_str(path);
            out.push_str("\t{}\n");
        }
        Value::Object(values) => {
            for (key, value) in values {
                let path = if path.is_empty() {
                    key.to_owned()
                } else {
                    format!("{path}.{key}")
                };
                flatten_tsv(value, &path, out);
            }
        }
        Value::Array(values) if values.is_empty() => {
            out.push_str("value\t");
            out.push_str(path);
            out.push_str("\t[]\n");
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                flatten_tsv(value, &format!("{path}[{index}]"), out);
            }
        }
        value => {
            out.push_str("value\t");
            out.push_str(path);
            out.push('\t');
            let rendered = match value {
                Value::String(value) => value.clone(),
                value => value.to_string(),
            };
            out.push_str(&escape_tsv(&rendered));
            out.push('\n');
        }
    }
}

fn format_tsv(value: &Value) -> String {
    let mut out = String::from("kind\tpath\tvalue\n");
    flatten_tsv(value, "", &mut out);
    out
}

fn emit_rpc_envelope_to(envelope: &Value, format: OutputFormat, to_stderr: bool) -> Result<()> {
    let write_output = |text: &str, newline: bool| -> Result<()> {
        let res = if to_stderr {
            let mut stderr = std::io::stderr().lock();
            if newline {
                writeln!(stderr, "{text}")
            } else {
                write!(stderr, "{text}")
            }
        } else {
            let mut stdout = std::io::stdout().lock();
            if newline {
                writeln!(stdout, "{text}")
            } else {
                write!(stdout, "{text}")
            }
        };
        if let Err(error) = res
            && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(error.into());
        }
        Ok(())
    };
    match format {
        OutputFormat::Raw => {
            write_output(&serde_json::to_string_pretty(envelope)?, true)?;
            extract_rpc_value(envelope)?;
        }
        OutputFormat::Json => {
            let data = extract_rpc_value(envelope)?;
            write_output(&serde_json::to_string_pretty(&data)?, true)?;
        }
        OutputFormat::Text => {
            let data = extract_rpc_value(envelope)?;
            write_output(
                &mesh::message::format_text_response(true, None, Some(&data)),
                true,
            )?;
        }
        OutputFormat::Tsv => {
            let data = extract_rpc_value(envelope)?;
            write_output(&format_tsv(&data), false)?;
        }
    }
    Ok(())
}

fn emit_rpc_envelope(envelope: &Value, format: OutputFormat) -> Result<()> {
    emit_rpc_envelope_to(envelope, format, false)
}

async fn read_input_body(path: Option<&Path>) -> Result<Vec<u8>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    if path == Path::new("-") {
        let mut buf = Vec::new();
        tokio::io::stdin()
            .read_to_end(&mut buf)
            .await
            .context("read stream body from stdin")?;
        return Ok(buf);
    }
    tokio::fs::read(path)
        .await
        .with_context(|| format!("read stream body {}", path.display()))
}

async fn rpc_http(
    destination: &str,
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    api_key: Option<&str>,
    output_format: OutputFormat,
) -> Result<()> {
    let mut request = reqwest::Client::new()
        .post(destination)
        .json(&json_rpc_request(record, catalog)?);
    if let Some(key) = api_key
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| env_nonempty("MESH_API_KEY"))
        .or_else(|| env_nonempty("DMESH_HTTP_API_KEY"))
    {
        request = request.header("x-api-key", key);
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("send JSON-RPC request to {destination}"))?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        anyhow::bail!(
            "HTTP gateway returned {status}: {}",
            String::from_utf8_lossy(&bytes)
        )
    }
    let value: Value = serde_json::from_slice(&bytes).context("decode HTTP JSON response")?;
    emit_rpc_envelope(&value, output_format)
}

fn build_rpc_registry(gateway: Option<PathBuf>) -> RpcRegistry {
    RpcRegistry::with_gateway_links(gateway)
}

#[cfg(test)]
async fn rpc<S>(
    stream: S,
    record: TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    encoding: &RpcEncoding,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    rpc_with_options(
        stream,
        record,
        catalog,
        encoding,
        false,
        &[],
        None,
        OutputFormat::Json,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn rpc_with_options<S>(
    stream: S,
    record: TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    encoding: &RpcEncoding,
    force_stream: bool,
    input_body: &[u8],
    output_path: Option<&Path>,
    output_format: OutputFormat,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    match encoding {
        RpcEncoding::JsonRpc => {
            if !input_body.is_empty() || output_path.is_some() {
                anyhow::bail!("--in/--out stream bodies require a tagged-CBOR stream endpoint");
            }
            write
                .write_all(serde_json::to_string(&json_rpc_request(&record, catalog)?)?.as_bytes())
                .await?;
            write.write_all(b"\n").await?;
            write.flush().await?;
        }
        RpcEncoding::Text => {
            if !input_body.is_empty() || output_path.is_some() {
                anyhow::bail!("--in/--out stream bodies require a tagged-CBOR stream endpoint");
            }
            let line = mesh::wire::format_text_request_line(&record, catalog);
            write.write_all(line.as_bytes()).await?;
            write.flush().await?;
        }
        RpcEncoding::TaggedCbor => {
            let wire_record = catalog
                .map(|cat| cat.prepare_cbor_record(&record))
                .unwrap_or_else(|| record.clone());
            write_cbor_stream_frame(&mut write, &wire_record, input_body).await?;
            write.shutdown().await?;
        }
        RpcEncoding::Custom(name) => {
            anyhow::bail!("custom RPC encoding {name:?} is unsupported in mesh-cli");
        }
    }
    let is_subscribe = force_stream
        || record.method.text().ends_with("subscribe")
        || record.component.text().ends_with("subscribe");
    let mut reader = BufReader::new(read);

    if is_subscribe {
        if *encoding == RpcEncoding::TaggedCbor {
            while let Some(response) = read_cbor_record(&mut reader).await? {
                let envelope = record_json(&record, &response, catalog);
                emit_rpc_envelope(&envelope, output_format)?;
            }
            return Ok(());
        }
        let mut line = String::new();
        while reader.read_line(&mut line).await? > 0 {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
                        emit_rpc_envelope(&value, output_format)?;
                    } else {
                        println!("{trimmed}");
                    }
                } else if *encoding == RpcEncoding::Text {
                    let parsed = mesh::wire::parse_text_response_line(
                        trimmed,
                        record.id.clone().unwrap_or(Value::Null),
                    )?;
                    let envelope = record_json(&record, &parsed, catalog);
                    emit_rpc_envelope(&envelope, output_format)?;
                } else {
                    println!("{trimmed}");
                }
            }
            line.clear();
        }
        return Ok(());
    }

    drop(write);
    if let Some(out_path) = output_path {
        let header_bytes = read_cbor_header_bytes(&mut reader)
            .await?
            .context("empty CBOR stream response")?;
        let response = mesh::cbor::decode_record(&header_bytes)
            .context("decode CBOR response header")?;
        let envelope = record_json(&record, &response, catalog);
        let write_to_stderr = out_path == Path::new("-");
        emit_rpc_envelope_to(&envelope, output_format, write_to_stderr)?;
        if write_to_stderr {
            let mut stdout = tokio::io::stdout();
            tokio::io::copy(&mut reader, &mut stdout).await?;
            stdout.flush().await?;
        } else {
            let mut file = tokio::fs::File::create(out_path)
                .await
                .with_context(|| format!("create stream output {}", out_path.display()))?;
            tokio::io::copy(&mut reader, &mut file).await?;
            file.flush().await?;
        }
        return Ok(());
    }

    let first = reader
        .fill_buf()
        .await?
        .first()
        .copied()
        .context("empty RPC response")?;
    if first == 0 || mesh::wire::is_wire_record_prefix(first) {
        let mut count = 0usize;
        while let Some(next) = reader.fill_buf().await?.first().copied() {
            if next != 0 && !mesh::wire::is_wire_record_prefix(next) {
                break;
            }
            let Some(response) = read_cbor_record(&mut reader).await? else {
                break;
            };
            count += 1;
            let envelope = record_json(&record, &response, catalog);
            emit_rpc_envelope(&envelope, output_format)?;
        }
        if count == 0 {
            anyhow::bail!("empty CBOR RPC response");
        }
    } else {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            anyhow::bail!("empty RPC response");
        }
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            let value: Value = serde_json::from_str(trimmed)?;
            emit_rpc_envelope(&value, output_format)?;
        } else if *encoding == RpcEncoding::Text {
            let parsed = mesh::wire::parse_text_response_line(
                trimmed,
                record.id.clone().unwrap_or(Value::Null),
            )?;
            let envelope = record_json(&record, &parsed, catalog);
            emit_rpc_envelope(&envelope, output_format)?;
        } else {
            print!("{line}");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn rpc_seqpacket_with_options(
    socket: mesh::seqpacket::UnixSeqpacket,
    record: TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    force_stream: bool,
    input_body: &[u8],
    output_path: Option<&Path>,
    output_format: OutputFormat,
) -> Result<()> {
    let wire_record = catalog
        .map(|cat| cat.prepare_cbor_record(&record))
        .unwrap_or_else(|| record.clone());
    socket.send_fval_record(&wire_record, &[]).await?;
    if !input_body.is_empty() {
        socket.send_body_packets(input_body).await?;
    }
    let is_subscribe = force_stream
        || record.method.text().ends_with("subscribe")
        || record.component.text().ends_with("subscribe");
    if !input_body.is_empty() || output_path.is_some() || is_subscribe {
        socket.shutdown_write()?;
    }

    if is_subscribe {
        while let Some(pkt) = socket.recv_packet().await? {
            anyhow::ensure!(
                pkt.fds.is_empty(),
                "unexpected file descriptors in FVal4 stream reply"
            );
            let response = mesh::cbor::decode_flat_record(&pkt.bytes)
                .or_else(|_| mesh::cbor::decode_record(&pkt.bytes))
                .context("decode FVal4 seqpacket stream reply")?;
            let envelope = record_json(&record, &response, catalog);
            emit_rpc_envelope(&envelope, output_format)?;
        }
        return Ok(());
    }

    if let Some(out_path) = output_path {
        let Some((response, fds)) = socket.recv_fval_record().await? else {
            anyhow::bail!("empty FVal4 seqpacket response");
        };
        anyhow::ensure!(
            fds.is_empty(),
            "unexpected file descriptors in FVal4 seqpacket reply"
        );
        let envelope = record_json(&record, &response, catalog);
        let write_to_stderr = out_path == Path::new("-");
        emit_rpc_envelope_to(&envelope, output_format, write_to_stderr)?;
        if write_to_stderr {
            let mut stdout = tokio::io::stdout();
            while let Some(pkt) = socket.recv_packet().await? {
                anyhow::ensure!(
                    pkt.fds.is_empty(),
                    "unexpected file descriptors in FVal4 body packet"
                );
                stdout.write_all(&pkt.bytes).await?;
            }
            stdout.flush().await?;
        } else {
            let mut file = tokio::fs::File::create(out_path)
                .await
                .with_context(|| format!("create stream output {}", out_path.display()))?;
            while let Some(pkt) = socket.recv_packet().await? {
                anyhow::ensure!(
                    pkt.fds.is_empty(),
                    "unexpected file descriptors in FVal4 body packet"
                );
                file.write_all(&pkt.bytes).await?;
            }
            file.flush().await?;
        }
        return Ok(());
    }

    let Some((response, fds)) = socket.recv_fval_record().await? else {
        anyhow::bail!("FVal4 seqpacket endpoint closed without a response");
    };
    anyhow::ensure!(
        fds.is_empty(),
        "unexpected file descriptors in FVal4 seqpacket reply"
    );
    let envelope = record_json(&record, &response, catalog);
    emit_rpc_envelope(&envelope, output_format)?;
    Ok(())
}

async fn run_seqpacket_rpc(
    cli: &Cli,
    socket: mesh::seqpacket::UnixSeqpacket,
    record: TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    input_body: &[u8],
) -> Result<()> {
    timeout(
        Duration::from_secs(cli.timeout_sec),
        rpc_seqpacket_with_options(
            socket,
            record,
            catalog,
            cli.stream,
            input_body,
            cli.output_path.as_deref(),
            cli.format,
        ),
    )
    .await
    .context("mesh RPC timed out")??;
    Ok(())
}

async fn run_stream_rpc<S>(
    cli: &Cli,
    stream: S,
    record: TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    encoding: &RpcEncoding,
    input_body: &[u8],
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(
        Duration::from_secs(cli.timeout_sec),
        rpc_with_options(
            stream,
            record,
            catalog,
            encoding,
            cli.stream,
            input_body,
            cli.output_path.as_deref(),
            cli.format,
        ),
    )
    .await
    .context("mesh RPC timed out")??;
    Ok(())
}

async fn rpc_destination(
    cli: &Cli,
    registry: &RpcRegistry,
    endpoint: &RpcEndpoint,
    catalog_destination: &str,
) -> Result<()> {
    if !cli.local_forward.is_empty()
        || !cli.remote_forward.is_empty()
        || cli.stdio_forward.is_some()
        || cli.no_command
    {
        anyhow::bail!("SSH forwarding flags require a session/mux endpoint");
    }
    if cli.arguments.is_empty() {
        anyhow::bail!(
            "mesh does not provide a text interactive RPC mode; use a command or a manual gateway client"
        );
    }
    let method_hint = cli.arguments.first().and_then(|first| {
        if first.contains('.') {
            Some(first.clone())
        } else {
            cli.arguments
                .get(1)
                .map(|method| format!("{first}.{method}"))
        }
    });
    // Service-name resolution may already have replaced `cli.destination`
    // with a Unix address. Catalog lookup stays tied to the method prefix and
    // logical service name so installed schemas remain available after routing.
    let catalog = resolve_catalog_for_target(catalog_destination, method_hint.as_deref())?;
    let mut record = record_from_argv(&cli.arguments, catalog.as_deref())?;
    // CLI invocations are request/reply exchanges. One-way events are emitted
    // by service code, not fabricated by a command-line client.
    record.id = Some(Value::from(1_u64));
    let input_body = read_input_body(cli.input_path.as_deref()).await?;
    match &endpoint.transport {
        RpcTransport::Http(url) => {
            if !input_body.is_empty() || cli.output_path.is_some() || cli.stream {
                anyhow::bail!("--in, --out, and --stream are unsupported on HTTP JSON-RPC endpoints");
            }
            timeout(
                Duration::from_secs(cli.timeout_sec),
                rpc_http(
                    url,
                    &record,
                    catalog.as_deref(),
                    cli.api_key.as_deref(),
                    cli.format,
                ),
            )
            .await
            .context("mesh HTTP RPC timed out")??;
        }
        RpcTransport::UdsSeqpacket(path) => {
            let socket = mesh::seqpacket::UnixSeqpacket::connect(path)
                .await
                .with_context(|| format!("connect seqpacket endpoint {}", path.display()))?;
            run_seqpacket_rpc(cli, socket, record, catalog.as_deref(), &input_body).await?;
        }
        RpcTransport::UdsStream(path) => {
            let stream = tokio::net::UnixStream::connect(path)
                .await
                .with_context(|| format!("connect UDS endpoint {}", path.display()))?;
            run_stream_rpc(
                cli,
                stream,
                record,
                catalog.as_deref(),
                &endpoint.encoding,
                &input_body,
            )
            .await?;
        }
        RpcTransport::QuicMuxUds(path) => {
            let (client, _acceptor) = mesh::client::QuicMuxClient::connect_uds(path).await?;
            let stream = client.open_mux_stream().await?;
            run_stream_rpc(
                cli,
                stream,
                record,
                catalog.as_deref(),
                &endpoint.encoding,
                &input_body,
            )
            .await?;
        }
        RpcTransport::QuicMuxTcp(addr) => {
            let (client, _acceptor) = mesh::client::QuicMuxClient::connect_tcp(addr).await?;
            let stream = client.open_mux_stream().await?;
            run_stream_rpc(
                cli,
                stream,
                record,
                catalog.as_deref(),
                &endpoint.encoding,
                &input_body,
            )
            .await?;
        }
        RpcTransport::Custom { scheme, target } => {
            let link = registry
                .link(scheme)
                .with_context(|| format!("no RPC transport registered for scheme {scheme:?}"))?;
            link.prepare_request(target, &mut record);
            #[cfg(unix)]
            if let Some(socket) = link.open_seqpacket(target).await? {
                run_seqpacket_rpc(cli, socket, record, catalog.as_deref(), &input_body).await?;
                return Ok(());
            }
            if let Some(stream) = link.open_stream(target).await? {
                run_stream_rpc(
                    cli,
                    stream,
                    record,
                    catalog.as_deref(),
                    &endpoint.encoding,
                    &input_body,
                )
                .await?;
            } else {
                if !input_body.is_empty() || cli.output_path.is_some() || cli.stream {
                    anyhow::bail!(
                        "--in, --out, and --stream are unsupported on non-stream {scheme}:// links"
                    );
                }
                let rpc_timeout = Duration::from_secs(cli.timeout_sec);
                let response = timeout(
                    rpc_timeout,
                    link.call(
                        target,
                        &record,
                        catalog.as_deref(),
                        &endpoint.encoding,
                        rpc_timeout,
                    ),
                )
                .await
                .with_context(|| format!("mesh {scheme}:// RPC timed out"))??
                .with_context(|| format!("{scheme}:// endpoint returned no response"))?;
                let envelope = record_json(&record, &response, catalog.as_deref());
                emit_rpc_envelope(&envelope, cli.format)?;
            }
        }
        RpcTransport::Tcp(addr) => {
            let stream = tokio::net::TcpStream::connect(addr).await?;
            run_stream_rpc(
                cli,
                stream,
                record,
                catalog.as_deref(),
                &endpoint.encoding,
                &input_body,
            )
            .await?;
        }
    }
    Ok(())
}

async fn mux_destination(cli: &Cli, path: PathBuf) -> Result<()> {
    let mut client = MuxClient::connect(&path).await?;
    for value in &cli.local_forward {
        match parse_forward(value, false)? {
            ForwardSpec::Tcp {
                listen_host,
                listen_port,
                connect_host,
                connect_port,
            } => {
                client
                    .open_local_forward(&listen_host, listen_port, &connect_host, connect_port)
                    .await?;
            }
            ForwardSpec::Unix {
                listen_path,
                connect_path,
            } => {
                client
                    .open_local_forward(&listen_path, u32::MAX - 1, &connect_path, u32::MAX - 1)
                    .await?;
            }
        }
    }
    for value in &cli.remote_forward {
        match parse_forward(value, true)? {
            ForwardSpec::Tcp {
                listen_host,
                listen_port,
                connect_host,
                connect_port,
            } => {
                client
                    .open_remote_forward(&listen_host, listen_port, &connect_host, connect_port)
                    .await?;
            }
            ForwardSpec::Unix {
                listen_path,
                connect_path,
            } => {
                client
                    .open_remote_forward(&listen_path, u32::MAX - 1, &connect_path, u32::MAX - 1)
                    .await?;
            }
        }
    }
    if let Some(value) = &cli.stdio_forward {
        let (host, port) = value.split_once(':').context("-W expects host:port")?;
        client.open_stdio_forward(host, port.parse()?).await?;
        return Ok(());
    }
    if cli.no_command {
        return Ok(());
    }
    let command = cli.arguments.join(" ");
    let (_, exit_code) = client
        .new_session(
            &command,
            cli.tty || command.is_empty(),
            std::io::stdin().as_raw_fd(),
            std::io::stdout().as_raw_fd(),
            std::io::stderr().as_raw_fd(),
        )
        .await?;
    std::process::exit(exit_code as i32);
}

fn external_ssh() -> Result<()> {
    let binary = std::env::var_os("MESH_SSH_COMMAND").unwrap_or_else(|| "/usr/bin/ssh".into());
    let status = std::process::Command::new(&binary)
        .args(std::env::args_os().skip(1))
        .status()
        .with_context(|| format!("run external OpenSSH {:?}", binary))?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn bare_named_rpc_argument_is_a_top_level_field() {
        let arguments = vec![
            "mesh-init".to_owned(),
            "stop".to_owned(),
            "name=demo".to_owned(),
        ];
        let record = record_from_argv(&arguments, None).unwrap();
        assert_eq!(
            to_json(&record, None),
            json!({"method": "mesh-init.stop", "name": "demo"})
        );
    }

    #[test]
    fn positional_rpc_argument_is_rejected_without_a_catalog() {
        let arguments = vec![
            "mesh-init".to_owned(),
            "start".to_owned(),
            "radio".to_owned(),
        ];
        assert!(record_from_argv(&arguments, None).is_err());
    }

    #[test]
    fn dotted_rpc_method_preserves_named_fields() {
        let arguments = vec![
            "esp.serial.command".to_owned(),
            "port=lora2".to_owned(),
            "command=status".to_owned(),
        ];
        let record = record_from_argv(&arguments, None).unwrap();
        assert_eq!(record.component.text(), "esp");
        assert_eq!(record.method.text(), "serial.command");
        assert_eq!(
            to_json(&record, None),
            json!({"method": "esp.serial.command", "port": "lora2", "command": "status"})
        );
    }

    #[test]
    fn dotted_rpc_method_accepts_no_parameters() {
        let arguments = vec!["usb.serial.forward.list".to_owned()];
        let record = record_from_argv(&arguments, None).unwrap();
        assert_eq!(
            to_json(&record, None),
            json!({"method": "usb.serial.forward.list"})
        );
    }

    #[test]
    fn json_rpc_gateway_uses_the_common_tagged_request() {
        let arguments = vec![
            "esp.serial.command".to_owned(),
            "port=lora3".to_owned(),
            "command=status".to_owned(),
        ];
        let mut record = record_from_argv(&arguments, None).unwrap();
        record.id = Some(json!(12));
        assert_eq!(
            json_rpc_request(&record, None).unwrap(),
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "esp.serial.command",
                "params": {"port": "lora3", "command": "status"}
            })
        );
    }

    #[test]
    fn automatic_codec_follows_endpoint_instead_of_catalog_presence() {
        assert_eq!(
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock.fval", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::UdsSeqpacket("/run/mesh/demo.sock.fval".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::UdsStream("/run/mesh/demo.sock".into()),
                encoding: RpcEncoding::JsonRpc,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("qmux:///run/mesh/lmesh/mesh.mux.sock", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::QuicMuxUds("/run/mesh/lmesh/mesh.mux.sock".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("text"))
                .unwrap()
                .encoding,
            RpcEncoding::Text
        );
        assert_eq!(
            RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("jsonl"))
                .unwrap()
                .encoding,
            RpcEncoding::JsonRpc
        );
        assert!(
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock.fval", Some("json-rpc"))
                .is_err()
        );
        assert!(
            RpcEndpoint::detect_destination("http://127.0.0.1:8080", Some("cbor")).is_err()
        );
    }

    #[test]
    fn explicit_cli_codec_overrides_environment_selection() {
        assert_eq!(
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock", Some("json-rpc"))
                .unwrap()
                .encoding,
            RpcEncoding::JsonRpc
        );
    }

    #[tokio::test]
    async fn rpc_uses_json_rpc_on_wire_without_numeric_schema() {
        let (client, server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["jsonrpc"], "2.0");
            assert_eq!(request["method"], "mesh.status");
            assert_eq!(request["params"]["verbose"], true);
            write
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n")
                .await
                .unwrap();
        });
        let record = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("mesh".to_owned()),
            method: mesh::tagged::NameOrTag::Name("status".to_owned()),
            id: Some(json!(1)),
            env: [(
                mesh::tagged::NameOrTag::Name("verbose".to_owned()),
                json!(true),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        rpc(client, record, None, &RpcEncoding::JsonRpc)
            .await
            .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn rpc_uses_tagged_cbor_on_wire_with_numeric_schema() {
        let catalog = TaggedCatalog::from_tools_json(&json!([{
            "name": "mesh.status",
            "x-component-index": 1,
            "x-method-index": 2,
            "inputSchema": {"properties": {
                "verbose": {"x-protobuf-index": 3}
            }}
        }]))
        .unwrap();
        let mut record = catalog
            .parse_argv("mesh.status", &["verbose=true".to_owned()])
            .unwrap();
        record.id = Some(json!(1));
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let request = read_cbor_record(&mut server).await.unwrap().unwrap();
            assert_eq!(request.component, mesh::tagged::NameOrTag::Tag(1));
            assert_eq!(request.method, mesh::tagged::NameOrTag::Tag(2));
            assert_eq!(
                request.env.get(&mesh::tagged::NameOrTag::Tag(3)),
                Some(&json!(true))
            );
            write_cbor_stream_frame(
                &mut server,
                &TaggedRecord {
                    id: Some(json!(1)),
                    result: Some(json!({"ok": true})),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        });
        rpc(client, record, Some(&catalog), &RpcEncoding::TaggedCbor)
            .await
            .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn rpc_reads_streaming_multi_record_cbor_responses() {
        let record = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("discovery".to_owned()),
            method: mesh::tagged::NameOrTag::Name("nodes".to_owned()),
            id: Some(json!(2)),
            ..Default::default()
        };
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let request = read_cbor_record(&mut server).await.unwrap().unwrap();
            assert_eq!(request.id, Some(json!(2)));
            for seq in 1..=2 {
                write_cbor_stream_frame(
                    &mut server,
                    &TaggedRecord {
                        id: Some(json!(2)),
                        result: Some(json!({"seq": seq})),
                        ..Default::default()
                    },
                    &[],
                )
                .await
                .unwrap();
            }
        });
        rpc(client, record, None, &RpcEncoding::TaggedCbor)
            .await
            .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn rpc_uses_structured_text_lines_on_wire() {
        assert_eq!(
            RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("text"))
                .unwrap()
                .encoding,
            RpcEncoding::Text
        );
        assert_eq!(
            RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("jsonl"))
                .unwrap()
                .encoding,
            RpcEncoding::JsonRpc
        );

        let (client, server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "mesh.status verbose=true\n");
            write
                .write_all(b"response ok=true success=true\n")
                .await
                .unwrap();
            write.flush().await.unwrap();
        });
        let record = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("mesh".to_owned()),
            method: mesh::tagged::NameOrTag::Name("status".to_owned()),
            id: Some(json!(1)),
            env: [(
                mesh::tagged::NameOrTag::Name("verbose".to_owned()),
                json!(true),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        rpc(client, record, None, &RpcEncoding::Text)
            .await
            .unwrap();
        server_task.await.unwrap();
    }

    #[test]
    fn explicit_socket_destinations_map_to_conventional_components() {
        // Conventional control socket: the directory owns the component.
        assert_eq!(
            catalog_components_for_target("/run/mesh/lmesh/mesh.sock.fval", None),
            ["lmesh"]
        );
        assert_eq!(
            catalog_components_for_target("unix:///run/mesh/lmesh/mesh.sock", None),
            ["lmesh"]
        );
        assert_eq!(
            catalog_components_for_target("qmux:///run/mesh/lmesh/mesh.mux.sock", None),
            ["lmesh"]
        );
        assert_eq!(
            RpcEndpoint::detect_destination("qmux:///run/mesh/lmesh/mesh.mux.sock", None)
                .unwrap()
                .encoding,
            RpcEncoding::TaggedCbor
        );
        // Named activation socket under a namespace directory.
        assert_eq!(
            catalog_components_for_target("/run/mesh/example/demo.sock.fval", None),
            ["demo.example", "example"]
        );
        assert_eq!(
            catalog_components_for_target("qmux:///run/mesh/example/demo.mux.sock", None),
            ["demo.example", "example"]
        );
        // A bare logical service name is its own component candidate.
        assert_eq!(
            catalog_components_for_target("demo.example", None),
            ["demo.example"]
        );
        // Only conventional socket names map back to components; an arbitrary
        // UDS path contributes none and keeps the name-based encoding.
        assert_eq!(
            catalog_components_for_target("/var/run/custom/gateway.socket", None),
            Vec::<String>::new()
        );
    }

    #[test]
    fn explicit_socket_catalog_derives_the_service_component() {
        let dir = tempfile::tempdir().unwrap();
        let tools = json!({"tools": [{
            "name": "wifi.interface.list",
            "x-component-index": 5,
            "x-method-index": 30
        }]});
        let schema_dir = dir.path().join("lmesh");
        std::fs::create_dir_all(&schema_dir).unwrap();
        std::fs::write(
            schema_dir.join("tools.json"),
            serde_json::to_string(&tools).unwrap(),
        )
        .unwrap();
        // MESH_SCHEMA_DIR is checked before installed package locations.
        let previous = std::env::var_os("MESH_SCHEMA_DIR");
        unsafe { std::env::set_var("MESH_SCHEMA_DIR", dir.path()) };
        let resolved = resolve_catalog_for_target("/run/mesh/lmesh/mesh.sock.fval", None).unwrap();
        assert!(resolved.is_some());
        match previous {
            Some(previous) => unsafe { std::env::set_var("MESH_SCHEMA_DIR", previous) },
            None => unsafe { std::env::remove_var("MESH_SCHEMA_DIR") },
        }
    }

#[test]
    fn normalize_cli_destination_supports_via_circuit_forms() {
        assert_eq!(
            normalize_cli_destination("via://127.0.0.1:3339:02", None).unwrap(),
            "via://127.0.0.1:3339:02"
        );
        assert_eq!(
            normalize_cli_destination("02", Some("127.0.0.1:3339")).unwrap(),
            "via://127.0.0.1:3339:02"
        );
        assert_eq!(
            normalize_cli_destination("02", Some("udp://[::1]:3339")).unwrap(),
            "via://udp://[::1]:3339:02"
        );
        assert_eq!(
            normalize_cli_destination("udp://127.0.0.1:3339", Some("02")).unwrap(),
            "via://udp://127.0.0.1:3339:02"
        );
        assert_eq!(
            normalize_cli_destination("ignored-peer", Some("127.0.0.1:3339:02")).unwrap(),
            "via://127.0.0.1:3339:02"
        );
        assert_eq!(
            normalize_cli_destination("ignored-peer", Some("via://[::1]:3339:hex:02")).unwrap(),
            "via://[::1]:3339:hex:02"
        );
        assert!(normalize_cli_destination("peer-name", Some("127.0.0.1:3339")).is_err());
    }

    #[test]
    fn unconventional_socket_catalog_stays_optional() {
        let dir = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("MESH_SCHEMA_DIR");
        unsafe { std::env::set_var("MESH_SCHEMA_DIR", dir.path()) };
        let resolved = resolve_catalog_for_target("/var/run/custom/gateway.socket", None).unwrap();
        assert!(resolved.is_none()); // avoid unused check if modified below
        match previous {
            Some(previous) => unsafe { std::env::set_var("MESH_SCHEMA_DIR", previous) },
            None => unsafe { std::env::remove_var("MESH_SCHEMA_DIR") },
        }
    }

    #[tokio::test]
    async fn rpc_with_options_exchanges_raw_in_and_out_stream_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("downloaded.bin");
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let frame = mesh::wire::read_cbor_stream_frame(&mut server)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame.body, b"upload-payload");
            write_cbor_stream_frame(
                &mut server,
                &TaggedRecord {
                    id: frame.record.id,
                    result: Some(json!({"bytes": 16})),
                    ..Default::default()
                },
                b"download-payload",
            )
            .await
            .unwrap();
            server.shutdown().await.unwrap();
        });
        let record = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("files".to_owned()),
            method: mesh::tagged::NameOrTag::Name("xfer".to_owned()),
            id: Some(json!(9)),
            ..Default::default()
        };
        rpc_with_options(
            client,
            record,
            None,
            &RpcEncoding::TaggedCbor,
            false,
            b"upload-payload",
            Some(&out_file),
            OutputFormat::Json,
        )
        .await
        .unwrap();
        server_task.await.unwrap();
        assert_eq!(std::fs::read(&out_file).unwrap(), b"download-payload");
    }

    #[test]
    fn registry_detects_quic_udp_and_dgram_schemes_with_cbor_encoding() {
        let registry = build_rpc_registry(None);
        assert_eq!(
            registry
                .detect_destination("quic://127.0.0.1:3339", None)
                .unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Custom {
                    scheme: "quic".to_owned(),
                    target: "127.0.0.1:3339".to_owned(),
                },
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            registry
                .detect_destination("udp://127.0.0.1:3339", None)
                .unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Custom {
                    scheme: "udp".to_owned(),
                    target: "127.0.0.1:3339".to_owned(),
                },
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            registry
                .detect_destination("mesh://node-a", None)
                .unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Custom {
                    scheme: "mesh".to_owned(),
                    target: "node-a".to_owned(),
                },
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            registry
                .detect_destination("dgram://127.0.0.1:3339", None)
                .unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Custom {
                    scheme: "dgram".to_owned(),
                    target: "127.0.0.1:3339".to_owned(),
                },
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            registry
                .detect_destination("quic-dgram://127.0.0.1:3339", Some("cbor"))
                .unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Custom {
                    scheme: "quic-dgram".to_owned(),
                    target: "127.0.0.1:3339".to_owned(),
                },
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert!(
            registry
                .detect_destination("quic://127.0.0.1:3339", Some("json-rpc"))
                .is_err()
        );
        assert!(
            registry
                .detect_destination("dgram://127.0.0.1:3339", Some("json-rpc"))
                .is_err()
        );
        assert!(
            registry
                .detect_destination("udp://127.0.0.1:3339", Some("cbor-dgram"))
                .is_err()
        );
    }

    #[test]
    fn cli_dest_routing_distinguishes_paths_local_services_egress_and_ssh() {
        let registry = build_rpc_registry(None);

        // FQDN with RPC command routes to ssh-mesh egress without mesh://.
        let cli = Cli::try_parse_from(["mesh", "lora1.mesh", "sys.status"]).unwrap();
        let ep = resolve_cli_endpoint(&cli, &registry, None)
            .unwrap()
            .expect("FQDN should route to egress");
        assert_eq!(
            ep,
            RpcEndpoint {
                transport: RpcTransport::Custom {
                    scheme: mesh::rpc::GATEWAY_EGRESS_SCHEME.to_owned(),
                    target: "lora1.mesh".to_owned(),
                },
                encoding: RpcEncoding::TaggedCbor,
            }
        );

        // VIP6 with RPC command routes to ssh-mesh egress.
        let cli = Cli::try_parse_from(["mesh", "fc00::abcd", "sys.status"]).unwrap();
        let ep = resolve_cli_endpoint(&cli, &registry, None)
            .unwrap()
            .expect("VIP6 should route to egress");
        assert_eq!(
            ep.transport,
            RpcTransport::Custom {
                scheme: mesh::rpc::GATEWAY_EGRESS_SCHEME.to_owned(),
                target: "fc00::abcd".to_owned(),
            }
        );

        // Full path stays local UDS.
        let cli = Cli::try_parse_from(["mesh", "/run/mesh/lmesh/mesh.sock.fval", "status"]).unwrap();
        let ep = resolve_cli_endpoint(&cli, &registry, None)
            .unwrap()
            .expect("full path should stay local UDS");
        assert_eq!(
            ep.transport,
            RpcTransport::UdsSeqpacket("/run/mesh/lmesh/mesh.sock.fval".into())
        );

        // Interactive shell (no arguments), user@host, and SSH flags fall back to SSH.
        for argv in [
            vec!["mesh", "lora1.mesh"],
            vec!["mesh", "root@lora1.mesh", "uptime"],
            vec!["mesh", "-t", "lora1.mesh", "sh"],
            vec!["mesh", "ssh://lora1.mesh", "uptime"],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert!(
                resolve_cli_endpoint(&cli, &registry, None)
                    .unwrap()
                    .is_none()
            );
        }

        // Explicit --gateway also allows bare short peer names without dots.
        let cli = Cli::try_parse_from([
            "mesh",
            "--gateway",
            "/tmp/ssh-mesh.sock",
            "lora1",
            "sys.status",
        ])
        .unwrap();
        let gw_reg = build_rpc_registry(cli.gateway.clone());
        let ep = resolve_cli_endpoint(&cli, &gw_reg, None)
            .unwrap()
            .expect("--gateway should route bare peer name to egress");
        assert_eq!(
            ep.transport,
            RpcTransport::Custom {
                scheme: mesh::rpc::GATEWAY_EGRESS_SCHEME.to_owned(),
                target: "lora1".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn rpc_encodes_schema_bytes_fields_as_cbor_bytes_on_wire() {
        let catalog = TaggedCatalog::from_tools_json(&json!([{
            "name": "disc.relay_get",
            "x-component-index": 47,
            "x-method-index": 5,
            "inputSchema": {"properties": {
                "dcid": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "bytes"}
            }},
            "outputSchema": {"properties": {
                "dcid": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "bytes"},
                "idle_ms": {"type": "string", "x-protobuf-index": 4, "x-protobuf-type": "uint"}
            }}
        }]))
        .unwrap();
        let mut record = catalog
            .parse_argv("disc.relay_get", &["--dcid".to_owned(), "21".to_owned()])
            .unwrap();
        record.id = Some(json!(7));
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let request = read_cbor_record(&mut server).await.unwrap().unwrap();
            assert_eq!(request.component, mesh::tagged::NameOrTag::Tag(47));
            assert_eq!(request.method, mesh::tagged::NameOrTag::Tag(5));
            // Must arrive as raw wire bytes [0x21] (decoded as "!" without schema because Part 1
            // unifies bytes/text on the wire), NOT the literal 6-byte string "hex:21".
            assert_eq!(
                request.env.get(&mesh::tagged::NameOrTag::Tag(1)),
                Some(&json!("!"))
            );
            write_cbor_stream_frame(
                &mut server,
                &TaggedRecord {
                    id: Some(json!(7)),
                    result: Some(json!({"1": "hex:21", "4": 60000})),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        });
        rpc(client, record, Some(&catalog), &RpcEncoding::TaggedCbor)
            .await
            .unwrap();
        server_task.await.unwrap();
    }

    static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, val: &std::ffi::OsStr) -> Self {
            let prev = std::env::var_os(key);
            unsafe { std::env::set_var(key, val) };
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    #[test]
    fn local_host_cli_parses_positional_args_and_double_dash() {
        let stop_cli = Cli::try_parse_from(["mesh", "local", "mesh-init", "stop", "example"]).unwrap();
        assert_eq!(stop_cli.destination, "local");
        assert_eq!(stop_cli.arguments, ["mesh-init", "stop", "example"]);
        assert!(!is_ssh_only_invocation(&stop_cli));

        let start_cli = Cli::try_parse_from([
            "mesh",
            "local",
            "mesh-init",
            "start",
            "demo",
            "--",
            "--port",
            "8080",
        ])
        .unwrap();
        assert_eq!(start_cli.destination, "local");
        assert_eq!(
            start_cli.arguments,
            ["mesh-init", "start", "demo", "--", "--port", "8080"]
        );

        let empty_local = Cli::try_parse_from(["mesh", "local"]).unwrap();
        assert!(!is_ssh_only_invocation(&empty_local));
        let registry = build_rpc_registry(None);
        assert!(resolve_local_host(&empty_local, &registry, None).is_err());

        let ssh_local = Cli::try_parse_from(["mesh", "-L", "8080:127.0.0.1:80", "local"]).unwrap();
        assert!(is_ssh_only_invocation(&ssh_local));
    }

    #[test]
    fn local_host_routing_prefers_direct_socket_and_falls_back_to_gateway() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let svc_dir = dir.path().join(".local/run/demo");
        std::fs::create_dir_all(&svc_dir).unwrap();
        let fval_path = svc_dir.join("mesh.sock.fval");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _listener = rt.block_on(async {
            mesh::seqpacket::UnixSeqpacketListener::bind(&fval_path).unwrap()
        });

        let gw_path = dir.path().join("ssh-mesh.sock");
        let _home_guard = EnvVarGuard::set("HOME", dir.path().as_os_str());
        let _gw_guard = EnvVarGuard::set("MESH_GATEWAY_SOCKET", gw_path.as_os_str());

        let registry = build_rpc_registry(None);

        // Live local service socket is used directly when --gateway is unset.
        let cli_direct = Cli::try_parse_from(["mesh", "local", "demo", "status"]).unwrap();
        let (ep_direct, cat_direct) = resolve_local_host(&cli_direct, &registry, None).unwrap();
        assert_eq!(cat_direct, "demo");
        assert_eq!(ep_direct.transport, RpcTransport::UdsSeqpacket(fval_path));
        assert_eq!(ep_direct.encoding, RpcEncoding::TaggedCbor);

        // Explicit --gateway routes through that gateway UDS even when direct socket exists.
        let explicit_gw = dir.path().join("explicit-gw.sock");
        let cli_gw = Cli::try_parse_from([
            "mesh",
            "--gateway",
            explicit_gw.to_str().unwrap(),
            "local",
            "demo",
            "status",
        ])
        .unwrap();
        let (ep_gw, cat_gw) = resolve_local_host(&cli_gw, &registry, None).unwrap();
        assert_eq!(cat_gw, "demo");
        assert_eq!(ep_gw.transport, RpcTransport::UdsStream(explicit_gw));
        assert_eq!(ep_gw.encoding, RpcEncoding::TaggedCbor);

        // Component without a direct local socket falls back to MESH_GATEWAY_SOCKET.
        let cli_fallback =
            Cli::try_parse_from(["mesh", "local", "wifi.interface.list"]).unwrap();
        let (ep_fb, cat_fb) = resolve_local_host(&cli_fallback, &registry, None).unwrap();
        assert_eq!(cat_fb, "wifi");
        assert_eq!(ep_fb.transport, RpcTransport::UdsStream(gw_path));
        assert_eq!(ep_fb.encoding, RpcEncoding::TaggedCbor);
    }

    #[test]
    fn extract_rpc_value_and_output_formats_handle_success_and_errors() {
        let ok_wrapped = json!({"method": "mesh-init.status", "id": 1, "result": {"success": true, "data": {"pid": 42}}});
        assert_eq!(extract_rpc_value(&ok_wrapped).unwrap(), json!({"pid": 42}));
        assert!(emit_rpc_envelope(&ok_wrapped, OutputFormat::Json).is_ok());
        assert!(emit_rpc_envelope(&ok_wrapped, OutputFormat::Raw).is_ok());
        assert!(emit_rpc_envelope(&ok_wrapped, OutputFormat::Text).is_ok());
        assert!(emit_rpc_envelope(&ok_wrapped, OutputFormat::Tsv).is_ok());
        assert_eq!(
            format_tsv(&json!({"pid": 42})),
            "kind\tpath\tvalue\nvalue\tpid\t42\n"
        );

        let cbor_err = json!({"method": "files.get", "id": 1, "error": {"code": 2, "error": "not found"}});
        assert!(
            extract_rpc_value(&cbor_err)
                .unwrap_err()
                .to_string()
                .contains("not found")
        );
        assert!(emit_rpc_envelope(&cbor_err, OutputFormat::Raw).is_err());

        let jsonrpc_err = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "Method not found"}});
        assert!(
            extract_rpc_value(&jsonrpc_err)
                .unwrap_err()
                .to_string()
                .contains("Method not found")
        );

        let app_err = json!({"method": "mesh-init.stop", "id": 1, "result": {"success": false, "error": "unknown service"}});
        assert!(
            extract_rpc_value(&app_err)
                .unwrap_err()
                .to_string()
                .contains("unknown service")
        );
    }

    #[tokio::test]
    async fn rpc_with_options_returns_err_on_error_replies_and_avoids_creating_out_file() {
        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("should-not-exist.bin");
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let frame = mesh::wire::read_cbor_stream_frame(&mut server)
                .await
                .unwrap()
                .unwrap();
            write_cbor_stream_frame(
                &mut server,
                &TaggedRecord {
                    id: frame.record.id,
                    error: Some(json!({"error": "denied"})),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
            server.shutdown().await.unwrap();
        });
        let record = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("files".to_owned()),
            method: mesh::tagged::NameOrTag::Name("get".to_owned()),
            id: Some(json!(5)),
            ..Default::default()
        };
        let err = rpc_with_options(
            client,
            record,
            None,
            &RpcEncoding::TaggedCbor,
            false,
            &[],
            Some(&out_file),
            OutputFormat::Json,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("denied"));
        assert!(!out_file.exists());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn seqpacket_rpc_supports_in_out_and_stream_flags() {
        let dir = tempfile::tempdir().unwrap();

        // 1. --in + --out raw binary body round-trip over SOCK_SEQPACKET
        let io_sock = dir.path().join("io.sock.fval");
        let io_listener = mesh::seqpacket::bind_seqpacket_replacing_stale(&io_sock).unwrap();
        let io_server = tokio::spawn(async move {
            let conn = io_listener.accept().await.unwrap();
            let (req, fds) = conn.recv_fval_record().await.unwrap().unwrap();
            assert!(fds.is_empty());
            assert_eq!(req.component.text(), "files");
            assert_eq!(req.method.text(), "write");
            let mut body = Vec::new();
            while let Some(pkt) = conn.recv_packet().await.unwrap() {
                body.extend_from_slice(&pkt.bytes);
            }
            assert_eq!(body, b"raw-upload-bytes");
            let reply = TaggedRecord {
                id: req.id,
                result: Some(json!({"bytes": body.len()})),
                ..Default::default()
            };
            conn.send_fval_record(&reply, &[]).await.unwrap();
            let mut echoed = body;
            echoed.reverse();
            conn.send_body_packets(&echoed).await.unwrap();
            conn.shutdown_write().unwrap();
        });
        let out_file = dir.path().join("out.bin");
        let io_client = mesh::seqpacket::UnixSeqpacket::connect(&io_sock).await.unwrap();
        let io_req = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("files".to_owned()),
            method: mesh::tagged::NameOrTag::Name("write".to_owned()),
            id: Some(json!(11)),
            ..Default::default()
        };
        rpc_seqpacket_with_options(
            io_client,
            io_req,
            None,
            false,
            b"raw-upload-bytes",
            Some(&out_file),
            OutputFormat::Json,
        )
        .await
        .unwrap();
        let mut expected = b"raw-upload-bytes".to_vec();
        expected.reverse();
        assert_eq!(std::fs::read(&out_file).unwrap(), expected);
        io_server.await.unwrap();

        // 2. --stream receives multiple FVal4 response packets until EOF
        let sub_sock = dir.path().join("sub.sock.fval");
        let sub_listener = mesh::seqpacket::bind_seqpacket_replacing_stale(&sub_sock).unwrap();
        let sub_server = tokio::spawn(async move {
            let conn = sub_listener.accept().await.unwrap();
            let (req, _) = conn.recv_fval_record().await.unwrap().unwrap();
            for seq in 1..=3 {
                let event = TaggedRecord {
                    id: req.id.clone(),
                    result: Some(json!({"seq": seq})),
                    ..Default::default()
                };
                conn.send_fval_record(&event, &[]).await.unwrap();
            }
            conn.shutdown_write().unwrap();
        });
        let sub_client = mesh::seqpacket::UnixSeqpacket::connect(&sub_sock).await.unwrap();
        let sub_req = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("trace".to_owned()),
            method: mesh::tagged::NameOrTag::Name("subscribe".to_owned()),
            id: Some(json!(12)),
            ..Default::default()
        };
        rpc_seqpacket_with_options(
            sub_client,
            sub_req,
            None,
            true,
            &[],
            None,
            OutputFormat::Json,
        )
        .await
        .unwrap();
        sub_server.await.unwrap();
    }

    #[test]
    fn local_gateway_endpoint_selects_seqpacket_for_fval_path() {
        let registry = build_rpc_registry(None);
        let fval = Path::new("/run/mesh/ssh-mesh/mesh.sock.fval");
        let ep = local_gateway_endpoint(&registry, Some(fval), None).unwrap();
        assert_eq!(ep.transport, RpcTransport::UdsSeqpacket(fval.to_path_buf()));
        assert_eq!(ep.encoding, RpcEncoding::TaggedCbor);
    }
}

fn is_circuit_cid_hex(token: &str) -> bool {
    let hex = token.strip_prefix("hex:").unwrap_or(token);
    let bytes = hex.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let Ok(first_byte) = u8::from_str_radix(&hex[..2], 16) else {
        return false;
    };
    let expected_bytes = match first_byte {
        0x00..=0x7f => 1,
        0x80..=0x9f => 2,
        0xa0..=0xbf => 4,
        0xc0..=0xdf => 8,
        _ => return false,
    };
    bytes.len() == expected_bytes * 2
}

fn normalize_cli_destination(destination: &str, via: Option<&str>) -> Result<String> {
    let Some(via) = via else {
        return Ok(destination.to_owned());
    };
    if is_circuit_cid_hex(via) {
        let dcid = via.strip_prefix("hex:").unwrap_or(via);
        let base = destination.strip_prefix("via://").unwrap_or(destination);
        return Ok(format!("via://{base}:{dcid}"));
    }
    if is_circuit_cid_hex(destination) {
        let dcid = destination.strip_prefix("hex:").unwrap_or(destination);
        let first_hop = via.strip_prefix("via://").unwrap_or(via);
        return Ok(format!("via://{first_hop}:{dcid}"));
    }
    if let Some(stripped) = via.strip_prefix("via://") {
        return Ok(format!("via://{stripped}"));
    }
    if let Some((first_hop, dcid)) = via.rsplit_once(':')
        && !first_hop.is_empty()
        && is_circuit_cid_hex(dcid)
    {
        return Ok(format!("via://{via}"));
    }
    anyhow::bail!(
        "--via {via:?} requires either a trailing :DCID (FIRST_HOP:DCID) or a hex DCID destination"
    )
}

fn is_ssh_only_invocation(cli: &Cli) -> bool {
    cli.control_path.is_some()
        || !cli.local_forward.is_empty()
        || !cli.remote_forward.is_empty()
        || cli.stdio_forward.is_some()
        || cli.tty
        || cli.no_command
        || cli.destination.contains('@')
        || cli.destination.starts_with("ssh://")
        || cli.destination.starts_with("mux://")
        || (cli.arguments.is_empty()
            && cli.destination != "local"
            && !cli.destination.contains("://")
            && !cli.destination.starts_with('/')
            && !cli.destination.starts_with("./"))
}

fn local_gateway_endpoint(
    registry: &RpcRegistry,
    gateway: Option<&Path>,
    format_override: Option<&str>,
) -> Result<RpcEndpoint> {
    let encoding = match format_override.filter(|value| !value.is_empty()) {
        None | Some("auto") => RpcEncoding::TaggedCbor,
        Some(value) => registry.parse_encoding(value)?,
    };
    anyhow::ensure!(
        encoding == RpcEncoding::TaggedCbor,
        "ssh-mesh gateway UDS requires tagged-CBOR encoding (cbor)"
    );
    let path = gateway
        .map(Path::to_path_buf)
        .unwrap_or_else(mesh::rpc::resolve_gateway_socket);
    let is_seqpacket = path.extension().is_some_and(|e| e == "fval")
        || mesh::paths::seqpacket_is_connectable(&path);
    Ok(RpcEndpoint {
        transport: if is_seqpacket {
            RpcTransport::UdsSeqpacket(path)
        } else {
            RpcTransport::UdsStream(path)
        },
        encoding,
    })
}

fn direct_local_socket_exists(endpoint: &RpcEndpoint) -> bool {
    match &endpoint.transport {
        RpcTransport::UdsSeqpacket(path)
        | RpcTransport::UdsStream(path)
        | RpcTransport::QuicMuxUds(path) => path.exists(),
        _ => true,
    }
}

fn resolve_local_host(
    cli: &Cli,
    registry: &RpcRegistry,
    format_override: Option<&str>,
) -> Result<(RpcEndpoint, String)> {
    let first = cli.arguments.first().context(
        "missing component and method; try `mesh local help` or `mesh local <component> <method>`",
    )?;
    let component = first
        .split_once('.')
        .map(|(c, _)| c)
        .unwrap_or(first.as_str());
    anyhow::ensure!(!component.is_empty(), "missing component in {first:?}");
    let catalog_destination = component.to_owned();

    if let Some(gw_path) = &cli.gateway {
        return Ok((
            local_gateway_endpoint(registry, Some(gw_path), format_override)?,
            catalog_destination,
        ));
    }

    if !component.contains(['.', ':', '/', '@'])
        && let Some(endpoint) = registry.resolve_destination(component, format_override)?
        && direct_local_socket_exists(&endpoint)
    {
        return Ok((endpoint, catalog_destination));
    }

    Ok((
        local_gateway_endpoint(registry, None, format_override)?,
        catalog_destination,
    ))
}

fn resolve_cli_endpoint(
    cli: &Cli,
    registry: &RpcRegistry,
    format_override: Option<&str>,
) -> Result<Option<RpcEndpoint>> {
    if is_ssh_only_invocation(cli) {
        return Ok(None);
    }
    if let Some(endpoint) = registry.resolve_destination(&cli.destination, format_override)? {
        return Ok(Some(endpoint));
    }
    if cli.gateway.is_some() && !cli.arguments.is_empty() {
        return registry
            .egress_endpoint(&cli.destination, format_override)
            .map(Some);
    }
    Ok(None)
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut cli = Cli::parse();
    cli.destination = normalize_cli_destination(&cli.destination, cli.via.as_deref())?;
    let registry = build_rpc_registry(cli.gateway.clone());
    let format_override = cli
        .rpc_format
        .clone()
        .or_else(|| std::env::var("MESH_DEST_FORMAT").ok());
    if cli.destination == "local" && !is_ssh_only_invocation(&cli) {
        match cli.arguments.as_slice() {
            [] => anyhow::bail!(
                "missing component and method; try `mesh local help` or `mesh local <component> <method>`"
            ),
            [first] if first == "help" => return print_local_components_help(),
            [first, rest @ ..] if first == "help" => {
                return print_local_help(&rest[0], rest.get(1).map(String::as_str));
            }
            [component, second, rest @ ..] if second == "help" => {
                return print_local_help(component, rest.first().map(String::as_str));
            }
            _ => {
                let (endpoint, catalog_destination) =
                    resolve_local_host(&cli, &registry, format_override.as_deref())?;
                return rpc_destination(&cli, &registry, &endpoint, &catalog_destination).await;
            }
        }
    }
    let catalog_destination = cli.destination.clone();
    // `help` for a local service name (no path, URL, or dots) prints its installed catalog.
    let explicit = cli.destination.contains("://")
        || cli.destination.starts_with('/')
        || cli.destination.starts_with("./")
        || cli.destination.contains('.');
    if !explicit && cli.arguments.first().map(String::as_str) == Some("help") {
        return print_local_help(&cli.destination, cli.arguments.get(1).map(String::as_str));
    }
    let resolved = resolve_cli_endpoint(&cli, &registry, format_override.as_deref())?;
    if let Some(endpoint) = resolved {
        // The logical destination selects a service or egress gateway endpoint.
        // RPC components remain command arguments, so a call reads naturally
        // as `mesh lmesh discovery.nodes` or `mesh lora1.mesh sys.status`.
        return rpc_destination(&cli, &registry, &endpoint, &catalog_destination).await;
    }
    if let Some(path) = cli.destination.strip_prefix("mux://") {
        return mux_destination(&cli, PathBuf::from(path)).await;
    }
    if let Some(path) = &cli.control_path {
        return mux_destination(&cli, path.clone()).await;
    }
    external_ssh()
}
