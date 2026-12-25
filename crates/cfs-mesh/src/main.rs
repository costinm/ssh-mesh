//! Async `fval`/`frpc` 9P-primitives CLI (`cfs-mesh`).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Result;
use cfs_cas::PullOptions;
use cfs_cas::config::{CfsConfig, normalize_ref_name, resolve_cas};
use cfs_cas::verify::{VerifyConfig, resolve_trust_dir_for_mode, resolve_unverified};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "cfs-mesh",
    version,
    about = "Async fval/frpc 9P-primitives server and pull client for cfs stores"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Serve composefs CAS read-only over fval/frpc (stdin/stdout default)
    Serve(ServeArgs),
    /// List refs on a cfs-mesh peer
    Ls(LsArgs),
    /// Pull an image ref and missing objects from a cfs-mesh peer
    Pull(PullArgs),
}

#[derive(Args)]
struct ServeArgs {
    /// Optional TCP listen address (omitted = stdin/stdout mode).
    #[arg(long)]
    listen: Option<SocketAddr>,
}

#[derive(Args)]
struct LsArgs {
    /// Target (`tcp://host:port`, `host:port`, or `cmd:<command>` for stdio child).
    target: String,
}

#[derive(Args)]
struct PullArgs {
    /// Target (`tcp://host:port`, `host:port`, or `cmd:<command>` for stdio child).
    target: String,
    /// Image ref name (`.cfs` optional).
    image: String,
    /// Local destination ref name.
    #[arg(long)]
    dest_image: Option<String>,
    /// Materialize a native-redirect image into DIR.
    #[arg(long = "native", value_name = "DIR")]
    native_dir: Option<PathBuf>,
    /// Skip signature verification, kernel fs-verity, and fsync.
    #[arg(long, conflicts_with = "require_verity")]
    unverified: bool,
    /// Require signature verification and digest checks.
    #[arg(long, conflicts_with = "unverified")]
    verify: bool,
    /// Require kernel fs-verity on every CAS object.
    #[arg(long)]
    require_verity: bool,
    /// Optional fval read chunk size (`msize`) override in bytes.
    #[arg(long)]
    msize: Option<u32>,
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("cfs-mesh: {err:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let resolved = resolve_cas();
    let cas = resolved.path;
    let user_mode = resolved.user_mode;
    let cfg = CfsConfig::load_for_mode(&cas, user_mode)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        match cli.command {
            Commands::Serve(args) => match args.listen {
                Some(addr) => cfs_mesh::serve_tcp(addr, cas).await,
                None => cfs_mesh::serve_stdio(cas).await,
            },
            Commands::Ls(args) => {
                let (client, mut child) =
                    connect_target(&args.target, cfs_mesh::proto::DEFAULT_MSIZE).await?;
                for r in client.list_refs().await? {
                    println!("{}", r.ref_name);
                }
                if let Some(ref mut ch) = child {
                    let _ = ch.kill().await;
                    let _ = ch.wait().await;
                }
                Ok(())
            }
            Commands::Pull(args) => {
                let unverified_mode =
                    resolve_unverified(args.verify, args.unverified, &cfg, false)?;
                let skip_verity = !args.require_verity && (unverified_mode || user_mode);
                let skip_hash = user_mode && unverified_mode && !args.require_verity;
                let verify = if unverified_mode {
                    VerifyConfig::default()
                } else {
                    VerifyConfig::for_dir(resolve_trust_dir_for_mode(&cas, user_mode))
                };
                let opts = PullOptions {
                    cas,
                    image: normalize_ref_name(&args.image),
                    dest_image: args.dest_image.map(|d| normalize_ref_name(&d)),
                    native_dir: args.native_dir,
                    require_verity: args.require_verity,
                    verify_existing: false,
                    unverified: skip_verity,
                    skip_hash,
                    verify,
                };
                let msize = args.msize.unwrap_or(cfs_mesh::proto::DEFAULT_MSIZE);
                let (client, mut child) = connect_target(&args.target, msize).await?;
                let report = client.pull(&opts).await?;
                if let Some(ref mut ch) = child {
                    let _ = ch.kill().await;
                    let _ = ch.wait().await;
                }
                println!(
                    "pull: ref={:?} digest={} required={} transferred={} bytes={} sigs={}",
                    report.ref_name,
                    report.erofs_digest,
                    report.objects_required,
                    report.objects_transferred,
                    report.bytes_transferred,
                    report.sidecars_transferred
                );
                Ok(())
            }
        }
    })
}

async fn connect_target(
    target: &str,
    msize: u32,
) -> Result<(Arc<cfs_mesh::MeshClient>, Option<tokio::process::Child>)> {
    if let Some(cmd) = target.strip_prefix("cmd:") {
        let (c, ch) = cfs_mesh::connect_stdio_child_with_msize(cmd, msize).await?;
        Ok((c, Some(ch)))
    } else {
        let addr = target.strip_prefix("tcp://").unwrap_or(target);
        Ok((cfs_mesh::connect_tcp_with_msize(addr, msize).await?, None))
    }
}
