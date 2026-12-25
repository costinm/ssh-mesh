//! Async `fval`/`frpc` encoding of 9P-shaped read-only CAS primitives over TCP or SSH stdio,
//! backed by configurable `frpc::pool::LazyPool` buffers for zero-copy framing.

#![forbid(unsafe_code)]

pub mod proto;

pub use proto::{FrameBuf, MeshPool};

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::net::SocketAddr;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::{Context, Result, bail, ensure};
use cfs_cas::store::{
    CasStore, RefBundle, RefPayload, Sidecar, parse_keyed_sig_suffix, validate_ref_name,
};
use cfs_cas::sync::{PullSession, RefSummary};
use cfs_cas::{PullOptions, SyncReport};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::proto::{
    DEFAULT_MAX_LARGE, DEFAULT_MSIZE, DecodedFrame, DirEntry, EMPTY_RESULT, KIND_DIR, KIND_FILE,
    MAX_MSIZE, METHOD_ATTACH, METHOD_CLUNK, METHOD_GETATTR, METHOD_OPEN, METHOD_READ,
    METHOD_READDIR, METHOD_VERSION, METHOD_WALK, PROTO_VERSION,
};

const MAX_IN_FLIGHT: usize = 16;
const MULTI_PIPELINE: usize = 4;
const STREAM_BUF: usize = 256 * 1024;

#[derive(Debug, Clone)]
enum VNode {
    Root,
    Images,
    RefsDir,
    RefFile { rel: String },
    SigFile { rel: String, suffix: String },
    ObjectsDir,
    ObjectShard([u8; 2]),
    Object { digest: [u8; 32] },
}

impl VNode {
    fn kind(&self) -> u8 {
        match self {
            Self::Root | Self::Images | Self::RefsDir | Self::ObjectsDir | Self::ObjectShard(_) => {
                KIND_DIR
            }
            Self::RefFile { .. } | Self::SigFile { .. } | Self::Object { .. } => KIND_FILE,
        }
    }

    fn step(&self, name: &str) -> Result<Self> {
        ensure!(
            !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
            "invalid path element {name:?}"
        );
        match self {
            Self::Root => match name {
                "images" => Ok(Self::Images),
                "objects" => Ok(Self::ObjectsDir),
                _ => bail!("not found: {name}"),
            },
            Self::Images => match name {
                "refs" => Ok(Self::RefsDir),
                _ => bail!("not found: {name}"),
            },
            Self::RefsDir => {
                if let Some((base, suffix)) = split_sig_filename(name) {
                    validate_ref_name(base)?;
                    Ok(Self::SigFile {
                        rel: base.to_owned(),
                        suffix: suffix.to_owned(),
                    })
                } else {
                    validate_ref_name(name)?;
                    Ok(Self::RefFile {
                        rel: name.to_owned(),
                    })
                }
            }
            Self::ObjectsDir => {
                let b = name.as_bytes();
                ensure!(
                    b.len() == 2
                        && b.iter()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)),
                    "not found: {name}"
                );
                Ok(Self::ObjectShard([b[0], b[1]]))
            }
            Self::ObjectShard(shard) => {
                let b = name.as_bytes();
                ensure!(
                    b.len() == 62
                        && b.iter()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)),
                    "not found: {name}"
                );
                let mut full = [0u8; 64];
                full[..2].copy_from_slice(shard);
                full[2..].copy_from_slice(b);
                let mut digest = [0u8; 32];
                hex::decode_to_slice(full, &mut digest)?;
                Ok(Self::Object { digest })
            }
            Self::RefFile { .. } | Self::SigFile { .. } | Self::Object { .. } => {
                bail!("not a directory")
            }
        }
    }
}

fn split_sig_filename(name: &str) -> Option<(&str, &str)> {
    if name.len() <= 21 || !name.ends_with(".sig") {
        return None;
    }
    let split = name.len() - 21;
    let (base, suffix) = name.split_at(split);
    parse_keyed_sig_suffix(suffix).map(|_| (base, suffix))
}

enum OpenedBacking {
    File { file: File, size: u64 },
    Mem(Arc<[u8]>),
}

struct OpenedFid {
    node: VNode,
    backing: Option<OpenedBacking>,
}

fn open_node(store: &CasStore, node: &VNode) -> Result<Option<OpenedBacking>> {
    match node {
        VNode::Root | VNode::Images | VNode::RefsDir | VNode::ObjectsDir | VNode::ObjectShard(_) => {
            Ok(None)
        }
        VNode::RefFile { rel } => {
            let bundle = store
                .read_ref_bundle(rel)?
                .with_context(|| format!("ref {rel:?} not found"))?;
            Ok(Some(OpenedBacking::Mem(Arc::from(bundle.erofs))))
        }
        VNode::SigFile { rel, suffix } => {
            let bundle = store
                .read_ref_bundle(rel)?
                .with_context(|| format!("ref {rel:?} not found"))?;
            let sc = bundle
                .sidecars
                .into_iter()
                .find(|s| &s.suffix == suffix)
                .with_context(|| format!("sig {rel}{suffix} not found"))?;
            Ok(Some(OpenedBacking::Mem(Arc::from(sc.data))))
        }
        VNode::Object { digest } => {
            let (file, size) = store
                .open_object_for_send(digest)?
                .with_context(|| format!("object {} not found", hex::encode(digest)))?;
            Ok(Some(OpenedBacking::File { file, size }))
        }
    }
}

fn list_dir_entries(store: &CasStore, node: &VNode) -> Result<Vec<DirEntry>> {
    let mut out = Vec::new();
    match node {
        VNode::Root => {
            out.push(DirEntry {
                kind: KIND_DIR,
                offset: 1,
                name: "images".into(),
            });
            out.push(DirEntry {
                kind: KIND_DIR,
                offset: 2,
                name: "objects".into(),
            });
        }
        VNode::Images => {
            out.push(DirEntry {
                kind: KIND_DIR,
                offset: 1,
                name: "refs".into(),
            });
        }
        VNode::RefsDir => {
            let _lock = store.lock_shared()?;
            let mut idx = 1u64;
            for r in store.list_refs(None)? {
                if r.erofs_digest.is_some() && r.erofs_size.is_some() {
                    out.push(DirEntry {
                        kind: KIND_FILE,
                        offset: idx,
                        name: r.ref_name.clone(),
                    });
                    idx += 1;
                    for sc in r.sidecars {
                        out.push(DirEntry {
                            kind: KIND_FILE,
                            offset: idx,
                            name: format!("{}{sc}", r.ref_name),
                        });
                        idx += 1;
                    }
                }
            }
        }
        _ => bail!("readdir unsupported on this node"),
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub async fn serve_stream<S>(stream: S, cas: PathBuf) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let store = CasStore::open_existing(&cas)?;
    let (rd, wr) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(STREAM_BUF, rd);
    let (tx, mut rx) = mpsc::channel::<FrameBuf>(MAX_IN_FLIGHT * 4);

    let writer_task = tokio::spawn(async move {
        let mut writer = BufWriter::with_capacity(STREAM_BUF, wr);
        while let Some(frame) = rx.recv().await {
            if writer.write_all(frame.as_slice()).await.is_err() {
                break;
            }
            while let Ok(next) = rx.try_recv() {
                if writer.write_all(next.as_slice()).await.is_err() {
                    return;
                }
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut fids: HashMap<u32, OpenedFid> = HashMap::new();
    let mut msize = DEFAULT_MSIZE;
    let mut pool = MeshPool::new(msize as usize, DEFAULT_MAX_LARGE);

    while let Some(req) = proto::read_frame_pooled(&mut reader, &pool).await? {
        let method = req.method.unwrap_or(0);
        let id = req.id;
        if method == METHOD_VERSION {
            let resp = match proto::dec_version(req.fields()) {
                Ok((client_msize, _)) => {
                    msize = client_msize.clamp(4096, MAX_MSIZE);
                    if msize as usize > pool.max_payload() {
                        pool = MeshPool::new(msize as usize, DEFAULT_MAX_LARGE);
                    }
                    fids.clear();
                    let mut rbuf = [0u8; 64];
                    let res = proto::enc_version_into(msize, PROTO_VERSION, &mut rbuf)?;
                    proto::encode_response_pooled(&pool, method, id, res, &[])?
                }
                Err(e) => proto::encode_error_pooled(&pool, method, id, &format!("{e:#}"))?,
            };
            drop(req);
            if tx.send(resp).await.is_err() {
                break;
            }
            continue;
        }

        let resp = match handle_request_inline(&req, msize, &store, &mut fids, &pool) {
            Ok(frame) => frame,
            Err(e) => proto::encode_error_pooled(&pool, method, id, &format!("{e:#}"))?,
        };
        drop(req);
        if tx.send(resp).await.is_err() {
            break;
        }
    }

    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

fn handle_request_inline(
    req: &DecodedFrame,
    msize: u32,
    store: &CasStore,
    fids: &mut HashMap<u32, OpenedFid>,
    pool: &MeshPool,
) -> Result<FrameBuf> {
    ensure!(req.component == Some(proto::CFS_COMPONENT), "unsupported component");
    let method = req.method.context("missing method")?;
    let id = req.id;

    match method {
        METHOD_ATTACH => {
            let fid = proto::dec_fid(req.fields())?;
            fids.insert(
                fid,
                OpenedFid {
                    node: VNode::Root,
                    backing: None,
                },
            );
            let mut rbuf = [0u8; 32];
            let res = proto::enc_kind_size_into(KIND_DIR, 0, &mut rbuf)?;
            proto::encode_response_pooled(pool, method, id, res, &[])
        }
        METHOD_WALK => {
            let (fid, newfid, names) = proto::dec_walk(req.fields())?;
            let mut cur = fids.get(&fid).context("unknown fid")?.node.clone();
            for n in &names {
                cur = cur.step(n)?;
            }
            let backing = match &cur {
                VNode::RefFile { .. } | VNode::SigFile { .. } | VNode::Object { .. } => {
                    open_node(store, &cur)?
                }
                _ => None,
            };
            let kind = cur.kind();
            fids.insert(newfid, OpenedFid { node: cur, backing });
            let mut rbuf = [0u8; 32];
            let res = proto::enc_kind_size_into(kind, 0, &mut rbuf)?;
            proto::encode_response_pooled(pool, method, id, res, &[])
        }
        METHOD_OPEN => {
            let fid = proto::dec_fid(req.fields())?;
            let entry = fids.get_mut(&fid).context("unknown fid")?;
            let kind = entry.node.kind();
            if entry.backing.is_none() && kind != KIND_DIR {
                entry.backing = open_node(store, &entry.node)?;
            }
            let size = match entry.backing.as_ref() {
                Some(OpenedBacking::File { size, .. }) => *size,
                Some(OpenedBacking::Mem(m)) => m.len() as u64,
                None => 0,
            };
            let mut rbuf = [0u8; 32];
            let res = proto::enc_kind_size_into(kind, size, &mut rbuf)?;
            proto::encode_response_pooled(pool, method, id, res, &[])
        }
        METHOD_GETATTR => {
            let fid = proto::dec_fid(req.fields())?;
            let entry = fids.get(&fid).context("unknown fid")?;
            let kind = entry.node.kind();
            let size = if kind == KIND_DIR {
                0
            } else if let Some(b) = entry.backing.as_ref() {
                match b {
                    OpenedBacking::File { size, .. } => *size,
                    OpenedBacking::Mem(m) => m.len() as u64,
                }
            } else {
                match open_node(store, &entry.node)? {
                    Some(OpenedBacking::File { size, .. }) => size,
                    Some(OpenedBacking::Mem(m)) => m.len() as u64,
                    None => 0,
                }
            };
            let mut rbuf = [0u8; 32];
            let res = proto::enc_kind_size_into(kind, size, &mut rbuf)?;
            proto::encode_response_pooled(pool, method, id, res, &[])
        }
        METHOD_READDIR => {
            let (fid, offset, _count) = proto::dec_read_req(req.fields())?;
            let node = fids.get(&fid).context("unknown fid")?.node.clone();
            let all = list_dir_entries(store, &node)?;
            let slice = if (offset as usize) < all.len() {
                &all[offset as usize..]
            } else {
                &[]
            };
            let body = proto::enc_dirents(slice)?;
            proto::encode_response_pooled(pool, method, id, EMPTY_RESULT, &body)
        }
        METHOD_READ => {
            let (fid, offset, count) = proto::dec_read_req(req.fields())?;
            let max_read = (count as usize).min(msize as usize);
            let entry = fids.get_mut(&fid).context("unknown fid")?;
            ensure!(entry.node.kind() != KIND_DIR, "is a directory");
            if entry.backing.is_none() {
                entry.backing = open_node(store, &entry.node)?;
            }
            match entry.backing.as_ref().context("file not found")? {
                OpenedBacking::Mem(mem) => {
                    let start = (offset as usize).min(mem.len());
                    let end = start.saturating_add(max_read).min(mem.len());
                    proto::encode_response_pooled(pool, method, id, EMPTY_RESULT, &mem[start..end])
                }
                OpenedBacking::File { file, size } => {
                    if offset >= *size || max_read == 0 {
                        return proto::encode_response_pooled(pool, method, id, EMPTY_RESULT, &[]);
                    }
                    let want = max_read.min((*size - offset) as usize);
                    proto::encode_response_with_body_pooled(
                        pool,
                        method,
                        id,
                        EMPTY_RESULT,
                        want,
                        |dst| Ok(file.read_at(dst, offset)?),
                    )
                }
            }
        }
        METHOD_CLUNK => {
            let fid = proto::dec_fid(req.fields())?;
            fids.remove(&fid);
            proto::encode_response_pooled(pool, method, id, EMPTY_RESULT, &[])
        }
        other => bail!("unsupported method {other}"),
    }
}

pub async fn serve_stdio(cas: PathBuf) -> Result<()> {
    serve_stream(
        DuplexStdio {
            stdin: tokio::io::stdin(),
            stdout: tokio::io::stdout(),
        },
        cas,
    )
    .await
}

pub async fn serve_tcp_listener(listener: TcpListener, cas: PathBuf) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await.context("accepting TCP stream")?;
        let _ = stream.set_nodelay(true);
        let cas = cas.clone();
        tokio::spawn(async move {
            if let Err(err) = serve_stream(stream, cas).await {
                eprintln!("cfs-mesh session from {peer} failed: {err:#}");
            }
        });
    }
}

pub async fn serve_tcp(addr: SocketAddr, cas: PathBuf) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding tcp listener on {addr}"))?;
    eprintln!("cfs-mesh listening on tcp://{}", listener.local_addr()?);
    serve_tcp_listener(listener, cas).await
}

struct DuplexStdio {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl AsyncRead for DuplexStdio {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexStdio {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Pipelined async client
// ---------------------------------------------------------------------------

type PendingMap = Arc<StdMutex<HashMap<u64, oneshot::Sender<Result<DecodedFrame>>>>>;

pub struct MeshClient {
    tx: mpsc::Sender<FrameBuf>,
    pending: PendingMap,
    pool: Arc<MeshPool>,
    next_id: AtomicU64,
    next_fid: AtomicU32,
    msize: u32,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for MeshClient {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl MeshClient {
    pub async fn connect_stream<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_stream_with_msize(stream, DEFAULT_MSIZE).await
    }

    pub async fn connect_stream_with_msize<S>(stream: S, requested_msize: u32) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let req_msize = requested_msize.clamp(4096, MAX_MSIZE);
        let pool = Arc::new(MeshPool::new(
            req_msize.max(DEFAULT_MSIZE) as usize,
            DEFAULT_MAX_LARGE,
        ));
        let (rd, wr) = tokio::io::split(stream);
        let mut reader = BufReader::with_capacity(STREAM_BUF, rd);
        let (tx, mut rx) = mpsc::channel::<FrameBuf>(MAX_IN_FLIGHT * 4);
        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));

        let writer_task = tokio::spawn(async move {
            let mut writer = BufWriter::with_capacity(STREAM_BUF, wr);
            while let Some(frame) = rx.recv().await {
                if writer.write_all(frame.as_slice()).await.is_err() {
                    break;
                }
                while let Ok(next) = rx.try_recv() {
                    if writer.write_all(next.as_slice()).await.is_err() {
                        return;
                    }
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
        });

        let pending_rd = Arc::clone(&pending);
        let pool_rd = Arc::clone(&pool);
        let reader_task = tokio::spawn(async move {
            loop {
                match proto::read_frame_pooled(&mut reader, &pool_rd).await {
                    Ok(Some(frame)) => {
                        let waiter = pending_rd
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&frame.id);
                        if let Some(w) = waiter {
                            let _ = w.send(Ok(frame));
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let msg = format!("{err:#}");
                        let mut map = pending_rd.lock().unwrap_or_else(|e| e.into_inner());
                        for (_, waiter) in map.drain() {
                            let _ = waiter.send(Err(anyhow::anyhow!(msg.clone())));
                        }
                        break;
                    }
                }
            }
        });

        let mut client = Self {
            tx,
            pending,
            pool,
            next_id: AtomicU64::new(1),
            next_fid: AtomicU32::new(1),
            msize: req_msize,
            reader_task,
            writer_task,
        };

        let mut vbuf = [0u8; 64];
        let ver_fields = proto::enc_version_into(req_msize, PROTO_VERSION, &mut vbuf)?;
        let vresp = client.call(METHOD_VERSION, ver_fields).await?;
        let (msize, _) = proto::dec_version(vresp.ensure_ok(METHOD_VERSION)?)?;
        drop(vresp);

        let mut fbuf = [0u8; 16];
        let afields = proto::enc_fid_into(0, &mut fbuf)?;
        let aresp = client.call(METHOD_ATTACH, afields).await?;
        let _ = aresp.ensure_ok(METHOD_ATTACH)?;

        client.msize = msize;
        Ok(client)
    }

    pub fn msize(&self) -> u32 {
        self.msize
    }

    pub fn pool(&self) -> &Arc<MeshPool> {
        &self.pool
    }

    async fn start_call(
        &self,
        method: u64,
        fields: &[u8],
    ) -> Result<oneshot::Receiver<Result<DecodedFrame>>> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = proto::encode_request_pooled(&self.pool, method, id, fields)?;
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, resp_tx);
        if self.tx.send(frame).await.is_err() {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            bail!("cfs-mesh connection closed");
        }
        Ok(resp_rx)
    }

    async fn call(&self, method: u64, fields: &[u8]) -> Result<DecodedFrame> {
        let resp_rx = self.start_call(method, fields).await?;
        resp_rx.await.context("cfs-mesh response channel closed")?
    }

    async fn walk_open(&self, path: &[&str]) -> Result<(u32, u64)> {
        let fid = self.next_fid.fetch_add(1, Ordering::Relaxed);
        let mut wbuf = [0u8; 256];
        let wresp = match proto::enc_walk_into(0, fid, path, &mut wbuf) {
            Ok(fields) => self.call(METHOD_WALK, fields).await?,
            Err(_) => {
                let fields = proto::enc_walk(0, fid, path)?;
                self.call(METHOD_WALK, &fields).await?
            }
        };
        let _ = wresp.ensure_ok(METHOD_WALK)?;
        drop(wresp);

        let mut obuf = [0u8; 16];
        let ofields = proto::enc_fid_into(fid, &mut obuf)?;
        let oresp = self.call(METHOD_OPEN, ofields).await?;
        let (_, size) = proto::dec_kind_size(oresp.ensure_ok(METHOD_OPEN)?)?;
        Ok((fid, size))
    }

    async fn clunk(&self, fid: u32) {
        let mut buf = [0u8; 16];
        if let Ok(fields) = proto::enc_fid_into(fid, &mut buf) {
            let _ = self.call(METHOD_CLUNK, fields).await;
        }
    }

    pub async fn read_all(&self, path: &[&str]) -> Result<Vec<u8>> {
        let (fid, _) = self.walk_open(path).await?;
        let res = self.read_fid_all(fid).await;
        self.clunk(fid).await;
        res
    }

    pub async fn read_fid_all(&self, fid: u32) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let chunk = self.read_range(fid, offset, self.msize).await?;
            if chunk.is_empty() {
                break;
            }
            offset += chunk.len() as u64;
            out.extend_from_slice(chunk.as_slice());
        }
        Ok(out)
    }

    pub async fn read_range(&self, fid: u32, offset: u64, count: u32) -> Result<FrameBuf> {
        let mut rbuf = [0u8; 32];
        let rfields = proto::enc_read_req_into(fid, offset, count, &mut rbuf)?;
        let resp = self.call(METHOD_READ, rfields).await?;
        let _ = resp.ensure_ok(METHOD_READ)?;
        resp.into_body_buf()
    }

    async fn start_read_range(
        &self,
        fid: u32,
        offset: u64,
        count: u32,
    ) -> Result<oneshot::Receiver<Result<DecodedFrame>>> {
        let mut rbuf = [0u8; 32];
        let rfields = proto::enc_read_req_into(fid, offset, count, &mut rbuf)?;
        self.start_call(METHOD_READ, rfields).await
    }

    fn decode_read(resp: DecodedFrame) -> Result<FrameBuf> {
        let _ = resp.ensure_ok(METHOD_READ)?;
        resp.into_body_buf()
    }

    pub async fn list_refs(&self) -> Result<Vec<RefSummary>> {
        let (fid, _) = self.walk_open(&["images", "refs"]).await?;
        let mut rbuf = [0u8; 32];
        let fields = proto::enc_read_req_into(fid, 0, self.msize, &mut rbuf)?;
        let resp = self.call(METHOD_READDIR, fields).await?;
        let _ = resp.ensure_ok(METHOD_READDIR)?;
        self.clunk(fid).await;

        let entries = proto::dec_dirents(resp.body())?;
        drop(resp);
        let mut refs = Vec::new();
        let mut sigs_by_ref: HashMap<String, Vec<String>> = HashMap::new();
        for ent in entries {
            if let Some((base, suffix)) = split_sig_filename(&ent.name) {
                sigs_by_ref
                    .entry(base.to_owned())
                    .or_default()
                    .push(suffix.to_owned());
            } else {
                refs.push(ent.name);
            }
        }
        Ok(refs
            .into_iter()
            .map(|name| {
                let sidecars = sigs_by_ref.remove(&name).unwrap_or_default();
                RefSummary {
                    ref_name: name,
                    leaf_ref: None,
                    erofs_digest: [0u8; 32],
                    erofs_size: 0,
                    sidecars,
                }
            })
            .collect())
    }

    pub async fn fetch_ref_bundle(&self, ref_name: &str, verify_digest: bool) -> Result<RefBundle> {
        validate_ref_name(ref_name)?;
        let sig_suffixes = self
            .list_refs()
            .await?
            .into_iter()
            .find(|e| e.ref_name == ref_name)
            .map(|e| e.sidecars)
            .unwrap_or_default();
        let erofs = self.read_all(&["images", "refs", ref_name]).await?;
        let mut sidecars = Vec::with_capacity(sig_suffixes.len());
        for suffix in sig_suffixes {
            let fname = format!("{ref_name}{suffix}");
            let data = self.read_all(&["images", "refs", &fname]).await?;
            sidecars.push(Sidecar { suffix, data });
        }
        let erofs_digest = fs_verity::compute_verity_sha256(&erofs);
        RefBundle::from_payload_with_verify(
            RefPayload {
                erofs_digest,
                erofs,
                sidecars,
            },
            verify_digest,
        )
    }

    pub async fn pull(self: Arc<Self>, opts: &PullOptions) -> Result<SyncReport> {
        let write_mode = opts.write_mode();
        let dest_ref = opts.dest_image.as_deref().unwrap_or(&opts.image);
        let bundle = self
            .fetch_ref_bundle(&opts.image, write_mode.verify_digest())
            .await?;
        let mut session = PullSession::begin_with_dest(opts, dest_ref, bundle, None)?;
        let missing: Arc<[[u8; 32]]> = Arc::from(session.missing().to_vec());

        // Single dedicated blocking writer thread owns `session` and returns LazyPackets
        // straight back to `LazyPool` right after `write_all`.
        let (obj_tx, mut obj_rx) = mpsc::channel::<PulledObject>(MAX_IN_FLIGHT);
        let writer_handle = tokio::task::spawn_blocking(move || -> Result<SyncReport> {
            while let Some(item) = obj_rx.blocking_recv() {
                match item {
                    PulledObject::Single { digest, data } => {
                        session.write_object_with(&digest, |w| {
                            w.write_all(data.as_slice())?;
                            Ok(())
                        })?;
                    }
                    PulledObject::Multi {
                        digest,
                        first,
                        mut chunk_rx,
                    } => {
                        session.write_object_with(&digest, |w| {
                            w.write_all(first.as_slice())?;
                            drop(first);
                            while let Some(res) = chunk_rx.blocking_recv() {
                                let chunk = res?;
                                w.write_all(chunk.as_slice())?;
                            }
                            Ok(())
                        })?;
                    }
                }
            }
            session.commit()
        });

        let cursor = Arc::new(AtomicUsize::new(0));
        let worker_count = MAX_IN_FLIGHT.min(missing.len());
        let mut workers = JoinSet::new();
        for _ in 0..worker_count {
            let client = Arc::clone(&self);
            let missing = Arc::clone(&missing);
            let cursor = Arc::clone(&cursor);
            let obj_tx = obj_tx.clone();
            workers.spawn(async move {
                loop {
                    let idx = cursor.fetch_add(1, Ordering::Relaxed);
                    if idx >= missing.len() {
                        break;
                    }
                    let digest = missing[idx];
                    let mut hex_buf = [0u8; 64];
                    hex::encode_to_slice(digest, &mut hex_buf).expect("64-byte hex");
                    let hex_str = std::str::from_utf8(&hex_buf).expect("ascii hex");
                    let (fid, file_size) = client
                        .walk_open(&["objects", &hex_str[..2], &hex_str[2..]])
                        .await
                        .with_context(|| format!("fval open object {hex_str}"))?;
                    let msize = client.msize;
                    let first = match client.read_range(fid, 0, msize).await {
                        Ok(c) => c,
                        Err(e) => {
                            client.clunk(fid).await;
                            return Err(e).with_context(|| format!("fval read object {hex_str}"));
                        }
                    };
                    if (first.len() as u64) >= file_size || first.len() < msize as usize {
                        client.clunk(fid).await;
                        if obj_tx
                            .send(PulledObject::Single {
                                digest,
                                data: first,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    } else {
                        let (chunk_tx, chunk_rx) = mpsc::channel::<Result<FrameBuf>>(MULTI_PIPELINE);
                        let mut next_off = first.len() as u64;
                        if obj_tx
                            .send(PulledObject::Multi {
                                digest,
                                first,
                                chunk_rx,
                            })
                            .await
                            .is_err()
                        {
                            client.clunk(fid).await;
                            break;
                        }
                        let mut inflight = VecDeque::with_capacity(MULTI_PIPELINE);
                        for _ in 0..MULTI_PIPELINE {
                            if next_off >= file_size {
                                break;
                            }
                            let want = (file_size - next_off).min(u64::from(msize)) as u32;
                            inflight.push_back(client.start_read_range(fid, next_off, want).await?);
                            next_off += u64::from(want);
                        }
                        while let Some(rx) = inflight.pop_front() {
                            let res = rx
                                .await
                                .context("fval response channel closed")
                                .and_then(|inner| inner.and_then(MeshClient::decode_read));
                            match res {
                                Ok(chunk) if chunk.is_empty() => break,
                                Ok(chunk) => {
                                    if chunk_tx.send(Ok(chunk)).await.is_err() {
                                        break;
                                    }
                                    if next_off < file_size {
                                        let want =
                                            (file_size - next_off).min(u64::from(msize)) as u32;
                                        inflight.push_back(
                                            client.start_read_range(fid, next_off, want).await?,
                                        );
                                        next_off += u64::from(want);
                                    }
                                }
                                Err(e) => {
                                    let _ = chunk_tx.send(Err(e)).await;
                                    break;
                                }
                            }
                        }
                        drop(inflight);
                        client.clunk(fid).await;
                    }
                }
                Ok::<_, anyhow::Error>(())
            });
        }
        drop(obj_tx);

        let mut worker_err = None;
        while let Some(res) = workers.join_next().await {
            match res.context("joining fval worker")? {
                Ok(()) => {}
                Err(e) if worker_err.is_none() => worker_err = Some(e),
                Err(_) => {}
            }
        }
        if let Some(err) = worker_err {
            workers.abort_all();
            let _ = writer_handle.await;
            return Err(err);
        }
        writer_handle.await.context("joining fval writer thread")?
    }
}

enum PulledObject {
    Single {
        digest: [u8; 32],
        data: FrameBuf,
    },
    Multi {
        digest: [u8; 32],
        first: FrameBuf,
        chunk_rx: mpsc::Receiver<Result<FrameBuf>>,
    },
}

pub async fn connect_tcp(addr: &str) -> Result<Arc<MeshClient>> {
    connect_tcp_with_msize(addr, DEFAULT_MSIZE).await
}

pub async fn connect_tcp_with_msize(addr: &str, requested_msize: u32) -> Result<Arc<MeshClient>> {
    let stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting tcp to {addr}"))?;
    let _ = stream.set_nodelay(true);
    Ok(Arc::new(
        MeshClient::connect_stream_with_msize(stream, requested_msize).await?,
    ))
}

pub async fn connect_stdio_child(cmd_str: &str) -> Result<(Arc<MeshClient>, tokio::process::Child)> {
    connect_stdio_child_with_msize(cmd_str, DEFAULT_MSIZE).await
}

pub async fn connect_stdio_child_with_msize(
    cmd_str: &str,
    requested_msize: u32,
) -> Result<(Arc<MeshClient>, tokio::process::Child)> {
    let mut parts = cmd_str.split_whitespace();
    let prog = parts.next().context("empty stdio command")?;
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(parts)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
    let mut child = cmd.spawn().with_context(|| format!("spawning {prog}"))?;
    let stdin = child.stdin.take().context("child stdin")?;
    let stdout = child.stdout.take().context("child stdout")?;
    Ok((
        Arc::new(
            MeshClient::connect_stream_with_msize(ChildIo { stdin, stdout }, requested_msize)
                .await?,
        ),
        child,
    ))
}

struct ChildIo {
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
}

impl AsyncRead for ChildIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}
