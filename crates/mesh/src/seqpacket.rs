//! AF_UNIX `SOCK_SEQPACKET` transport for FVal4 (`fval::flat`) records and `SCM_RIGHTS`.
//!
//! Each packet is one 4-byte aligned FVal4 record. Unlike a byte stream, ancillary
//! data is received with the record that names it, so descriptor-passing
//! requests cannot be separated from their payload by buffering.

use std::ffi::OsString;
use std::io::{IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nix::cmsg_space;
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use tokio::io::unix::AsyncFd;

use crate::cbor::{MAX_RECORD_LEN, decode_flat_record, encode_flat_record};
use crate::tagged::{RecordKind, TaggedRecord};
use crate::wire::TaggedRecordHandler;

/// Return the `AF_UNIX` `SOCK_SEQPACKET` FVal4 socket path for `path`,
/// appending `.fval` unless `path` already has the `.fval` extension.
pub fn seqpacket_path(path: &Path) -> PathBuf {
    if path.extension().is_some_and(|ext| ext == "fval") {
        return path.to_path_buf();
    }
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(".fval");
    PathBuf::from(os)
}

/// Bind a `SOCK_SEQPACKET` listener socket at `path`, removing an existing stale
/// socket file first while refusing to replace non-socket paths.
///
/// Returns the raw non-blocking `OwnedFd` without registering it on a Tokio
/// reactor (suitable for passing to a child process via `LISTEN_FDS`).
pub fn bind_seqpacket_fd_replacing_stale(path: &Path) -> Result<OwnedFd> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                bail!(
                    "refusing to replace non-socket path {} with seqpacket socket",
                    path.display()
                );
            }
            std::fs::remove_file(path)
                .with_context(|| format!("remove stale seqpacket socket {}", path.display()))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("stat seqpacket socket path {}", path.display()));
        }
    }
    bind_seqpacket_fd(path)
}

/// Bind a `SOCK_SEQPACKET` listener at `path`, removing an existing stale
/// socket file first while refusing to replace non-socket paths.
pub fn bind_seqpacket_replacing_stale(path: &Path) -> Result<UnixSeqpacketListener> {
    UnixSeqpacketListener::from_owned_fd(bind_seqpacket_fd_replacing_stale(path)?)
}

pub const MAX_FDS_PER_PACKET: usize = 16;

/// A complete packet and the descriptors atomically received with it.
pub struct ReceivedPacket {
    pub bytes: Vec<u8>,
    pub fds: Vec<OwnedFd>,
}

/// Tokio-integrated AF_UNIX `SOCK_SEQPACKET` connection.
pub struct UnixSeqpacket {
    inner: AsyncFd<OwnedFd>,
}

/// Tokio-integrated AF_UNIX `SOCK_SEQPACKET` listener.
pub struct UnixSeqpacketListener {
    inner: AsyncFd<OwnedFd>,
}

fn socket_addr(path: &Path) -> Result<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.contains(&0) || bytes.len() >= 108 {
        bail!("invalid AF_UNIX socket path {}", path.display());
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = *src as libc::c_char;
    }
    let len = (std::mem::size_of_val(&addr.sun_family) + bytes.len() + 1) as libc::socklen_t;
    Ok((addr, len))
}

fn new_socket() -> Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("create AF_UNIX SOCK_SEQPACKET socket");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn bind_seqpacket_fd(path: &Path) -> Result<OwnedFd> {
    let fd = new_socket()?;
    let (addr, len) = socket_addr(path)?;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            len,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("bind seqpacket socket {}", path.display()));
    }
    if unsafe { libc::listen(fd.as_raw_fd(), 32) } < 0 {
        return Err(std::io::Error::last_os_error()).context("listen on seqpacket socket");
    }
    Ok(fd)
}

impl UnixSeqpacketListener {
    pub fn bind(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_owned_fd(bind_seqpacket_fd(path.as_ref())?)
    }

    pub fn from_owned_fd(fd: OwnedFd) -> Result<Self> {
        // SAFETY: `OwnedFd` keeps the valid descriptor open and unchanged while owned by `AsyncFd`.
        Ok(Self {
            inner: unsafe { AsyncFd::register(fd) }.map_err(std::io::Error::from)?,
        })
    }

    pub fn into_owned_fd(self) -> OwnedFd {
        self.inner.into_inner()
    }

    pub async fn accept(&self) -> Result<UnixSeqpacket> {
        loop {
            let mut ready = self.inner.readable().await?;
            match ready.try_io(|fd| {
                let accepted = unsafe {
                    libc::accept4(
                        fd.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if accepted < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(unsafe { OwnedFd::from_raw_fd(accepted) })
                }
            }) {
                Ok(Ok(fd)) => {
                    // SAFETY: `OwnedFd` keeps the valid descriptor open and unchanged while owned by `AsyncFd`.
                    return Ok(UnixSeqpacket {
                        inner: unsafe { AsyncFd::register(fd) }.map_err(std::io::Error::from)?,
                    });
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => continue,
            }
        }
    }
}

impl UnixSeqpacket {
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self> {
        let fd = new_socket()?;
        let (addr, len) = socket_addr(path.as_ref())?;
        let ret = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast(),
                len,
            )
        };
        if ret < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("connect seqpacket socket {}", path.as_ref().display()));
        }
        // SAFETY: `OwnedFd` keeps the valid descriptor open and unchanged while owned by `AsyncFd`.
        let inner = unsafe { AsyncFd::register(fd) }.map_err(std::io::Error::from)?;
        if ret < 0 {
            let _ = inner.writable().await?;
            let mut error: libc::c_int = 0;
            let mut error_len = std::mem::size_of_val(&error) as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    inner.get_ref().as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut libc::c_int).cast(),
                    &mut error_len,
                )
            } < 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("read seqpacket connect error");
            }
            if error != 0 {
                return Err(std::io::Error::from_raw_os_error(error))
                    .context("connect seqpacket socket");
            }
        }
        Ok(Self { inner })
    }

    pub fn peer_cred(&self) -> Result<(u32, u32)> {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                self.inner.get_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error()).context("read seqpacket peer credentials");
        }
        Ok((cred.uid, cred.gid))
    }

    /// Half-close the write direction (`SHUT_WR`) so the peer receives EOF while
    /// the read direction stays open for response or streaming packets.
    pub fn shutdown_write(&self) -> Result<()> {
        let rc = unsafe { libc::shutdown(self.inner.get_ref().as_raw_fd(), libc::SHUT_WR) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOTCONN) {
                return Err(err).context("shutdown seqpacket write half");
            }
        }
        Ok(())
    }

    /// Send raw body bytes as ordered `SOCK_SEQPACKET` chunks up to [`MAX_RECORD_LEN`].
    pub async fn send_body_packets(&self, body: &[u8]) -> Result<()> {
        for chunk in body.chunks(MAX_RECORD_LEN) {
            if !chunk.is_empty() {
                self.send_packet(chunk, &[]).await?;
            }
        }
        Ok(())
    }

    pub async fn send_packet(&self, bytes: &[u8], fds: &[RawFd]) -> Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_RECORD_LEN {
            bail!("invalid seqpacket payload length {}", bytes.len());
        }
        loop {
            let mut ready = self.inner.writable().await?;
            match ready.try_io(|fd| {
                let iov = [IoSlice::new(bytes)];
                let cmsgs = (!fds.is_empty()).then_some(ControlMessage::ScmRights(fds));
                let sent = match cmsgs.as_ref() {
                    Some(cmsg) => sendmsg::<()>(
                        fd.as_raw_fd(),
                        &iov,
                        std::slice::from_ref(cmsg),
                        MsgFlags::MSG_DONTWAIT,
                        None,
                    ),
                    None => sendmsg::<()>(fd.as_raw_fd(), &iov, &[], MsgFlags::MSG_DONTWAIT, None),
                }
                .map_err(std::io::Error::from)?;
                if sent == bytes.len() {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "short SOCK_SEQPACKET send",
                    ))
                }
            }) {
                Ok(result) => return result.map_err(Into::into),
                Err(_) => continue,
            }
        }
    }

    pub async fn recv_packet(&self) -> Result<Option<ReceivedPacket>> {
        loop {
            let mut ready = self.inner.readable().await?;
            match ready.try_io(|fd| {
                let mut bytes = vec![0; MAX_RECORD_LEN];
                let mut iov = [IoSliceMut::new(&mut bytes)];
                let mut space = cmsg_space!([RawFd; MAX_FDS_PER_PACKET]);
                let (received, fds) = {
                    let message = recvmsg::<()>(
                        fd.as_raw_fd(),
                        &mut iov,
                        Some(&mut space),
                        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC,
                    )
                    .map_err(std::io::Error::from)?;
                    if message.flags.contains(MsgFlags::MSG_TRUNC)
                        || message.flags.contains(MsgFlags::MSG_CTRUNC)
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "truncated SOCK_SEQPACKET message or descriptors",
                        ));
                    }
                    let mut fds = Vec::new();
                    for cmsg in message.cmsgs().map_err(std::io::Error::from)? {
                        if let ControlMessageOwned::ScmRights(rights) = cmsg {
                            fds.extend(
                                rights
                                    .into_iter()
                                    .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
                            );
                        }
                    }
                    (message.bytes, fds)
                };
                if received == 0 {
                    Ok(None)
                } else {
                    bytes.truncate(received);
                    Ok(Some(ReceivedPacket { bytes, fds }))
                }
            }) {
                Ok(result) => return result.map_err(Into::into),
                Err(_) => continue,
            }
        }
    }

    pub async fn send_fval_record(&self, record: &TaggedRecord, fds: &[RawFd]) -> Result<()> {
        self.send_packet(&encode_flat_record(record)?, fds).await
    }

    pub async fn recv_fval_record(&self) -> Result<Option<(TaggedRecord, Vec<OwnedFd>)>> {
        let Some(packet) = self.recv_packet().await? else {
            return Ok(None);
        };
        Ok(Some((
            decode_flat_record(&packet.bytes).context("decode seqpacket FVal4 record")?,
            packet.fds,
        )))
    }

    pub async fn send_cbor_record(&self, record: &TaggedRecord, fds: &[RawFd]) -> Result<()> {
        self.send_fval_record(record, fds).await
    }

    pub async fn recv_cbor_record(&self) -> Result<Option<(TaggedRecord, Vec<OwnedFd>)>> {
        self.recv_fval_record().await
    }
}

/// Connect to `path`, send one FVal4 record without file descriptors, and
/// receive one reply (returning `Ok(None)` for one-way `RecordKind::Message`).
pub async fn exchange_fval_record(
    path: &Path,
    record: &TaggedRecord,
) -> Result<Option<TaggedRecord>> {
    let socket = UnixSeqpacket::connect(path).await?;
    let one_way = matches!(record.kind()?, RecordKind::Message);
    socket.send_fval_record(record, &[]).await?;
    if one_way {
        return Ok(None);
    }
    let Some((reply, fds)) = socket.recv_fval_record().await? else {
        bail!(
            "seqpacket endpoint {} closed without a response",
            path.display()
        );
    };
    anyhow::ensure!(fds.is_empty(), "unexpected file descriptors in FVal4 reply");
    Ok(Some(reply))
}

/// Serve FVal4 records over an accepted `SOCK_SEQPACKET` connection.
///
/// Rejects unexpected passed file descriptors, routes directed records
/// (`record.to.is_some()`) to [`TaggedRecordHandler::forward_record`], and
/// dispatches local records to [`TaggedRecordHandler::handle_record`].
pub async fn serve_seqpacket_connection<H: TaggedRecordHandler>(
    stream: &UnixSeqpacket,
    handler: &H,
) -> Result<()> {
    while let Some((record, fds)) = stream.recv_fval_record().await? {
        anyhow::ensure!(
            fds.is_empty(),
            "unexpected file descriptors on FVal4 seqpacket connection"
        );
        let request_kind = record.kind()?;
        let request_id = record.id.clone();
        match request_kind {
            RecordKind::Request | RecordKind::Message => {}
            RecordKind::Response | RecordKind::Error => {
                bail!("seqpacket server received a response envelope");
            }
        }
        let response = if record.to.is_some() {
            handler.forward_record(record).await?
        } else {
            handler.handle_record(record).await?
        };
        match (request_kind, response) {
            (RecordKind::Request, Some(reply)) => {
                if reply.id != request_id
                    || !matches!(reply.kind()?, RecordKind::Response | RecordKind::Error)
                {
                    bail!("seqpacket handler returned an uncorrelated response");
                }
                stream.send_fval_record(&reply, &[]).await?;
            }
            (RecordKind::Request, None) => bail!("seqpacket request did not receive a response"),
            (RecordKind::Message, None) => {}
            (RecordKind::Message, Some(_)) => {
                bail!("seqpacket one-way message unexpectedly returned a response")
            }
            (RecordKind::Response | RecordKind::Error, _) => unreachable!(),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tagged::NameOrTag;

    #[test]
    fn seqpacket_path_appends_fval_once() {
        assert_eq!(
            seqpacket_path(Path::new("/run/mesh/mesh-init/mesh.sock")),
            PathBuf::from("/run/mesh/mesh-init/mesh.sock.fval")
        );
        assert_eq!(
            seqpacket_path(Path::new("/run/mesh/mesh-init/mesh.sock.fval")),
            PathBuf::from("/run/mesh/mesh-init/mesh.sock.fval")
        );
    }

    #[tokio::test]
    async fn bind_seqpacket_replacing_stale_handles_sockets_and_regular_files() {
        let temp = tempfile::tempdir().unwrap();
        let sock = temp.path().join("svc.sock.fval");
        let first = bind_seqpacket_replacing_stale(&sock).unwrap();
        drop(first);
        let _second = bind_seqpacket_replacing_stale(&sock).unwrap();

        let regular = temp.path().join("not-a-socket");
        std::fs::write(&regular, b"keep").unwrap();
        assert!(bind_seqpacket_replacing_stale(&regular).is_err());
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep");
    }

    #[tokio::test]
    async fn cbor_record_and_rights_arrive_in_one_packet() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("mesh.seqpacket");
        let listener = UnixSeqpacketListener::bind(&path).unwrap();
        let client = UnixSeqpacket::connect(&path).await.unwrap();
        let server = listener.accept().await.unwrap();
        let (passed, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let record = TaggedRecord {
            component: NameOrTag::Name("mesh-init".to_string()),
            method: NameOrTag::Name("start_terminal".to_string()),
            id: Some(serde_json::json!(7)),
            ..Default::default()
        };

        client
            .send_cbor_record(&record, &[passed.as_raw_fd()])
            .await
            .unwrap();
        let (received, fds) = server.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(received.id, record.id);
        assert_eq!(fds.len(), 1);
        assert!(fds[0].as_raw_fd() >= 0);
    }

    #[tokio::test]
    async fn serve_seqpacket_connection_and_exchange_fval_record_roundtrip() {
        struct EchoHandler;

        #[async_trait::async_trait]
        impl TaggedRecordHandler for EchoHandler {
            async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
                Ok(record.id.map(|id| {
                    crate::wire::response_ok(id, serde_json::json!({ "method": record.method.text() }))
                }))
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("echo.sock.fval");
        let listener = bind_seqpacket_replacing_stale(&path).unwrap();
        let server_task = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            serve_seqpacket_connection(&conn, &EchoHandler)
                .await
                .unwrap();
            let conn = listener.accept().await.unwrap();
            serve_seqpacket_connection(&conn, &EchoHandler)
                .await
                .unwrap();
        });

        let req = TaggedRecord {
            component: NameOrTag::Name("echo".into()),
            method: NameOrTag::Name("ping".into()),
            id: Some(serde_json::json!(42)),
            ..Default::default()
        };
        let reply = exchange_fval_record(&path, &req).await.unwrap().unwrap();
        assert_eq!(reply.id, Some(serde_json::json!(42)));
        assert_eq!(reply.result.unwrap()["method"], "ping");

        let one_way = TaggedRecord {
            component: NameOrTag::Name("echo".into()),
            method: NameOrTag::Name("notify".into()),
            ..Default::default()
        };
        assert!(exchange_fval_record(&path, &one_way).await.unwrap().is_none());

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn serve_seqpacket_connection_rejects_missing_and_uncorrelated_replies() {
        struct BadHandler(u8);

        #[async_trait::async_trait]
        impl TaggedRecordHandler for BadHandler {
            async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
                match self.0 {
                    0 => Ok(None),
                    1 => Ok(Some(crate::wire::response_ok(
                        serde_json::json!(999),
                        serde_json::json!({}),
                    ))),
                    _ => Ok(Some(crate::wire::response_ok(
                        record.id.unwrap_or_else(|| serde_json::json!(1)),
                        serde_json::json!({}),
                    ))),
                }
            }
        }

        let cases = [
            (
                0u8,
                TaggedRecord {
                    component: NameOrTag::Name("echo".into()),
                    method: NameOrTag::Name("ping".into()),
                    id: Some(serde_json::json!(1)),
                    ..Default::default()
                },
                "did not receive a response",
            ),
            (
                1u8,
                TaggedRecord {
                    component: NameOrTag::Name("echo".into()),
                    method: NameOrTag::Name("ping".into()),
                    id: Some(serde_json::json!(1)),
                    ..Default::default()
                },
                "uncorrelated response",
            ),
            (
                2u8,
                TaggedRecord {
                    component: NameOrTag::Name("echo".into()),
                    method: NameOrTag::Name("notify".into()),
                    ..Default::default()
                },
                "unexpectedly returned a response",
            ),
        ];

        for (mode, req, expected) in cases {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("bad.sock.fval");
            let listener = bind_seqpacket_replacing_stale(&path).unwrap();
            let server_task = tokio::spawn(async move {
                let conn = listener.accept().await.unwrap();
                serve_seqpacket_connection(&conn, &BadHandler(mode)).await
            });
            let client = UnixSeqpacket::connect(&path).await.unwrap();
            client.send_fval_record(&req, &[]).await.unwrap();
            drop(client);
            let err = server_task.await.unwrap().unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "mode {mode}: expected {expected:?}, got {err}"
            );
        }
    }

    #[tokio::test]
    async fn shutdown_write_signals_eof_while_keeping_reply_direction_open() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("halfclose.sock.fval");
        let listener = bind_seqpacket_replacing_stale(&path).unwrap();
        let server_task = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let first = conn.recv_packet().await.unwrap().unwrap();
            assert_eq!(first.bytes, b"hello");
            assert!(conn.recv_packet().await.unwrap().is_none());
            conn.send_body_packets(b"world").await.unwrap();
            conn.shutdown_write().unwrap();
        });

        let client = UnixSeqpacket::connect(&path).await.unwrap();
        client.send_body_packets(b"hello").await.unwrap();
        client.shutdown_write().unwrap();
        let reply = client.recv_packet().await.unwrap().unwrap();
        assert_eq!(reply.bytes, b"world");
        assert!(client.recv_packet().await.unwrap().is_none());
        server_task.await.unwrap();
    }
}
