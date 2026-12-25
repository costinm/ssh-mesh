//! Asynchronous server side 9P library backed by `cfs_9p` pooled framing.
//!
//! # Protocol
//! 9P2000.L

use {
    crate::{
        error,
        error::errno::*,
        fcall::*,
        serialize,
        utils::{self, Result},
    },
    async_trait::async_trait,
    cfs_9p::{
        BufPool, DEFAULT_MAX_LARGE, PooledBuf,
        proto::{DEFAULT_MSIZE, Dec, MAX_MSIZE, P9_VERSION, TREAD, TVERSION},
    },
    std::collections::HashMap,
    tokio::{
        io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter},
        net::{TcpListener, UnixListener},
        sync::mpsc,
    },
};

const STREAM_BUF: usize = 256 * 1024;
const SERVER_QUEUE: usize = 64;

/// Represents a fid of clients holding associated `Filesystem::Fid`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fid<T> {
    /// Raw client side fid.
    fid: u32,

    /// `Filesystem::Fid` associated with this fid.
    /// Changing this value affects the continuous callbacks.
    pub aux: T,
}

impl<T> Fid<T> {
    /// Get the raw fid.
    pub fn fid(&self) -> u32 {
        self.fid
    }
}

#[async_trait]
/// Filesystem server trait (9P2000.L).
pub trait Filesystem: Send {
    /// User defined fid type to be associated with a client's fid.
    type Fid: Send + Sync + Default;

    // 9P2000.L
    async fn rstatfs(&self, _: &Fid<Self::Fid>) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rlopen(&self, _: &Fid<Self::Fid>, _flags: u32) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rlcreate(
        &self,
        _: &Fid<Self::Fid>,
        _name: &str,
        _flags: u32,
        _mode: u32,
        _gid: u32,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rsymlink(
        &self,
        _: &Fid<Self::Fid>,
        _name: &str,
        _sym: &str,
        _gid: u32,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rmknod(
        &self,
        _: &Fid<Self::Fid>,
        _name: &str,
        _mode: u32,
        _major: u32,
        _minor: u32,
        _gid: u32,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rrename(&self, _: &Fid<Self::Fid>, _: &Fid<Self::Fid>, _name: &str) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rreadlink(&self, _: &Fid<Self::Fid>) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rgetattr(&self, _: &Fid<Self::Fid>, _req_mask: GetattrMask) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rsetattr(
        &self,
        _: &Fid<Self::Fid>,
        _valid: SetattrMask,
        _stat: &SetAttr,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rxattrwalk(
        &self,
        _: &Fid<Self::Fid>,
        _: &Fid<Self::Fid>,
        _name: &str,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rxattrcreate(
        &self,
        _: &Fid<Self::Fid>,
        _name: &str,
        _attr_size: u64,
        _flags: u32,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rreaddir(&self, _: &Fid<Self::Fid>, _offset: u64, _count: u32) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rfsync(&self, _: &Fid<Self::Fid>) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rlock(&self, _: &Fid<Self::Fid>, _lock: &Flock) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rgetlock(&self, _: &Fid<Self::Fid>, _lock: &Getlock) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rlink(&self, _: &Fid<Self::Fid>, _: &Fid<Self::Fid>, _name: &str) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rmkdir(
        &self,
        _: &Fid<Self::Fid>,
        _name: &str,
        _mode: u32,
        _gid: u32,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rrenameat(
        &self,
        _: &Fid<Self::Fid>,
        _oldname: &str,
        _: &Fid<Self::Fid>,
        _newname: &str,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn runlinkat(&self, _: &Fid<Self::Fid>, _name: &str, _flags: u32) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    /*
     * 9P2000.u subset
     */
    async fn rauth(
        &self,
        _: &Fid<Self::Fid>,
        _uname: &str,
        _aname: &str,
        _n_uname: u32,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rattach(
        &self,
        _: &Fid<Self::Fid>,
        _afid: Option<&Fid<Self::Fid>>,
        _uname: &str,
        _aname: &str,
        _n_uname: u32,
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    /*
     * 9P2000 subset
     */
    async fn rflush(&self, _old: Option<&Fcall>) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rwalk(
        &self,
        _: &Fid<Self::Fid>,
        _new: &Fid<Self::Fid>,
        _wnames: &[String],
    ) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rread(&self, _: &Fid<Self::Fid>, _offset: u64, _count: u32) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    /// Optional zero-copy fast path writing a full `Rread` frame straight into `pool`.
    async fn rread_pooled(
        &self,
        _fid: &Fid<Self::Fid>,
        _offset: u64,
        _count: u32,
        _tag: u16,
        _pool: &BufPool,
    ) -> Result<Option<PooledBuf>> {
        Ok(None)
    }

    async fn rwrite(&self, _: &Fid<Self::Fid>, _offset: u64, _data: &Data) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rclunk(&self, _: &Fid<Self::Fid>) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rremove(&self, _: &Fid<Self::Fid>) -> Result<Fcall> {
        Err(error::Error::No(EOPNOTSUPP))
    }

    async fn rversion(&self, msize: u32, ver: &str) -> Result<Fcall> {
        Ok(Fcall::Rversion {
            msize,
            version: match ver {
                P92000L => ver.to_owned(),
                _ => VERSION_UNKNOWN.to_owned(),
            },
        })
    }
}

#[rustfmt::skip]
async fn dispatch_once<Fs, FsFid>(
    msg: &Msg,
    fs: &Fs,
    fids: &mut HashMap<u32, Fid<FsFid>>,
) -> Result<Fcall>
where
    Fs: Filesystem<Fid = FsFid> + Send + Sync,
    FsFid: Send + Sync + Default,
{
    let newfid = msg.body.newfid().map(|f| Fid {
        fid: f,
        aux: Default::default(),
    });

    use crate::Fcall::*;
    let response = {
        let get_fid = |fid: &u32| fids.get(fid).ok_or(error::Error::No(EBADF));

        let fut = match msg.body {
            Tstatfs { fid }                                                     => fs.rstatfs(get_fid(&fid)?),
            Tlopen { fid, ref flags }                                           => fs.rlopen(get_fid(&fid)?, *flags),
            Tlcreate { fid, ref name, ref flags, ref mode, ref gid }            => fs.rlcreate(get_fid(&fid)?, name, *flags, *mode, *gid),
            Tsymlink { fid, ref name, ref symtgt, ref gid }                     => fs.rsymlink(get_fid(&fid)?, name, symtgt, *gid),
            Tmknod { dfid, ref name, ref mode, ref major, ref minor, ref gid }  => fs.rmknod(get_fid(&dfid)?, name, *mode, *major, *minor, *gid),
            Trename { fid, dfid, ref name }                                     => fs.rrename(get_fid(&fid)?, get_fid(&dfid)?, name),
            Treadlink { fid }                                                   => fs.rreadlink(get_fid(&fid)?),
            Tgetattr { fid, ref req_mask }                                      => fs.rgetattr(get_fid(&fid)?, *req_mask),
            Tsetattr { fid, ref valid, ref stat }                               => fs.rsetattr(get_fid(&fid)?, *valid, stat),
            Txattrwalk { fid, newfid: _, ref name }                             => fs.rxattrwalk(get_fid(&fid)?, newfid.as_ref().unwrap(), name),
            Txattrcreate { fid, ref name, ref attr_size, ref flags }            => fs.rxattrcreate(get_fid(&fid)?, name, *attr_size, *flags),
            Treaddir { fid, ref offset, ref count }                             => fs.rreaddir(get_fid(&fid)?, *offset, *count),
            Tfsync { fid }                                                      => fs.rfsync(get_fid(&fid)?),
            Tlock { fid, ref flock }                                            => fs.rlock(get_fid(&fid)?, flock),
            Tgetlock { fid, ref flock }                                         => fs.rgetlock(get_fid(&fid)?, flock),
            Tlink { dfid, fid, ref name }                                       => fs.rlink(get_fid(&dfid)?, get_fid(&fid)?, name),
            Tmkdir { dfid, ref name, ref mode, ref gid }                        => fs.rmkdir(get_fid(&dfid)?, name, *mode, *gid),
            Trenameat { olddirfid, ref oldname, newdirfid, ref newname }        => fs.rrenameat(get_fid(&olddirfid)?, oldname, get_fid(&newdirfid)?, newname),
            Tunlinkat { dirfd, ref name, ref flags }                            => fs.runlinkat(get_fid(&dirfd)?, name, *flags),
            Tauth { afid: _, ref uname, ref aname, ref n_uname }                => fs.rauth(newfid.as_ref().unwrap(), uname, aname, *n_uname),
            Tattach { fid: _, afid: _, ref uname, ref aname, ref n_uname }      => fs.rattach(newfid.as_ref().unwrap(), None, uname, aname, *n_uname),
            Tversion { ref msize, ref version }                                 => fs.rversion(*msize, version),
            Tflush { oldtag: _ }                                                => fs.rflush(None),
            Twalk { fid, newfid: _, ref wnames }                                => fs.rwalk(get_fid(&fid)?, newfid.as_ref().unwrap(), wnames),
            Tread { fid, ref offset, ref count }                                => fs.rread(get_fid(&fid)?, *offset, *count),
            Twrite { fid, ref offset, ref data }                                => fs.rwrite(get_fid(&fid)?, *offset, data),
            Tclunk { fid }                                                      => fs.rclunk(get_fid(&fid)?),
            Tremove { fid }                                                     => fs.rremove(get_fid(&fid)?),
            _                                                                   => return Err(error::Error::No(EOPNOTSUPP)),
        };

        fut.await?
    };

    if let Tclunk { fid } = msg.body {
        fids.remove(&fid);
    }
    if let Some(newfid) = newfid {
        fids.insert(newfid.fid, newfid);
    }

    Ok(response)
}

fn encode_response_pooled(pool: &BufPool, response: &Msg) -> PooledBuf {
    let mut frame = pool.acquire_cap(4096);
    frame.append_slice(&[0u8; 4]);
    let mut scratch = Vec::with_capacity(256);
    serialize::write_msg(&mut scratch, response).expect("serialize 9P response");
    let total = 4 + scratch.len();
    if total <= frame.slot_len() {
        frame.append_slice(&scratch);
        frame.as_mut_slice()[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        frame
    } else {
        let mut owned = Vec::with_capacity(total);
        owned.extend_from_slice(&(total as u32).to_le_bytes());
        owned.extend_from_slice(&scratch);
        PooledBuf::owned(owned)
    }
}

struct ChainHeader<'a> {
    hdr: [u8; 3],
    pos: usize,
    body: &'a [u8],
    bpos: usize,
}

impl std::io::Read for ChainHeader<'_> {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < 3 {
            let n = dst.len().min(3 - self.pos);
            dst[..n].copy_from_slice(&self.hdr[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        let rem = self.body.len() - self.bpos;
        if rem == 0 {
            return Ok(0);
        }
        let n = dst.len().min(rem);
        dst[..n].copy_from_slice(&self.body[self.bpos..self.bpos + n]);
        self.bpos += n;
        Ok(n)
    }
}

/// Serve one `9P2000.L` session using `cfs_9p::BufPool` and inline single-connection dispatch.
pub async fn dispatch<Fs, Reader, Writer>(
    filesystem: Fs,
    reader: Reader,
    writer: Writer,
) -> Result<()>
where
    Fs: 'static + Filesystem + Send + Sync,
    Reader: 'static + AsyncRead + Send + std::marker::Unpin,
    Writer: 'static + AsyncWrite + Send + std::marker::Unpin,
{
    let mut reader = BufReader::with_capacity(STREAM_BUF, reader);
    let (tx, mut rx) = mpsc::channel::<PooledBuf>(SERVER_QUEUE);

    let writer_task = tokio::spawn(async move {
        let mut writer = BufWriter::with_capacity(STREAM_BUF, writer);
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

    let mut fids: HashMap<u32, Fid<Fs::Fid>> = HashMap::new();
    let mut msize = DEFAULT_MSIZE;
    let mut pool = BufPool::new(msize as usize, DEFAULT_MAX_LARGE);

    while let Some((msg_type, tag, body)) =
        cfs_9p::proto::read_frame_pooled(&mut reader, msize.max(DEFAULT_MSIZE), &pool)
            .await
            .map_err(|e| io_err!(InvalidData, e.to_string()))?
    {
        if msg_type == TVERSION {
            let mut dec = Dec::new(body.as_slice());
            let client_msize = dec
                .u32()
                .map_err(|e| io_err!(InvalidData, e.to_string()))?;
            let ver = dec
                .str_ref()
                .map_err(|e| io_err!(InvalidData, e.to_string()))?;
            msize = client_msize.clamp(4096, MAX_MSIZE);
            if msize as usize != pool.large_slot_size() {
                pool = BufPool::new(msize as usize, DEFAULT_MAX_LARGE);
            }
            fids.clear();
            let resp = if ver == P9_VERSION {
                cfs_9p::proto::enc_rversion_p(&pool, msize, P9_VERSION)
                    .map_err(|e| io_err!(InvalidData, e.to_string()))?
            } else {
                cfs_9p::proto::enc_rversion_p(&pool, msize, VERSION_UNKNOWN)
                    .map_err(|e| io_err!(InvalidData, e.to_string()))?
            };
            drop(body);
            if tx.send(resp).await.is_err() {
                break;
            }
            continue;
        }

        // Fast zero-copy path for Tread (avoids Vec zero-fill, copy, and Msg enum decode).
        if msg_type == TREAD {
            let mut dec = Dec::new(body.as_slice());
            let parsed = (|| -> std::result::Result<(u32, u64, u32), u32> {
                let fid = dec.u32().map_err(|_| EINVAL as u32)?;
                let offset = dec.u64().map_err(|_| EINVAL as u32)?;
                let count = dec.u32().map_err(|_| EINVAL as u32)?;
                Ok((fid, offset, count))
            })();
            drop(body);
            let frame = match parsed {
                Err(ecode) => cfs_9p::proto::enc_rlerror_p(&pool, tag, ecode),
                Ok((fid, offset, count)) => match fids.get(&fid) {
                    None => cfs_9p::proto::enc_rlerror_p(&pool, tag, EBADF as u32),
                    Some(entry) => {
                        let max_read = count.min(msize.saturating_sub(cfs_9p::proto::IOHDRSZ));
                        match filesystem
                            .rread_pooled(entry, offset, max_read, tag, &pool)
                            .await
                        {
                            Ok(Some(buf)) => buf,
                            Ok(None) => {
                                let resp_body = filesystem
                                    .rread(entry, offset, max_read)
                                    .await
                                    .unwrap_or_else(|e| Fcall::Rlerror {
                                        ecode: e.errno() as u32,
                                    });
                                encode_response_pooled(
                                    &pool,
                                    &Msg {
                                        tag,
                                        body: resp_body,
                                    },
                                )
                            }
                            Err(e) => cfs_9p::proto::enc_rlerror_p(&pool, tag, e.errno() as u32),
                        }
                    }
                },
            };
            if tx.send(frame).await.is_err() {
                break;
            }
            continue;
        }

        let tag_le = tag.to_le_bytes();
        let mut chain = ChainHeader {
            hdr: [msg_type, tag_le[0], tag_le[1]],
            pos: 0,
            body: body.as_slice(),
            bpos: 0,
        };
        let msg = serialize::read_msg(&mut chain)?;
        drop(body);
        info!("\t← {:?}", msg);

        let response_fcall = dispatch_once(&msg, &filesystem, &mut fids)
            .await
            .unwrap_or_else(|e| {
                error!("{:?}: Error: \"{}\": {:?}", MsgType::from(&msg.body), e, e);
                Fcall::Rlerror {
                    ecode: e.errno() as u32,
                }
            });

        if MsgType::from(&response_fcall).is_r() {
            let response = Msg {
                tag: msg.tag,
                body: response_fcall,
            };
            let frame = encode_response_pooled(&pool, &response);
            info!("\t→ {:?}", response);
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    }

    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

pub async fn srv_async_tcp<Fs>(filesystem: Fs, addr: &str) -> Result<()>
where
    Fs: 'static + Filesystem + Send + Sync + Clone,
{
    let listener = TcpListener::bind(addr).await?;

    loop {
        let (stream, peer) = listener.accept().await?;
        info!("accepted: {:?}", peer);
        let _ = stream.set_nodelay(true);

        let fs = filesystem.clone();
        tokio::spawn(async move {
            let (readhalf, writehalf) = stream.into_split();
            let res = dispatch(fs, readhalf, writehalf).await;
            if let Err(e) = res {
                error!("Error: {}: {:?}", e, e);
            }
        });
    }
}

pub async fn srv_async_unix<Fs>(filesystem: Fs, addr: &str) -> Result<()>
where
    Fs: 'static + Filesystem + Send + Sync + Clone,
{
    let listener = UnixListener::bind(addr)?;

    loop {
        let (stream, peer) = listener.accept().await?;
        info!("accepted: {:?}", peer);

        let fs = filesystem.clone();
        tokio::spawn(async move {
            let (readhalf, writehalf) = tokio::io::split(stream);
            let res = dispatch(fs, readhalf, writehalf).await;
            if let Err(e) = res {
                error!("Error: {:?}", e);
            }
        });
    }
}

pub async fn srv_async<Fs>(filesystem: Fs, addr: &str) -> Result<()>
where
    Fs: 'static + Filesystem + Send + Sync + Clone,
{
    let (proto, listen_addr) = utils::parse_proto(addr)
        .ok_or_else(|| io_err!(InvalidInput, "Invalid protocol or address"))?;

    match proto {
        "tcp" => srv_async_tcp(filesystem, &listen_addr).await,
        "unix" => srv_async_unix(filesystem, &listen_addr).await,
        _ => Err(From::from(io_err!(InvalidInput, "Protocol not supported"))),
    }
}
