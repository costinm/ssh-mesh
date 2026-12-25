//! `fval`/`frpc` encoding of the 9P-shaped read-only CAS primitives using `frpc::pool::LazyPool`.
//!
//! Frame layout on a multiplexed async stream:
//!   `frame_len[4 LE] + frpc::envelope(tagged fval) + optional trailing raw bytes`
//!
//! `LazyPool` provides configurable 16-byte-aligned reusable slots with reserved headroom so
//! `READ` payloads are read directly into a slot's tailroom and envelopes + frame lengths are
//! prepended in-place without extra allocation or copying.

#![forbid(unsafe_code)]

use std::ops::Deref;

use anyhow::{Context, Result, bail, ensure};
use frpc::envelope::{
    MAX_ENVELOPE_BYTES, PrefixDecode, decode_envelope_prefix, encode_numeric_error,
    encode_numeric_response, encode_numeric_response_into,
};
use frpc::pool::{LazyPacket, LazyPool, PacketPool, PacketSink, PoolPacket};
use fval::wire::{Decoder, Encoder, SliceSink, Token, op};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const CFS_COMPONENT: u64 = 9;

// 9P-shaped primitives in fval/frpc encoding.
pub const METHOD_VERSION: u64 = 1;
pub const METHOD_ATTACH: u64 = 2;
pub const METHOD_WALK: u64 = 3;
pub const METHOD_OPEN: u64 = 4;
pub const METHOD_GETATTR: u64 = 5;
pub const METHOD_READDIR: u64 = 6;
pub const METHOD_READ: u64 = 7;
pub const METHOD_CLUNK: u64 = 8;

pub const DEFAULT_MSIZE: u32 = 256 * 1024;
pub const MAX_MSIZE: u32 = 16 * 1024 * 1024;
pub const MAX_FRAME: usize = MAX_MSIZE as usize + MAX_ENVELOPE_BYTES;
pub const PROTO_VERSION: &str = "cfs-fval-1";

pub const KIND_DIR: u8 = 4;
pub const KIND_FILE: u8 = 8;

pub const CTRL_HEADROOM: usize = 64;
pub const CTRL_MAX_PAYLOAD: usize = 2048;
pub const CTRL_TAIL: usize = 64;
pub const CTRL_CAPACITY: usize = 64;

pub const DATA_HEADROOM: usize = 144;
pub const DATA_TAIL: usize = 64;
pub const DEFAULT_MAX_LARGE: usize = 48;

pub const EMPTY_RESULT: &[u8] = &[op::TAGGED, op::BREAK];

/// Configurable two-tier `frpc::pool::LazyPool` wrapper for zero-copy `cfs-mesh` framing.
#[derive(Clone)]
pub struct MeshPool {
    ctrl: LazyPool,
    data: LazyPool,
    max_payload: usize,
}

impl MeshPool {
    /// Create a pool whose data slots accommodate `max_payload` bytes plus protocol headroom/tail.
    ///
    /// Both `LazyPool`s set `keep = capacity` so steady-state transfers reuse warm buffers
    /// instead of reclaiming and reallocating on every burst.
    pub fn new(max_payload: usize, max_large: usize) -> Self {
        let payload = max_payload.max(CTRL_MAX_PAYLOAD);
        let cap = max_large.max(1);
        let ctrl = LazyPool::new(CTRL_CAPACITY, CTRL_HEADROOM, CTRL_MAX_PAYLOAD, CTRL_TAIL);
        ctrl.set_keep(CTRL_CAPACITY.min(u16::MAX as usize) as u16);
        let data = LazyPool::new(cap, DATA_HEADROOM, payload, DATA_TAIL);
        data.set_keep(cap.min(u16::MAX as usize) as u16);
        Self {
            ctrl,
            data,
            max_payload: payload,
        }
    }

    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    pub fn ctrl_pool(&self) -> &LazyPool {
        &self.ctrl
    }

    pub fn data_pool(&self) -> &LazyPool {
        &self.data
    }

    fn alloc_ctrl(&self) -> Option<LazyPacket> {
        self.ctrl.alloc().ok()
    }

    fn alloc_data(&self) -> Option<LazyPacket> {
        self.data.alloc().ok()
    }

    fn alloc_rx(&self, len: usize) -> Option<LazyPacket> {
        if len <= self.ctrl.slot_size() {
            self.ctrl.alloc_with_headroom(0).ok()
        } else if len <= self.data.slot_size() {
            self.data.alloc_with_headroom(0).ok()
        } else {
            None
        }
    }
}

/// Owned frame buffer backed by an `frpc::pool::LazyPacket` (with fallback heap `Vec`).
pub enum FrameBuf {
    Pooled(LazyPacket),
    Owned {
        buf: Vec<u8>,
        start: usize,
        end: usize,
    },
}

impl FrameBuf {
    pub fn owned(buf: Vec<u8>) -> Self {
        let end = buf.len();
        Self::Owned { buf, start: 0, end }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Pooled(pkt) => pkt.bytes(),
            Self::Owned { buf, start, end } => &buf[*start..*end],
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Strip `n` leading bytes in O(1) without copying.
    #[inline]
    pub fn consume_prefix(&mut self, n: usize) -> Result<()> {
        match self {
            Self::Pooled(pkt) => pkt
                .consume_prefix(n)
                .map_err(|e| anyhow::anyhow!("pool consume_prefix failed: {e:?}")),
            Self::Owned { start, end, .. } => {
                ensure!(*start + n <= *end, "buffer prefix overflow");
                *start += n;
                Ok(())
            }
        }
    }

    /// Raw slot pointer for reuse assertions in tests.
    pub fn slot_ptr(&self) -> *const u8 {
        match self {
            Self::Pooled(pkt) => pkt.slot_ptr(),
            Self::Owned { buf, .. } => buf.as_ptr(),
        }
    }

    pub fn is_pooled(&self) -> bool {
        matches!(self, Self::Pooled(_))
    }
}

impl Deref for FrameBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for FrameBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub kind: u8,
    pub offset: u64,
    pub name: String,
}

pub struct DecodedFrame {
    pub raw: FrameBuf,
    pub component: Option<u64>,
    pub method: Option<u64>,
    pub id: u64,
    pub fields_range: (usize, usize),
    pub result_range: (usize, usize),
    pub error_range: Option<(usize, usize)>,
    pub body_offset: usize,
}

fn sub_range(base: &[u8], slice: &[u8]) -> (usize, usize) {
    let start = slice.as_ptr() as usize - base.as_ptr() as usize;
    (start, start + slice.len())
}

impl DecodedFrame {
    fn from_buf(raw: FrameBuf) -> Result<Self> {
        let slice = raw.as_slice();
        let (record, body_offset) = match decode_envelope_prefix(slice) {
            PrefixDecode::Complete {
                record,
                body_offset,
            } => (record, body_offset),
            _ => bail!("invalid fval envelope header"),
        };
        let fields_range = record.fields.map(|b| sub_range(slice, b)).unwrap_or((0, 0));
        let result_range = record.result.map(|b| sub_range(slice, b)).unwrap_or((0, 0));
        let error_range = record.error.map(|b| sub_range(slice, b));
        Ok(Self {
            component: record.component.and_then(|n| n.as_tag()),
            method: record.method.and_then(|n| n.as_tag()),
            id: record.id.unwrap_or(0),
            fields_range,
            result_range,
            error_range,
            body_offset,
            raw,
        })
    }

    #[inline]
    pub fn fields(&self) -> &[u8] {
        &self.raw.as_slice()[self.fields_range.0..self.fields_range.1]
    }

    #[inline]
    pub fn body(&self) -> &[u8] {
        &self.raw.as_slice()[self.body_offset..]
    }

    /// Consume this frame and return its trailing body bytes zero-copy.
    #[inline]
    pub fn into_body_buf(mut self) -> Result<FrameBuf> {
        self.raw.consume_prefix(self.body_offset)?;
        Ok(self.raw)
    }

    pub fn ensure_ok(&self, expected_method: u64) -> Result<&[u8]> {
        if let Some((s, e)) = self.error_range {
            let err = &self.raw.as_slice()[s..e];
            let mut dec = Decoder::new(err);
            let msg = match dec.next() {
                Ok(Token::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
                _ => String::from_utf8_lossy(err).into_owned(),
            };
            bail!("remote fval error: {msg}");
        }
        ensure!(
            self.component == Some(CFS_COMPONENT) && self.method == Some(expected_method),
            "unexpected response ({:?}/{:?})",
            self.component,
            self.method
        );
        Ok(&self.raw.as_slice()[self.result_range.0..self.result_range.1])
    }
}

fn wrap_owned_frame(envelope: &[u8], body: &[u8]) -> Result<FrameBuf> {
    let total = envelope
        .len()
        .checked_add(body.len())
        .context("frame length overflow")?;
    ensure!(total <= MAX_FRAME, "frame exceeds MAX_FRAME ({total} > {MAX_FRAME})");
    let mut out = Vec::with_capacity(4 + total);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(envelope);
    if !body.is_empty() {
        out.extend_from_slice(body);
    }
    Ok(FrameBuf::owned(out))
}

/// Encode a request frame directly into a `LazyPool` control slot, prepending the 4-byte length.
pub fn encode_request_pooled(
    pool: &MeshPool,
    method: u64,
    id: u64,
    fields: &[u8],
) -> Result<FrameBuf> {
    if fields.len() + 32 <= CTRL_MAX_PAYLOAD {
        if let Some(mut pkt) = pool.alloc_ctrl() {
            if let Ok(sink) = PacketSink::new(&mut pkt) {
                let mut enc = Encoder::new(sink);
                let ok = enc.begin_tagged().is_ok()
                    && enc.u64(1).is_ok()
                    && enc.u64(CFS_COMPONENT).is_ok()
                    && enc.u64(2).is_ok()
                    && enc.u64(method).is_ok()
                    && enc.u64(3).is_ok()
                    && enc.u64(id).is_ok()
                    && enc.u64(5).is_ok()
                    && enc.encoded_value(fields).is_ok()
                    && enc.end().is_ok();
                if ok {
                    if let Ok(env_len) = enc.into_inner().finish() {
                        if env_len <= MAX_ENVELOPE_BYTES {
                            let len_le = (env_len as u32).to_le_bytes();
                            if pkt.prepend(&len_le).is_ok() {
                                return Ok(FrameBuf::Pooled(pkt));
                            }
                        }
                    }
                }
            }
        }
    }
    let mut env_buf = Vec::with_capacity(64 + fields.len());
    let mut enc = Encoder::new(&mut env_buf);
    enc.begin_tagged()?;
    enc.u64(1)?;
    enc.u64(CFS_COMPONENT)?;
    enc.u64(2)?;
    enc.u64(method)?;
    enc.u64(3)?;
    enc.u64(id)?;
    enc.u64(5)?;
    enc.encoded_value(fields)?;
    enc.end()?;
    ensure!(env_buf.len() <= MAX_ENVELOPE_BYTES, "request envelope exceeds limit");
    wrap_owned_frame(&env_buf, &[])
}

/// Encode a response frame with an optional body directly into a `LazyPool` slot.
pub fn encode_response_pooled(
    pool: &MeshPool,
    method: u64,
    id: u64,
    result: &[u8],
    body: &[u8],
) -> Result<FrameBuf> {
    if body.is_empty() && result.len() + 48 <= CTRL_MAX_PAYLOAD {
        if let Some(mut pkt) = pool.alloc_ctrl() {
            if let Ok(env_len) =
                encode_numeric_response_into(&mut pkt, CFS_COMPONENT, method, id, result)
            {
                let len_le = (env_len as u32).to_le_bytes();
                if pkt.prepend(&len_le).is_ok() {
                    return Ok(FrameBuf::Pooled(pkt));
                }
            }
        }
    }
    let mut env_buf = [0u8; 256];
    let env_len = if result.len() < 180 {
        encode_numeric_response(CFS_COMPONENT, method, id, result, &mut env_buf)
            .context("encoding fval response envelope")?
    } else {
        let mut heap_env = vec![0u8; MAX_ENVELOPE_BYTES];
        let n = encode_numeric_response(CFS_COMPONENT, method, id, result, &mut heap_env)
            .context("encoding fval response envelope")?;
        return wrap_owned_frame(&heap_env[..n], body);
    };
    if !body.is_empty() && body.len() <= pool.max_payload() && env_len + 4 <= DATA_HEADROOM {
        if let Some(mut pkt) = pool.alloc_data() {
            if pkt.append(body).is_ok()
                && pkt.prepend(&env_buf[..env_len]).is_ok()
                && pkt
                    .prepend(&((env_len + body.len()) as u32).to_le_bytes())
                    .is_ok()
            {
                return Ok(FrameBuf::Pooled(pkt));
            }
        }
    }
    wrap_owned_frame(&env_buf[..env_len], body)
}

/// Fill a `READ` response directly into a `LazyPool` data slot's tailroom, then prepend the
/// `frpc` envelope and 4-byte LE frame length in-place (zero heap allocation, zero copies).
pub fn encode_response_with_body_pooled<F>(
    pool: &MeshPool,
    method: u64,
    id: u64,
    result: &[u8],
    max_body: usize,
    fill: F,
) -> Result<FrameBuf>
where
    F: FnOnce(&mut [u8]) -> Result<usize>,
{
    let mut env_buf = [0u8; 128];
    let env_len = encode_numeric_response(CFS_COMPONENT, method, id, result, &mut env_buf)
        .context("encoding fval response envelope")?;
    ensure!(
        env_len + max_body <= MAX_FRAME,
        "frame exceeds MAX_FRAME ({} > {MAX_FRAME})",
        env_len + max_body
    );

    if max_body <= pool.max_payload() && env_len + 4 <= DATA_HEADROOM {
        if let Some(mut pkt) = pool.alloc_data() {
            let tail = pkt
                .tail_mut()
                .map_err(|e| anyhow::anyhow!("pool tail_mut failed: {e:?}"))?;
            let actual = fill(&mut tail[..max_body])?;
            pkt.commit_tail(actual)
                .map_err(|e| anyhow::anyhow!("pool commit_tail failed: {e:?}"))?;
            pkt.prepend(&env_buf[..env_len])
                .map_err(|e| anyhow::anyhow!("pool prepend env failed: {e:?}"))?;
            let total = (env_len + actual) as u32;
            pkt.prepend(&total.to_le_bytes())
                .map_err(|e| anyhow::anyhow!("pool prepend len failed: {e:?}"))?;
            return Ok(FrameBuf::Pooled(pkt));
        }
    }

    let mut out = vec![0u8; 4 + env_len + max_body];
    out[4..4 + env_len].copy_from_slice(&env_buf[..env_len]);
    let actual = fill(&mut out[4 + env_len..])?;
    let total = env_len + actual;
    out[0..4].copy_from_slice(&(total as u32).to_le_bytes());
    out.truncate(4 + total);
    Ok(FrameBuf::owned(out))
}

pub fn encode_error_pooled(
    pool: &MeshPool,
    method: u64,
    id: u64,
    msg: &str,
) -> Result<FrameBuf> {
    let max_msg = 1024;
    let truncated = if msg.len() > max_msg {
        let mut end = max_msg;
        while !msg.is_char_boundary(end) {
            end -= 1;
        }
        &msg[..end]
    } else {
        msg
    };
    let mut env_buf = [0u8; 1280];
    let n = encode_numeric_error(CFS_COMPONENT, method, id, truncated.as_bytes(), &mut env_buf)
        .context("encoding fval error envelope")?;
    if n <= CTRL_MAX_PAYLOAD {
        if let Some(mut pkt) = pool.alloc_ctrl() {
            if pkt.append(&env_buf[..n]).is_ok() && pkt.prepend(&(n as u32).to_le_bytes()).is_ok() {
                return Ok(FrameBuf::Pooled(pkt));
            }
        }
    }
    wrap_owned_frame(&env_buf[..n], &[])
}

/// Read one complete framed message directly into a `LazyPool` slot (falling back to heap `Vec`).
pub async fn read_frame_pooled<R: AsyncRead + Unpin>(
    reader: &mut R,
    pool: &MeshPool,
) -> Result<Option<DecodedFrame>> {
    let mut len_buf = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        let n = reader
            .read(&mut len_buf[filled..])
            .await
            .context("reading fval frame length")?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            bail!("unexpected EOF inside fval frame length");
        }
        filled += n;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    ensure!(len > 0 && len <= MAX_FRAME, "invalid fval frame length {len}");

    let raw = if let Some(mut pkt) = pool.alloc_rx(len) {
        let tail = pkt
            .tail_mut()
            .map_err(|e| anyhow::anyhow!("pool rx tail_mut failed: {e:?}"))?;
        reader
            .read_exact(&mut tail[..len])
            .await
            .context("reading fval frame payload")?;
        pkt.commit_tail(len)
            .map_err(|e| anyhow::anyhow!("pool rx commit_tail failed: {e:?}"))?;
        FrameBuf::Pooled(pkt)
    } else {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .await
            .context("reading fval frame payload")?;
        FrameBuf::owned(buf)
    };
    Ok(Some(DecodedFrame::from_buf(raw)?))
}

// ---------------------------------------------------------------------------
// Stack-encoded tagged fval field helpers
// ---------------------------------------------------------------------------

pub fn read_fields<'a, F>(raw: &'a [u8], mut f: F) -> Result<()>
where
    F: FnMut(u64, &mut Decoder<'a>) -> Result<()>,
{
    let mut dec = Decoder::new(raw);
    match dec.next()? {
        Token::BeginTagged | Token::BeginMap => {}
        _ => bail!("expected tagged/map container"),
    }
    loop {
        match dec.peek_byte() {
            None => bail!("truncated fval container"),
            Some(op::BREAK) => {
                dec.consume_break();
                break;
            }
            Some(_) => {}
        }
        let k = dec.u64()?;
        f(k, &mut dec)?;
    }
    Ok(())
}

pub fn read_utf8_ref<'a>(dec: &mut Decoder<'a>) -> Result<&'a str> {
    let b = dec.bytes()?;
    std::str::from_utf8(b).context("fval bytes field is not UTF-8")
}

pub fn read_utf8(dec: &mut Decoder<'_>) -> Result<String> {
    Ok(read_utf8_ref(dec)?.to_owned())
}

pub fn enc_version_into<'a>(msize: u32, ver: &str, out: &'a mut [u8]) -> Result<&'a [u8]> {
    let mut enc = Encoder::new(SliceSink::new(out));
    enc.tagged(|t| {
        t.field_u64(1, u64::from(msize))?;
        t.field_bytes(2, ver.as_bytes())?;
        Ok(())
    })?;
    let n = enc.len();
    Ok(&out[..n])
}

pub fn dec_version(raw: &[u8]) -> Result<(u32, String)> {
    let mut msize = None;
    let mut ver = None;
    read_fields(raw, |k, d| match k {
        1 => {
            msize = Some(d.u64()? as u32);
            Ok(())
        }
        2 => {
            ver = Some(read_utf8(d)?);
            Ok(())
        }
        _ => {
            d.skip()?;
            Ok(())
        }
    })?;
    Ok((
        msize.context("missing msize")?,
        ver.context("missing version")?,
    ))
}

pub fn enc_fid_into<'a>(fid: u32, out: &'a mut [u8]) -> Result<&'a [u8]> {
    let mut enc = Encoder::new(SliceSink::new(out));
    enc.tagged(|t| {
        t.field_u64(1, u64::from(fid))?;
        Ok(())
    })?;
    let n = enc.len();
    Ok(&out[..n])
}

pub fn dec_fid(raw: &[u8]) -> Result<u32> {
    let mut fid = None;
    read_fields(raw, |k, d| match k {
        1 => {
            fid = Some(d.u64()? as u32);
            Ok(())
        }
        _ => {
            d.skip()?;
            Ok(())
        }
    })?;
    fid.context("missing fid")
}

pub fn enc_walk_into<'a>(
    fid: u32,
    newfid: u32,
    names: &[&str],
    out: &'a mut [u8],
) -> Result<&'a [u8]> {
    let mut enc = Encoder::new(SliceSink::new(out));
    enc.tagged(|t| {
        t.field_u64(1, u64::from(fid))?;
        t.field_u64(2, u64::from(newfid))?;
        t.field(3, |e| {
            e.begin_list()?;
            for n in names {
                e.bytes(n.as_bytes())?;
            }
            e.end()
        })?;
        Ok(())
    })?;
    let n = enc.len();
    Ok(&out[..n])
}

pub fn enc_walk(fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<u8>> {
    let mut enc = Encoder::to_vec();
    enc.tagged(|t| {
        t.field_u64(1, u64::from(fid))?;
        t.field_u64(2, u64::from(newfid))?;
        t.field(3, |e| {
            e.begin_list()?;
            for n in names {
                e.bytes(n.as_bytes())?;
            }
            e.end()
        })?;
        Ok(())
    })?;
    Ok(enc.finish_vec())
}

pub fn dec_walk<'a>(raw: &'a [u8]) -> Result<(u32, u32, Vec<&'a str>)> {
    let mut fid = None;
    let mut newfid = None;
    let mut names = Vec::with_capacity(4);
    read_fields(raw, |k, d| match k {
        1 => {
            fid = Some(d.u64()? as u32);
            Ok(())
        }
        2 => {
            newfid = Some(d.u64()? as u32);
            Ok(())
        }
        3 => {
            match d.next()? {
                Token::BeginList => {}
                _ => bail!("expected walk list"),
            }
            loop {
                match d.peek_byte() {
                    None => bail!("truncated walk list"),
                    Some(op::BREAK) => {
                        d.consume_break();
                        break;
                    }
                    Some(_) => names.push(read_utf8_ref(d)?),
                }
            }
            Ok(())
        }
        _ => {
            d.skip()?;
            Ok(())
        }
    })?;
    Ok((
        fid.context("missing fid")?,
        newfid.context("missing newfid")?,
        names,
    ))
}

pub fn enc_kind_size_into<'a>(kind: u8, size: u64, out: &'a mut [u8]) -> Result<&'a [u8]> {
    let mut enc = Encoder::new(SliceSink::new(out));
    enc.tagged(|t| {
        t.field_u64(1, u64::from(kind))?;
        t.field_u64(2, size)?;
        Ok(())
    })?;
    let n = enc.len();
    Ok(&out[..n])
}

pub fn dec_kind_size(raw: &[u8]) -> Result<(u8, u64)> {
    let mut kind = None;
    let mut size = None;
    read_fields(raw, |k, d| match k {
        1 => {
            kind = Some(d.u64()? as u8);
            Ok(())
        }
        2 => {
            size = Some(d.u64()?);
            Ok(())
        }
        _ => {
            d.skip()?;
            Ok(())
        }
    })?;
    Ok((kind.context("missing kind")?, size.context("missing size")?))
}

pub fn enc_read_req_into<'a>(
    fid: u32,
    offset: u64,
    count: u32,
    out: &'a mut [u8],
) -> Result<&'a [u8]> {
    let mut enc = Encoder::new(SliceSink::new(out));
    enc.tagged(|t| {
        t.field_u64(1, u64::from(fid))?;
        t.field_u64(2, offset)?;
        t.field_u64(3, u64::from(count))?;
        Ok(())
    })?;
    let n = enc.len();
    Ok(&out[..n])
}

pub fn dec_read_req(raw: &[u8]) -> Result<(u32, u64, u32)> {
    let mut fid = None;
    let mut offset = None;
    let mut count = None;
    read_fields(raw, |k, d| match k {
        1 => {
            fid = Some(d.u64()? as u32);
            Ok(())
        }
        2 => {
            offset = Some(d.u64()?);
            Ok(())
        }
        3 => {
            count = Some(d.u64()? as u32);
            Ok(())
        }
        _ => {
            d.skip()?;
            Ok(())
        }
    })?;
    Ok((
        fid.context("missing fid")?,
        offset.context("missing offset")?,
        count.context("missing count")?,
    ))
}

pub fn enc_dirents(entries: &[DirEntry]) -> Result<Vec<u8>> {
    let mut enc = Encoder::to_vec();
    enc.begin_list()?;
    for e in entries {
        enc.tagged(|t| {
            t.field_u64(1, u64::from(e.kind))?;
            t.field_u64(2, e.offset)?;
            t.field_bytes(3, e.name.as_bytes())?;
            Ok(())
        })?;
    }
    enc.end()?;
    Ok(enc.finish_vec())
}

pub fn dec_dirents(raw: &[u8]) -> Result<Vec<DirEntry>> {
    let mut dec = Decoder::new(raw);
    match dec.next()? {
        Token::BeginList => {}
        _ => bail!("expected dirents list"),
    }
    let mut out = Vec::new();
    loop {
        match dec.peek_byte() {
            None => bail!("truncated dirents list"),
            Some(op::BREAK) => {
                dec.consume_break();
                break;
            }
            Some(_) => {}
        }
        let mut kind = None;
        let mut offset = None;
        let mut name = None;
        match dec.next()? {
            Token::BeginTagged | Token::BeginMap => {}
            _ => bail!("expected tagged dirent"),
        }
        loop {
            match dec.peek_byte() {
                None => bail!("truncated dirent"),
                Some(op::BREAK) => {
                    dec.consume_break();
                    break;
                }
                Some(_) => {}
            }
            match dec.u64()? {
                1 => kind = Some(dec.u64()? as u8),
                2 => offset = Some(dec.u64()?),
                3 => name = Some(read_utf8(&mut dec)?),
                _ => dec.skip()?,
            }
        }
        out.push(DirEntry {
            kind: kind.context("missing kind")?,
            offset: offset.context("missing offset")?,
            name: name.context("missing name")?,
        });
    }
    Ok(out)
}
