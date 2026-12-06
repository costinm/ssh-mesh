//! Compatibility API for fixed-buffer embedded consumers.
use super::{Decoder, Encoder};

/// Fluent fixed-buffer encoder with sticky failure.
pub struct Writer<'a> {
    encoder: Encoder<'a>,
    failed: bool,
}
impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            encoder: Encoder::new(buf),
            failed: false,
        }
    }
    fn apply(&mut self, f: impl FnOnce(&mut Encoder<'a>) -> Option<()>) -> &mut Self {
        if !self.failed && f(&mut self.encoder).is_none() {
            self.failed = true;
        }
        self
    }
    pub fn uint(&mut self, v: u64) -> &mut Self {
        self.apply(|e| e.uint(v))
    }
    pub fn int(&mut self, v: i64) -> &mut Self {
        self.apply(|e| e.int(v))
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.apply(|e| e.bytes(v))
    }
    pub fn text_raw(&mut self, v: &[u8]) -> &mut Self {
        self.apply(|e| e.text_value(v))
    }
    pub fn text(&mut self, v: &str) -> &mut Self {
        self.text_raw(v.as_bytes())
    }
    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.apply(|e| e.raw(v))
    }
    pub fn array(&mut self, n: usize) -> &mut Self {
        self.apply(|e| e.array(n as u64))
    }
    pub fn map(&mut self, n: usize) -> &mut Self {
        self.apply(|e| e.map(n as u64))
    }
    pub fn boolean(&mut self, v: bool) -> &mut Self {
        self.apply(|e| e.boolean(v))
    }
    pub fn null(&mut self) -> &mut Self {
        self.apply(|e| e.null())
    }
    pub fn finish(self) -> Option<&'a [u8]> {
        if self.failed {
            None
        } else {
            Some(self.encoder.finish())
        }
    }
}
/// One typed item; container heads do not consume their children.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item<'a> {
    Uint(u64),
    Neg(u64),
    Bytes(&'a [u8]),
    Text(&'a [u8]),
    Array(usize),
    Map(usize),
    Bool(bool),
    Null,
}
impl Item<'_> {
    pub fn as_int(&self) -> Option<i64> {
        match *self {
            Self::Uint(n) => i64::try_from(n).ok(),
            Self::Neg(n) => i64::try_from(n).ok().map(|n| -1 - n),
            _ => None,
        }
    }
    pub fn as_uint(&self) -> Option<u64> {
        if let Self::Uint(n) = *self {
            Some(n)
        } else {
            None
        }
    }
}
/// Copyable borrowing typed reader.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
}
impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
    pub fn rest(&self) -> &'a [u8] {
        self.data
    }
    pub fn next(&mut self) -> Option<Item<'a>> {
        let first = *self.data.first()?;
        let mut d = Decoder::new(self.data);
        let (major, n) = d.head()?;
        let item = match major {
            0 => Item::Uint(n),
            1 => Item::Neg(n),
            2 | 3 => {
                let b = d.take(usize::try_from(n).ok()?)?;
                if major == 2 {
                    Item::Bytes(b)
                } else {
                    Item::Text(b)
                }
            }
            4 | 5 => {
                let count = usize::try_from(n).ok()?;
                let required = if major == 5 {
                    count.checked_mul(2)?
                } else {
                    count
                };
                if required > self.data.len().checked_sub(d.position())? {
                    return None;
                }
                if major == 4 {
                    Item::Array(count)
                } else {
                    Item::Map(count)
                }
            }
            7 => match first {
                0xf4 => Item::Bool(false),
                0xf5 => Item::Bool(true),
                0xf6 => Item::Null,
                _ => return None,
            },
            _ => return None,
        };
        self.data = &self.data[d.position()..];
        Some(item)
    }
    /// Skip a complete extended CBOR item using the shared limits.
    pub fn skip(&mut self) -> bool {
        let mut d = Decoder::new(self.data);
        if d.skip().is_none() {
            return false;
        }
        self.data = &self.data[d.position()..];
        true
    }
}
/// Find an unsigned key in a definite map.
pub fn get(data: &[u8], key: u64) -> Result<Option<Reader<'_>>, ()> {
    let mut r = Reader::new(data);
    let Some(Item::Map(pairs)) = r.next() else {
        return Err(());
    };
    for _ in 0..pairs {
        let k = r.next().ok_or(())?;
        if matches!(k, Item::Array(_) | Item::Map(_)) {
            return Err(());
        }
        if k == Item::Uint(key) {
            return Ok(Some(r));
        }
        if !r.skip() {
            return Err(());
        }
    }
    Ok(None)
}
/// Find a signed integer value.
pub fn get_int(data: &[u8], key: u64) -> Result<Option<i64>, ()> {
    match get(data, key)? {
        None => Ok(None),
        Some(mut r) => r.next().and_then(|i| i.as_int()).map(Some).ok_or(()),
    }
}
/// Find a text value, without UTF-8 validation.
pub fn get_text(data: &[u8], key: u64) -> Result<Option<&[u8]>, ()> {
    match get(data, key)? {
        None => Ok(None),
        Some(mut r) => match r.next() {
            Some(Item::Text(t)) => Ok(Some(t)),
            _ => Err(()),
        },
    }
}

static EMPTY_MAP: [u8; 1] = [0xa0];

/// Decoded numeric-only device request envelope (`{1: component, 2: method, 3: id, 5: fields}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceEnvelope<'a> {
    pub component: i32,
    pub method: i32,
    pub id: Option<u64>,
    /// Borrowed map under field 5, or `{}` (`&[0xa0]`) when absent.
    pub fields: &'a [u8],
}

/// Result of attempting to decode a definite-length numeric request envelope prefix at the start of a stream buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevicePrefix<'a> {
    /// Complete root envelope decoded in one pass; `body_offset` is the first byte of the raw stream body.
    Complete {
        envelope: DeviceEnvelope<'a>,
        body_offset: usize,
    },
    /// Valid prefix so far, but more bytes are needed from the stream.
    Incomplete,
    /// Malformed CBOR, non-map root, non-numeric key/component/method, or exceeds `max_bytes`.
    Invalid,
}

fn step_head(data: &[u8], pos: &mut usize) -> Result<(u8, u64), Option<()>> {
    let b = *data.get(*pos).ok_or(None)?;
    *pos += 1;
    let (major, info) = (b >> 5, b & 31);
    if major == 7 {
        return match info {
            20..=23 => Ok((major, info as u64)),
            _ => Err(Some(())),
        };
    }
    if major == 6 || info >= 28 {
        return Err(Some(()));
    }
    if info < 24 {
        return Ok((major, info as u64));
    }
    let n = 1usize << (info - 24);
    let end = pos.checked_add(n).ok_or(Some(()))?;
    let s = data.get(*pos..end).ok_or(None)?;
    *pos = end;
    Ok((major, s.iter().fold(0u64, |a, &x| (a << 8) | x as u64)))
}

fn step_skip(data: &[u8], pos: &mut usize, max_bytes: usize) -> Result<(), Option<()>> {
    let mut pending = 1usize;
    while pending > 0 {
        let (major, arg) = step_head(data, pos)?;
        pending -= 1;
        match major {
            0 | 1 | 7 => {}
            2 | 3 => {
                let len = usize::try_from(arg).map_err(|_| Some(()))?;
                if len > max_bytes {
                    return Err(Some(()));
                }
                let end = pos.checked_add(len).ok_or(Some(()))?;
                if end > data.len() {
                    return Err(None);
                }
                *pos = end;
            }
            4 => {
                let n = usize::try_from(arg).map_err(|_| Some(()))?;
                if n > max_bytes.saturating_sub(pending) {
                    return Err(Some(()));
                }
                pending += n;
            }
            5 => {
                let n = usize::try_from(arg).map_err(|_| Some(()))?;
                if n > max_bytes.saturating_sub(pending) / 2 {
                    return Err(Some(()));
                }
                pending += 2 * n;
            }
            _ => return Err(Some(())),
        }
        if *pos > max_bytes {
            return Err(Some(()));
        }
    }
    Ok(())
}

/// Decode a definite-length numeric request envelope prefix (`{1: component, 2: method, 3: id, 5: fields}`)
/// at the start of `data` in a single pass, up to `max_bytes` (e.g. `512`).
///
/// Replaces multi-pass `Reader::skip` + `get_int` loops: `body_offset` is the exact byte index
/// where the root envelope map ends and the raw stream body begins.
pub fn decode_envelope_prefix(data: &[u8], max_bytes: usize) -> DevicePrefix<'_> {
    let mut pos = 0usize;
    let res = (|| -> Result<DeviceEnvelope<'_>, Option<()>> {
        let (major, pairs_u64) = step_head(data, &mut pos)?;
        if major != 5 {
            return Err(Some(()));
        }
        let pairs = usize::try_from(pairs_u64).map_err(|_| Some(()))?;
        if pairs > max_bytes / 2 {
            return Err(Some(()));
        }
        let mut component: Option<i32> = None;
        let mut method: Option<i32> = None;
        let mut id: Option<u64> = None;
        let mut fields: &'_ [u8] = &EMPTY_MAP;
        for _ in 0..pairs {
            let (km, key) = step_head(data, &mut pos)?;
            if km == 4 || km == 5 {
                return Err(Some(()));
            }
            if km != 0 {
                step_skip(data, &mut pos, max_bytes)?;
                continue;
            }
            match key {
                1 => {
                    let (vm, v) = step_head(data, &mut pos)?;
                    if vm != 0 || v == 0 || v > i32::MAX as u64 {
                        return Err(Some(()));
                    }
                    component = Some(v as i32);
                }
                2 => {
                    let (vm, v) = step_head(data, &mut pos)?;
                    if vm != 0 || v == 0 || v > i32::MAX as u64 {
                        return Err(Some(()));
                    }
                    method = Some(v as i32);
                }
                3 => {
                    let (vm, v) = step_head(data, &mut pos)?;
                    if vm != 0 || v > i64::MAX as u64 {
                        return Err(Some(()));
                    }
                    id = Some(v);
                }
                5 => {
                    let start = pos;
                    let (fm, _) = step_head(data, &mut pos)?;
                    if fm != 5 {
                        return Err(Some(()));
                    }
                    pos = start;
                    step_skip(data, &mut pos, max_bytes)?;
                    fields = &data[start..pos];
                }
                6 | 7 => {
                    // Response/error envelopes are not request envelopes.
                    return Err(Some(()));
                }
                _ => {
                    step_skip(data, &mut pos, max_bytes)?;
                }
            }
            if pos > max_bytes {
                return Err(Some(()));
            }
        }
        let (Some(component), Some(method)) = (component, method) else {
            return Err(Some(()));
        };
        Ok(DeviceEnvelope {
            component,
            method,
            id,
            fields,
        })
    })();
    match res {
        Ok(envelope) if pos <= max_bytes => DevicePrefix::Complete {
            envelope,
            body_offset: pos,
        },
        Ok(_) => DevicePrefix::Invalid,
        Err(None) if data.len() < max_bytes => DevicePrefix::Incomplete,
        Err(None | Some(())) => DevicePrefix::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::DEFAULT_MAX_DEPTH;
    #[cfg(feature = "alloc")]
    use crate::cbor::encode;
    #[test]
    fn boundaries_and_facade() {
        for n in [255, 256, 65535, 65536, u64::MAX] {
            let mut buf = [0; 16];
            let mut w = Writer::new(&mut buf);
            w.uint(n);
            let bytes = w.finish().unwrap();
            #[cfg(feature = "alloc")]
            {
                let mut v = alloc::vec::Vec::new();
                encode::uint(n, &mut v);
                assert_eq!(bytes, &v);
            }
            assert_eq!(Reader::new(bytes).next(), Some(Item::Uint(n)));
        }
        let mut buf = [0; 64];
        let mut w = Writer::new(&mut buf);
        w.map(2).uint(1).int(i64::MIN).uint(2).bytes(&[0xf7]);
        let data = w.finish().unwrap();
        assert_eq!(get_int(data, 1), Ok(Some(i64::MIN)));
        assert_eq!(
            get(data, 2).unwrap().unwrap().next(),
            Some(Item::Bytes(&[0xf7]))
        );
        assert_eq!(
            Decoder::new(&[0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).int(),
            Some(i64::MIN)
        );
        let mut small = [0; 1];
        let mut w = Writer::new(&mut small);
        w.text("long").uint(1);
        assert!(w.finish().is_none());
    }
    #[test]
    fn decode_envelope_prefix_single_pass_and_partial_stream() {
        let mut buf = [0u8; 48];
        let mut w = Writer::new(&mut buf);
        w.map(4)
            .uint(1)
            .uint(44)
            .uint(2)
            .uint(4)
            .uint(3)
            .uint(19)
            .uint(5)
            .map(1)
            .uint(2)
            .uint(1024);
        let h_len = w.finish().unwrap().len();
        buf[h_len..h_len + 4].copy_from_slice(b"body");
        let wire = &buf[..h_len + 4];

        for prefix in 0..h_len {
            assert_eq!(
                decode_envelope_prefix(&wire[..prefix], 512),
                DevicePrefix::Incomplete,
                "prefix {prefix}"
            );
        }
        match decode_envelope_prefix(wire, 512) {
            DevicePrefix::Complete {
                envelope,
                body_offset,
            } => {
                assert_eq!(body_offset, h_len);
                assert_eq!(envelope.component, 44);
                assert_eq!(envelope.method, 4);
                assert_eq!(envelope.id, Some(19));
                assert_eq!(get_int(envelope.fields, 2), Ok(Some(1024)));
                assert_eq!(&wire[body_offset..], b"body");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    #[test]
    fn bounded_extended_skip() {
        for bad in [
            &[0xff][..],
            &[0x1f],
            &[0x9b, 255, 255, 255, 255, 255, 255, 255, 255, 0xff],
            &[0xa1, 1],
            &[0x42, 1],
            &[0x5f, 0x61, 0, 0xff],
            &[0xbf, 1, 0xff],
            &[0xf8, 24],
        ] {
            assert!(Decoder::new(bad).skip().is_none(), "{bad:?}");
            let mut out = [0; 32];
            assert!(Encoder::new(&mut out).encoded_value(bad).is_none());
        }
        for good in [
            &[0xf7][..],
            &[0xf9, 0, 0],
            &[0xc1, 0],
            &[0x9f, 1, 0xff],
            &[0x5f, 0x41, 0xf7, 0xff],
            &[0xbf, 1, 2, 0xff],
        ] {
            let mut d = Decoder::new(good);
            assert!(d.skip().is_some(), "{good:?}");
            assert!(d.is_finished());
        }
        assert_eq!(Reader::new(&[0xf7]).next(), None);
        assert_eq!(Reader::new(&[0xf6]).next(), Some(Item::Null));
        let mut nested = alloc::vec![0x81; DEFAULT_MAX_DEPTH + 1];
        nested.push(0);
        assert!(Decoder::new(&nested).skip().is_none());
        assert!(
            Decoder::new(&[0x82, 1, 2])
                .skip_with_limits(64, 2)
                .is_none()
        );
    }
}
