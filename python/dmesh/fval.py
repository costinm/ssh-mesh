"""Zero-dependency pure-Python FVal2 (compact wire) and FVal4 (aligned flat) codec.

Implements Parts 1 and 2 of the Framed Values (``fval``) specification:

- **Part 1 (`fval2`)**: Compact little-endian self-delimiting wire framing
  used on reliable streams (UDS stream, TCP, QUIC-mux).
- **Part 2 (`fval4`)**: 4-byte-aligned (8-byte for 8-byte-multiple payloads)
  inline-directory flat buffer used on ``AF_UNIX`` ``SOCK_SEQPACKET`` sockets.

All primitives and containers preserve a lossless 2-way bijection:
- ``None`` <-> ``NONE``
- ``bool`` <-> ``FALSE`` / ``TRUE``
- ``int`` <-> ``uint`` (``0..2**64-1``) / ``negint`` (``-2**63..-1``)
- ``F32`` / ``float`` <-> ``F32`` / ``F64``
- ``bytes`` (and UTF-8 ``str`` on encode) <-> raw byte slice
- ``FValVec`` <-> ``VEC`` (fixed-stride packed bytes)
- ``list`` / ``tuple`` <-> ``LIST``
- ``set`` / ``frozenset`` <-> ``SET``
- ``dict`` <-> ``MAP``
- ``Tagged`` <-> ``TAGGED`` (integer field tags ``1..2**29-1``)
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

# ---------------------------------------------------------------------------
# Shared constants
# ---------------------------------------------------------------------------

MAX_TAG = (1 << 29) - 1
DEFAULT_MAX_DEPTH = 64
DEFAULT_MAX_NODES = 65536
MAX_UINT64 = (1 << 64) - 1
MIN_INT64 = -(1 << 63)

CANONICAL_F32_NAN = 0x7FC0_0000
CANONICAL_F64_NAN = 0x7FF8_0000_0000_0000

# Part 1 (fval2) opcodes
OP_UINT_1 = 0xE0
OP_UINT_2 = 0xE1
OP_UINT_4 = 0xE2
OP_UINT_8 = 0xE3
OP_NEG_1 = 0xE4
OP_NEG_2 = 0xE5
OP_NEG_4 = 0xE6
OP_NEG_8 = 0xE7
OP_BYTES_1 = 0xE8
OP_BYTES_2 = 0xE9
OP_BYTES_4 = 0xEA
OP_BYTES_CHUNKED = 0xEB
OP_NONE = 0xF0
OP_LIST = 0xF1
OP_SET = 0xF2
OP_MAP = 0xF3
OP_TAGGED = 0xF4
OP_VEC = 0xF5
OP_F32 = 0xF7
OP_F64 = 0xF8
OP_FALSE = 0xF9
OP_TRUE = 0xFA
OP_EOM = 0xFE
OP_BREAK = 0xFF

# Part 2 (fval4) constants
CKIND_LIST = 0
CKIND_SET = 1
CKIND_MAP = 2
CKIND_TAGGED = 3

EXT_INLINE_B0 = 0x0
EXT_INLINE_B1 = 0x1
EXT_INLINE_B2 = 0x2
EXT_INLINE_B3 = 0x3
EXT_VEC = 0x5
EXT_WIDE = 0x6
EXT_NEG_SLICE = 0x8
EXT_UINT_SLICE = 0x9
EXT_FLOAT_SLICE = 0xA
EXT_NONE = 0xB
EXT_FALSE = 0xC
EXT_TRUE = 0xD

WIDE_SLICE = 0
WIDE_LIST = 1
WIDE_SET = 2
WIDE_MAP = 3
WIDE_TAGGED = 4
WIDE_UINT_SLICE = 5
WIDE_NEG_SLICE = 6
WIDE_FLOAT_SLICE = 7
WIDE_VEC = 8

SLOT_NONE = 0xDB00_0000
SLOT_FALSE = 0xDC00_0000
SLOT_TRUE = 0xDD00_0000
SLOT_EMPTY_BYTES = 0xD000_0000

ROOT_FLAG_SORTED = 1 << 23
ROOT_FLAG_INDEXED = 1 << 22
ROOT_SLOT_AT_PREV = 0xDF00_0000
ROOT_CONTAINER_RESERVED_MASK = 0x0370_0000
ROOT_PREV_RESERVED_MASK = 0x007F_FFFF
ROOT_INDEXED_RESERVED_MASK = 0x003F_FFFF
MAX_ROOT_DIR_COUNT = 0x000F_FFFF

MAX_REL_WORDS = 0x3FFF
MAX_WIDE_REL_WORDS = 0x00FF_FFFF
MAX_SLICE_LEN = 0xFFFC
MAX_DIR_COUNT = 0x0FFF


class NeedMoreError(ValueError):
    """Raised when a Part 1 (fval2) buffer is truncated and needs more bytes."""


class Tagged(dict):
    """A ``TAGGED`` struct mapping positive integer tags (``1..2**29-1``) to values.

    Subclasses ``dict`` so callers can index and inspect it naturally while
    preserving the ``TAGGED`` vs ``MAP`` distinction on the wire.
    """

    def __repr__(self) -> str:
        return f"Tagged({super().__repr__()})"


class F32(float):
    """Explicit 32-bit IEEE-754 float marker (plain ``float`` encodes as ``F64``)."""

    def __repr__(self) -> str:
        return f"F32({float(self)!r})"


@dataclass(frozen=True)
class FValVec:
    """Fixed-order packed array (``VEC``: ``stride > 0``, ``len(data) == stride * count``)."""

    stride: int
    count: int
    data: bytes

    def __post_init__(self) -> None:
        if not (1 <= self.stride <= 0xFFFF_FFFF):
            raise ValueError(f"VEC stride out of range: {self.stride}")
        if not (0 <= self.count <= 0xFFFF_FFFF):
            raise ValueError(f"VEC count out of range: {self.count}")
        if not isinstance(self.data, (bytes, bytearray, memoryview)):
            raise TypeError("VEC data must be bytes-like")
        raw = bytes(self.data)
        if len(raw) != self.stride * self.count:
            raise ValueError(
                f"VEC data length {len(raw)} does not match stride*count ({self.stride * self.count})"
            )
        object.__setattr__(self, "data", raw)


def _normalize_key(key: Any) -> int | bytes | bool:
    """Validate and normalize a MAP/SET key (``int``, ``bytes``/``str``, or ``bool``)."""
    if isinstance(key, bool):
        return key
    if isinstance(key, int):
        if key < MIN_INT64 or key > MAX_UINT64:
            raise ValueError(f"integer key out of fval range: {key}")
        return key
    if isinstance(key, str):
        return key.encode("utf-8")
    if isinstance(key, (bytes, bytearray, memoryview)):
        return bytes(key)
    raise ValueError(f"invalid fval MAP/SET key type: {type(key)!r}")


def _key_order(key: int | bytes | bool) -> tuple[int, Any]:
    """Canonical fval key ordering: ``Neg < Uint < Bytes < Bool``."""
    if isinstance(key, bool):
        return (3, 1 if key else 0)
    if isinstance(key, int):
        if key < 0:
            return (0, key)
        return (1, key)
    if isinstance(key, bytes):
        return (2, key)
    raise ValueError(f"invalid fval key type: {type(key)!r}")


def _validate_tag(tag: Any) -> int:
    if isinstance(tag, bool) or not isinstance(tag, int):
        raise ValueError(f"TAGGED key must be an integer tag, got {type(tag)!r}")
    if not (1 <= tag <= MAX_TAG):
        raise ValueError(f"TAGGED tag out of range 1..{MAX_TAG}: {tag}")
    return tag


# ---------------------------------------------------------------------------
# Part 1: FVal2 compact wire codec
# ---------------------------------------------------------------------------


def _wire_write_uint(out: bytearray, value: int) -> None:
    if value < 0 or value > MAX_UINT64:
        raise ValueError(f"uint out of range: {value}")
    if value <= 0x7F:
        out.append(value)
    elif value <= 0xFF:
        out.append(OP_UINT_1)
        out.append(value)
    elif value <= 0xFFFF:
        out.append(OP_UINT_2)
        out.extend(struct.pack("<H", value))
    elif value <= 0xFFFF_FFFF:
        out.append(OP_UINT_4)
        out.extend(struct.pack("<I", value))
    else:
        out.append(OP_UINT_8)
        out.extend(struct.pack("<Q", value))


def _wire_write_neg(out: bytearray, value: int) -> None:
    if value >= 0 or value < MIN_INT64:
        raise ValueError(f"negint out of range: {value}")
    arg = -1 - value
    if arg <= 0x0F:
        out.append(0xD0 | arg)
    elif arg <= 0xFF:
        out.append(OP_NEG_1)
        out.append(arg)
    elif arg <= 0xFFFF:
        out.append(OP_NEG_2)
        out.extend(struct.pack("<H", arg))
    elif arg <= 0xFFFF_FFFF:
        out.append(OP_NEG_4)
        out.extend(struct.pack("<I", arg))
    else:
        out.append(OP_NEG_8)
        out.extend(struct.pack("<Q", arg))


def _wire_write_bytes(out: bytearray, raw: bytes) -> None:
    n = len(raw)
    if n <= 79:
        out.append(0x80 | n)
    elif n <= 0xFF:
        out.append(OP_BYTES_1)
        out.append(n)
    elif n <= 0xFFFF:
        out.append(OP_BYTES_2)
        out.extend(struct.pack("<H", n))
    elif n <= 0xFFFF_FFFF:
        out.append(OP_BYTES_4)
        out.extend(struct.pack("<I", n))
    else:
        raise ValueError(f"bytes length exceeds u32: {n}")
    out.extend(raw)


def _wire_encode_value(
    out: bytearray,
    value: Any,
    *,
    sorted_keys: bool,
    depth: int,
    max_depth: int,
) -> None:
    if depth > max_depth:
        raise ValueError(f"fval nesting exceeds {max_depth} levels")

    if value is None:
        out.append(OP_NONE)
    elif isinstance(value, bool):
        out.append(OP_TRUE if value else OP_FALSE)
    elif isinstance(value, int):
        if value >= 0:
            _wire_write_uint(out, value)
        else:
            _wire_write_neg(out, value)
    elif isinstance(value, F32):
        out.append(OP_F32)
        if math.isnan(value):
            out.extend(struct.pack("<I", CANONICAL_F32_NAN))
        else:
            out.extend(struct.pack("<f", float(value)))
    elif isinstance(value, float):
        out.append(OP_F64)
        if math.isnan(value):
            out.extend(struct.pack("<Q", CANONICAL_F64_NAN))
        else:
            out.extend(struct.pack("<d", value))
    elif isinstance(value, str):
        _wire_write_bytes(out, value.encode("utf-8"))
    elif isinstance(value, (bytes, bytearray, memoryview)):
        _wire_write_bytes(out, bytes(value))
    elif isinstance(value, FValVec):
        out.append(OP_VEC)
        _wire_write_uint(out, value.stride)
        _wire_write_uint(out, value.count)
        out.extend(value.data)
    elif isinstance(value, (list, tuple)):
        out.append(OP_LIST)
        for item in value:
            _wire_encode_value(
                out, item, sorted_keys=sorted_keys, depth=depth + 1, max_depth=max_depth
            )
        out.append(OP_BREAK)
    elif isinstance(value, (set, frozenset)):
        out.append(OP_SET)
        keys = [_normalize_key(item) for item in value]
        if sorted_keys:
            keys.sort(key=_key_order)
            for i in range(1, len(keys)):
                if _key_order(keys[i - 1]) == _key_order(keys[i]):
                    raise ValueError(f"duplicate SET key: {keys[i]!r}")
        for item in keys:
            _wire_encode_value(
                out, item, sorted_keys=sorted_keys, depth=depth + 1, max_depth=max_depth
            )
        out.append(OP_BREAK)
    elif isinstance(value, Tagged):
        out.append(OP_TAGGED)
        pairs = [(_validate_tag(k), v) for k, v in value.items()]
        if sorted_keys:
            pairs.sort(key=lambda kv: kv[0])
            for i in range(1, len(pairs)):
                if pairs[i - 1][0] == pairs[i][0]:
                    raise ValueError(f"duplicate TAGGED tag: {pairs[i][0]}")
        for tag, child in pairs:
            _wire_write_uint(out, tag)
            _wire_encode_value(
                out, child, sorted_keys=sorted_keys, depth=depth + 1, max_depth=max_depth
            )
        out.append(OP_BREAK)
    elif isinstance(value, Mapping):
        out.append(OP_MAP)
        pairs = [(_normalize_key(k), v) for k, v in value.items()]
        if sorted_keys:
            pairs.sort(key=lambda kv: _key_order(kv[0]))
            for i in range(1, len(pairs)):
                if _key_order(pairs[i - 1][0]) == _key_order(pairs[i][0]):
                    raise ValueError(f"duplicate MAP key: {pairs[i][0]!r}")
        for k, child in pairs:
            _wire_encode_value(
                out, k, sorted_keys=sorted_keys, depth=depth + 1, max_depth=max_depth
            )
            _wire_encode_value(
                out, child, sorted_keys=sorted_keys, depth=depth + 1, max_depth=max_depth
            )
        out.append(OP_BREAK)
    else:
        raise TypeError(f"unsupported fval value type: {type(value)!r}")


def encode_wire(
    value: Any,
    *,
    sorted_keys: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> bytes:
    """Encode a Python value into Part 1 (``fval2``) compact wire bytes."""
    out = bytearray()
    _wire_encode_value(out, value, sorted_keys=sorted_keys, depth=0, max_depth=max_depth)
    return bytes(out)


class _WireDecoder:
    __slots__ = ("data", "pos", "canonical", "allow_eom", "max_depth", "eom_seen")

    def __init__(self, data: bytes | bytearray | memoryview, *, canonical: bool, allow_eom: bool, max_depth: int):
        self.data = memoryview(data)
        self.pos = 0
        self.canonical = canonical
        self.allow_eom = allow_eom and not canonical
        self.max_depth = max_depth
        self.eom_seen = False

    def _read_byte(self) -> int:
        if self.pos >= len(self.data):
            raise NeedMoreError("unexpected end of fval wire data")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def _read_exact(self, n: int) -> bytes:
        end = self.pos + n
        if end > len(self.data):
            raise NeedMoreError("truncated fval wire payload")
        chunk = bytes(self.data[self.pos:end])
        self.pos = end
        return chunk

    def _read_uint(self) -> int:
        b = self._read_byte()
        if b < 0x80:
            return b
        if b == OP_UINT_1:
            v = self._read_byte()
            if v < 128:
                raise ValueError(f"non-minimal UINT_1: {v}")
            return v
        if b == OP_UINT_2:
            v = struct.unpack("<H", self._read_exact(2))[0]
            if v <= 0xFF:
                raise ValueError(f"non-minimal UINT_2: {v}")
            return v
        if b == OP_UINT_4:
            v = struct.unpack("<I", self._read_exact(4))[0]
            if v <= 0xFFFF:
                raise ValueError(f"non-minimal UINT_4: {v}")
            return v
        if b == OP_UINT_8:
            v = struct.unpack("<Q", self._read_exact(8))[0]
            if v <= 0xFFFF_FFFF:
                raise ValueError(f"non-minimal UINT_8: {v}")
            return v
        raise ValueError(f"expected fval uint, got opcode 0x{b:02x}")

    def _read_definite_bytes_after(self, b: int) -> bytes:
        if 0x80 <= b <= 0xCF:
            length = b & 0x7F
        elif b == OP_BYTES_1:
            length = self._read_byte()
            if length < 80:
                raise ValueError(f"non-minimal BYTES_1 length: {length}")
        elif b == OP_BYTES_2:
            length = struct.unpack("<H", self._read_exact(2))[0]
            if length <= 0xFF:
                raise ValueError(f"non-minimal BYTES_2 length: {length}")
        elif b == OP_BYTES_4:
            length = struct.unpack("<I", self._read_exact(4))[0]
            if length <= 0xFFFF:
                raise ValueError(f"non-minimal BYTES_4 length: {length}")
        else:
            raise ValueError(f"expected definite bytes opcode, got 0x{b:02x}")
        return self._read_exact(length)

    def decode_value(self, depth: int = 0) -> Any:
        if depth > self.max_depth:
            raise ValueError(f"fval wire nesting exceeds {self.max_depth} levels")

        b = self._read_byte()
        if b < 0x80:
            return b
        if b <= 0xCF:
            return self._read_exact(b & 0x7F)
        if b <= 0xDF:
            return -1 - (b & 0x0F)
        if b == OP_UINT_1:
            v = self._read_byte()
            if v < 128:
                raise ValueError(f"non-minimal UINT_1: {v}")
            return v
        if b == OP_UINT_2:
            v = struct.unpack("<H", self._read_exact(2))[0]
            if v <= 0xFF:
                raise ValueError(f"non-minimal UINT_2: {v}")
            return v
        if b == OP_UINT_4:
            v = struct.unpack("<I", self._read_exact(4))[0]
            if v <= 0xFFFF:
                raise ValueError(f"non-minimal UINT_4: {v}")
            return v
        if b == OP_UINT_8:
            v = struct.unpack("<Q", self._read_exact(8))[0]
            if v <= 0xFFFF_FFFF:
                raise ValueError(f"non-minimal UINT_8: {v}")
            return v
        if b == OP_NEG_1:
            arg = self._read_byte()
            if arg < 16:
                raise ValueError(f"non-minimal NEG_1 arg: {arg}")
            return -1 - arg
        if b == OP_NEG_2:
            arg = struct.unpack("<H", self._read_exact(2))[0]
            if arg <= 0xFF:
                raise ValueError(f"non-minimal NEG_2 arg: {arg}")
            return -1 - arg
        if b == OP_NEG_4:
            arg = struct.unpack("<I", self._read_exact(4))[0]
            if arg <= 0xFFFF:
                raise ValueError(f"non-minimal NEG_4 arg: {arg}")
            return -1 - arg
        if b == OP_NEG_8:
            arg = struct.unpack("<Q", self._read_exact(8))[0]
            if arg <= 0xFFFF_FFFF:
                raise ValueError(f"non-minimal NEG_8 arg: {arg}")
            if arg >= (1 << 63):
                raise ValueError("negint arg >= 2**63")
            return -1 - arg
        if b in (OP_BYTES_1, OP_BYTES_2, OP_BYTES_4):
            return self._read_definite_bytes_after(b)
        if b == OP_BYTES_CHUNKED:
            if self.canonical:
                raise ValueError("chunked bytes (0xEB) forbidden in distinguished form")
            parts = bytearray()
            while True:
                cb = self._read_byte()
                if cb == OP_BREAK:
                    return bytes(parts)
                if cb == OP_BYTES_CHUNKED:
                    raise ValueError("nested chunked bytes (0xEB)")
                if (0x80 <= cb <= 0xCF) or cb in (OP_BYTES_1, OP_BYTES_2, OP_BYTES_4):
                    parts.extend(self._read_definite_bytes_after(cb))
                else:
                    raise ValueError(f"non-bytes chunk 0x{cb:02x} inside 0xEB")
        if b == OP_NONE:
            return None
        if b == OP_FALSE:
            return False
        if b == OP_TRUE:
            return True
        if b == OP_F32:
            raw = self._read_exact(4)
            bits = struct.unpack("<I", raw)[0]
            val = struct.unpack("<f", raw)[0]
            if self.canonical and math.isnan(val) and bits != CANONICAL_F32_NAN:
                raise ValueError("non-canonical F32 NaN")
            return F32(val)
        if b == OP_F64:
            raw = self._read_exact(8)
            bits = struct.unpack("<Q", raw)[0]
            val = struct.unpack("<d", raw)[0]
            if self.canonical and math.isnan(val) and bits != CANONICAL_F64_NAN:
                raise ValueError("non-canonical F64 NaN")
            return val
        if b == OP_VEC:
            stride = self._read_uint()
            count = self._read_uint()
            if stride == 0 or stride > 0xFFFF_FFFF or count > 0xFFFF_FFFF:
                raise ValueError(f"invalid VEC stride={stride} count={count}")
            total = stride * count
            if total > 0xFFFF_FFFF:
                raise ValueError("VEC byte length overflow")
            raw = self._read_exact(total)
            return FValVec(stride=stride, count=count, data=raw)
        if b == OP_LIST:
            items: list[Any] = []
            while True:
                if self.eom_seen:
                    return items
                if self.pos >= len(self.data):
                    raise NeedMoreError("unterminated LIST")
                nxt = self.data[self.pos]
                if nxt == OP_BREAK:
                    self.pos += 1
                    return items
                if nxt == OP_EOM:
                    if not self.allow_eom:
                        raise ValueError("EOM (0xFE) not allowed")
                    self.pos += 1
                    self.eom_seen = True
                    return items
                items.append(self.decode_value(depth + 1))
        if b == OP_SET:
            items_set: set[Any] = set()
            prev_order: tuple[int, Any] | None = None
            while True:
                if self.eom_seen:
                    return items_set
                if self.pos >= len(self.data):
                    raise NeedMoreError("unterminated SET")
                nxt = self.data[self.pos]
                if nxt == OP_BREAK:
                    self.pos += 1
                    return items_set
                if nxt == OP_EOM:
                    if not self.allow_eom:
                        raise ValueError("EOM (0xFE) not allowed")
                    self.pos += 1
                    self.eom_seen = True
                    return items_set
                key = self._decode_key(depth + 1)
                order = _key_order(key)
                if self.canonical and prev_order is not None and not (prev_order < order):
                    raise ValueError("unsorted or duplicate SET key")
                prev_order = order
                items_set.add(key)
        if b == OP_MAP:
            mapping: dict[Any, Any] = {}
            prev_order = None
            while True:
                if self.eom_seen:
                    return mapping
                if self.pos >= len(self.data):
                    raise NeedMoreError("unterminated MAP")
                nxt = self.data[self.pos]
                if nxt == OP_BREAK:
                    self.pos += 1
                    return mapping
                if nxt == OP_EOM:
                    if not self.allow_eom:
                        raise ValueError("EOM (0xFE) not allowed")
                    self.pos += 1
                    self.eom_seen = True
                    return mapping
                key = self._decode_key(depth + 1)
                order = _key_order(key)
                if self.canonical and prev_order is not None and not (prev_order < order):
                    raise ValueError("unsorted or duplicate MAP key")
                prev_order = order
                if self.pos >= len(self.data):
                    raise NeedMoreError("MAP key missing value")
                if self.data[self.pos] in (OP_BREAK, OP_EOM):
                    raise ValueError("odd MAP key without value")
                mapping[key] = self.decode_value(depth + 1)
        if b == OP_TAGGED:
            tagged = Tagged()
            prev_tag = 0
            while True:
                if self.eom_seen:
                    return tagged
                if self.pos >= len(self.data):
                    raise NeedMoreError("unterminated TAGGED")
                nxt = self.data[self.pos]
                if nxt == OP_BREAK:
                    self.pos += 1
                    return tagged
                if nxt == OP_EOM:
                    if not self.allow_eom:
                        raise ValueError("EOM (0xFE) not allowed")
                    self.pos += 1
                    self.eom_seen = True
                    return tagged
                tag = self._read_uint()
                if tag == 0 or tag > MAX_TAG:
                    raise ValueError(f"invalid TAGGED tag: {tag}")
                if self.canonical and tag <= prev_tag:
                    raise ValueError(f"unsorted or duplicate TAGGED tag: {tag}")
                prev_tag = tag
                if self.pos >= len(self.data):
                    raise NeedMoreError("TAGGED key missing value")
                if self.data[self.pos] in (OP_BREAK, OP_EOM):
                    raise ValueError("odd TAGGED key without value")
                tagged[tag] = self.decode_value(depth + 1)
        raise ValueError(f"invalid or reserved fval wire opcode 0x{b:02x}")

    def _decode_key(self, depth: int) -> int | bytes | bool:
        if self.pos >= len(self.data):
            raise NeedMoreError("unexpected end of fval wire key")
        b = self.data[self.pos]
        if (
            b < 0x80
            or (0x80 <= b <= 0xDF)
            or (OP_UINT_1 <= b <= OP_BYTES_CHUNKED)
            or b in (OP_FALSE, OP_TRUE)
        ):
            return self.decode_value(depth)
        raise ValueError(f"invalid MAP/SET key opcode 0x{b:02x}")


def decode_wire_prefix(
    data: bytes | bytearray | memoryview,
    *,
    canonical: bool = False,
    allow_eom: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> tuple[Any, int]:
    """Decode one self-delimiting Part 1 (``fval2``) value from ``data``.

    Returns ``(value, bytes_consumed)``. Raises :class:`NeedMoreError` if
    ``data`` is truncated, or ``ValueError`` on invalid framing.
    """
    dec = _WireDecoder(data, canonical=canonical, allow_eom=allow_eom, max_depth=max_depth)
    value = dec.decode_value(0)
    if dec.eom_seen and dec.pos != len(dec.data):
        raise ValueError("trailing bytes after EOM (0xFE)")
    return value, dec.pos


def probe_wire_end(
    data: bytes | bytearray | memoryview,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> int | None:
    """Return byte offset after the first complete Part 1 value, or ``None`` if incomplete.

    Raises ``ValueError`` on invalid wire framing.
    """
    try:
        _, end = decode_wire_prefix(data, max_depth=max_depth)
        return end
    except NeedMoreError:
        return None


def decode_wire(
    data: bytes | bytearray | memoryview,
    *,
    canonical: bool = False,
    allow_eom: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> Any:
    """Decode exactly one Part 1 (``fval2``) value, rejecting trailing bytes."""
    value, end = decode_wire_prefix(
        data, canonical=canonical, allow_eom=allow_eom, max_depth=max_depth
    )
    if end != len(data):
        raise ValueError(f"trailing fval wire data ({len(data) - end} bytes)")
    return value


# ---------------------------------------------------------------------------
# Part 2: FVal4 aligned flat buffer codec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _StagedInline:
    word: int


@dataclass(frozen=True)
class _StagedSlice:
    target_word: int
    length: int


@dataclass(frozen=True)
class _StagedUintSlice:
    target_word: int
    length: int


@dataclass(frozen=True)
class _StagedNegSlice:
    target_word: int
    length: int


@dataclass(frozen=True)
class _StagedFloatSlice:
    target_word: int
    length: int


@dataclass(frozen=True)
class _StagedDir:
    ckind: int
    dir_word: int
    count: int


@dataclass(frozen=True)
class _StagedExtDesc:
    op: int
    sub_flags: int
    desc_word: int


_StagedSlot = (
    _StagedInline
    | _StagedSlice
    | _StagedUintSlice
    | _StagedNegSlice
    | _StagedFloatSlice
    | _StagedDir
    | _StagedExtDesc
)


def _needs_wide(entry: _StagedSlot, est_slot_word: int) -> bool:
    if isinstance(entry, _StagedInline):
        return False
    if isinstance(entry, _StagedSlice):
        return entry.length > MAX_SLICE_LEN or max(0, est_slot_word - entry.target_word) > MAX_REL_WORDS
    if isinstance(entry, (_StagedUintSlice, _StagedNegSlice, _StagedFloatSlice)):
        return max(0, est_slot_word - entry.target_word) > MAX_REL_WORDS
    if isinstance(entry, _StagedDir):
        return entry.count > MAX_DIR_COUNT or (
            entry.count > 0 and max(0, est_slot_word - entry.dir_word) > MAX_REL_WORDS
        )
    if isinstance(entry, _StagedExtDesc):
        if entry.op == EXT_WIDE:
            return False
        return max(0, est_slot_word - entry.desc_word) > MAX_REL_WORDS
    raise TypeError(f"unknown staged slot {entry!r}")


def _encode_staged_slot(entry: _StagedSlot, base_word: int) -> int:
    if isinstance(entry, _StagedInline):
        return entry.word
    if isinstance(entry, _StagedSlice):
        rel = base_word - entry.target_word
        if not (1 <= rel <= MAX_REL_WORDS) or not (4 <= entry.length <= MAX_SLICE_LEN):
            raise ValueError("SLICE slot out of bounds")
        return 0x8000_0000 | (rel << 16) | entry.length
    if isinstance(entry, _StagedUintSlice):
        rel = base_word - entry.target_word
        if not (1 <= rel <= MAX_REL_WORDS):
            raise ValueError("UINT_SLICE rel out of bounds")
        return 0xD000_0000 | (EXT_UINT_SLICE << 24) | (entry.length << 14) | rel
    if isinstance(entry, _StagedNegSlice):
        rel = base_word - entry.target_word
        if not (1 <= rel <= MAX_REL_WORDS):
            raise ValueError("NEG_SLICE rel out of bounds")
        return 0xD000_0000 | (EXT_NEG_SLICE << 24) | (entry.length << 14) | rel
    if isinstance(entry, _StagedFloatSlice):
        rel = base_word - entry.target_word
        if not (1 <= rel <= MAX_REL_WORDS):
            raise ValueError("FLOAT_SLICE rel out of bounds")
        return 0xD000_0000 | (EXT_FLOAT_SLICE << 24) | (entry.length << 14) | rel
    if isinstance(entry, _StagedDir):
        if entry.count > MAX_DIR_COUNT:
            raise ValueError("container count exceeds 12-bit slot")
        if entry.count == 0:
            rel = 0
        else:
            rel = base_word - entry.dir_word
            if not (1 <= rel <= MAX_REL_WORDS):
                raise ValueError("container dir rel out of bounds")
        return 0xC000_0000 | (entry.ckind << 26) | (rel << 12) | entry.count
    if isinstance(entry, _StagedExtDesc):
        rel = base_word - entry.desc_word
        if entry.op == EXT_WIDE:
            if not (1 <= rel <= MAX_WIDE_REL_WORDS):
                raise ValueError("WIDE rel out of bounds")
            return 0xD000_0000 | (EXT_WIDE << 24) | rel
        if not (1 <= rel <= MAX_REL_WORDS):
            raise ValueError("ExtDesc rel out of bounds")
        return 0xD000_0000 | (entry.op << 24) | (entry.sub_flags << 14) | rel
    raise TypeError(f"unknown staged slot {entry!r}")


class FlatBuilder:
    """One-pass bottom-up builder for Part 2 (``fval4``) aligned flat buffers."""

    def __init__(self, *, sorted_keys: bool = False, max_depth: int = DEFAULT_MAX_DEPTH):
        self.buf = bytearray()
        self.sorted_keys = sorted_keys
        self.max_depth = max_depth

    @property
    def word_len(self) -> int:
        return len(self.buf) // 4

    def _push_word(self, word: int) -> int:
        idx = len(self.buf) // 4
        self.buf.extend(struct.pack("<I", word & 0xFFFF_FFFF))
        return idx

    def _push_padded_bytes(self, raw: bytes) -> int:
        # 8-byte align when len > 0 and len % 8 == 0.
        if raw and (len(raw) & 7) == 0 and ((len(self.buf) // 4) & 1) != 0:
            self._push_word(0)
        start_word = len(self.buf) // 4
        self.buf.extend(raw)
        rem = len(raw) & 3
        if rem:
            self.buf.extend(b"\x00" * (4 - rem))
        return start_word

    def _emit_wide_desc(self, entry: _StagedSlot) -> int:
        desc_word = self.word_len
        if isinstance(entry, _StagedSlice):
            wk, target_word, len_or_cnt = WIDE_SLICE, entry.target_word, entry.length
        elif isinstance(entry, _StagedUintSlice):
            wk, target_word, len_or_cnt = WIDE_UINT_SLICE, entry.target_word, entry.length
        elif isinstance(entry, _StagedNegSlice):
            wk, target_word, len_or_cnt = WIDE_NEG_SLICE, entry.target_word, entry.length
        elif isinstance(entry, _StagedFloatSlice):
            wk, target_word, len_or_cnt = WIDE_FLOAT_SLICE, entry.target_word, entry.length
        elif isinstance(entry, _StagedDir):
            wk, target_word, len_or_cnt = entry.ckind + 1, entry.dir_word, entry.count
        elif isinstance(entry, _StagedExtDesc) and entry.op == EXT_VEC:
            wk, target_word, len_or_cnt = WIDE_VEC, entry.desc_word, 0
        else:
            raise ValueError(f"cannot promote slot to WIDE: {entry!r}")

        if len_or_cnt == 0 and wk in (WIDE_LIST, WIDE_SET, WIDE_MAP, WIDE_TAGGED):
            rel = 0
        else:
            rel = desc_word - target_word
            if not (1 <= rel <= 0xFFFF_FFFF):
                raise ValueError("WIDE target rel out of bounds")
        self._push_word(wk)
        self._push_word(rel)
        self._push_word(len_or_cnt)
        return desc_word

    def _emit_container(self, ckind: int, staged: list[_StagedSlot], count: int) -> _StagedDir:
        if count == 0:
            return _StagedDir(ckind=ckind, dir_word=0, count=0)

        # Fixed-point WIDE promotion pass matching fval::flat::Builder::end.
        while True:
            promoted = 0
            dir_est = self.word_len
            for idx, entry in enumerate(staged):
                if not (isinstance(entry, _StagedExtDesc) and entry.op == EXT_WIDE):
                    if _needs_wide(entry, dir_est + promoted * 3):
                        desc_word = self._emit_wide_desc(entry)
                        staged[idx] = _StagedExtDesc(op=EXT_WIDE, sub_flags=0, desc_word=desc_word)
                        promoted += 1
            if promoted == 0:
                break

        dir_word = self.word_len
        for entry in staged:
            self._push_word(_encode_staged_slot(entry, dir_word))
        return _StagedDir(ckind=ckind, dir_word=dir_word, count=count)

    def _stage_value(self, value: Any, depth: int) -> _StagedSlot:
        if depth > self.max_depth:
            raise ValueError(f"fval nesting exceeds {self.max_depth} levels")

        if value is None:
            return _StagedInline(SLOT_NONE)
        if isinstance(value, bool):
            return _StagedInline(SLOT_TRUE if value else SLOT_FALSE)
        if isinstance(value, int):
            if value >= 0:
                if value > MAX_UINT64:
                    raise ValueError(f"uint out of range: {value}")
                if value < (1 << 31):
                    return _StagedInline(value)
                if value <= 0xFFFF_FFFF:
                    w = self._push_padded_bytes(struct.pack("<I", value))
                    return _StagedUintSlice(target_word=w, length=4)
                w = self._push_padded_bytes(struct.pack("<Q", value))
                return _StagedUintSlice(target_word=w, length=8)
            else:
                if value < MIN_INT64:
                    raise ValueError(f"negint out of range: {value}")
                if value >= -(1 << 29):
                    return _StagedInline(value & 0xFFFF_FFFF)
                if value >= -(1 << 31):
                    w = self._push_padded_bytes(struct.pack("<i", value))
                    return _StagedNegSlice(target_word=w, length=4)
                w = self._push_padded_bytes(struct.pack("<q", value))
                return _StagedNegSlice(target_word=w, length=8)
        if isinstance(value, F32):
            raw = (
                struct.pack("<I", CANONICAL_F32_NAN)
                if math.isnan(value)
                else struct.pack("<f", float(value))
            )
            w = self._push_padded_bytes(raw)
            return _StagedFloatSlice(target_word=w, length=4)
        if isinstance(value, float):
            raw = (
                struct.pack("<Q", CANONICAL_F64_NAN)
                if math.isnan(value)
                else struct.pack("<d", value)
            )
            w = self._push_padded_bytes(raw)
            return _StagedFloatSlice(target_word=w, length=8)
        if isinstance(value, str):
            raw = value.encode("utf-8")
            return self._stage_bytes(raw)
        if isinstance(value, (bytes, bytearray, memoryview)):
            return self._stage_bytes(bytes(value))
        if isinstance(value, FValVec):
            if not value.data:
                data_word = 0
            else:
                data_word = self._push_padded_bytes(value.data)
            desc_word = self.word_len
            data_rel = 0 if not value.data else desc_word - data_word
            self._push_word(data_rel)
            self._push_word(value.count)
            self._push_word(value.stride)
            return _StagedExtDesc(op=EXT_VEC, sub_flags=0, desc_word=desc_word)
        if isinstance(value, (list, tuple)):
            staged = [self._stage_value(item, depth + 1) for item in value]
            return self._emit_container(CKIND_LIST, staged, len(value))
        if isinstance(value, (set, frozenset)):
            keys = [_normalize_key(item) for item in value]
            if self.sorted_keys:
                keys.sort(key=_key_order)
                for i in range(1, len(keys)):
                    if _key_order(keys[i - 1]) == _key_order(keys[i]):
                        raise ValueError(f"duplicate SET key: {keys[i]!r}")
            staged = [self._stage_value(k, depth + 1) for k in keys]
            return self._emit_container(CKIND_SET, staged, len(keys))
        if isinstance(value, Tagged):
            pairs = [(_validate_tag(k), v) for k, v in value.items()]
            if self.sorted_keys:
                pairs.sort(key=lambda kv: kv[0])
                for i in range(1, len(pairs)):
                    if pairs[i - 1][0] == pairs[i][0]:
                        raise ValueError(f"duplicate TAGGED tag: {pairs[i][0]}")
            staged = []
            for tag, child in pairs:
                staged.append(_StagedInline(tag))
                staged.append(self._stage_value(child, depth + 1))
            return self._emit_container(CKIND_TAGGED, staged, len(pairs))
        if isinstance(value, Mapping):
            pairs = [(_normalize_key(k), v) for k, v in value.items()]
            if self.sorted_keys:
                pairs.sort(key=lambda kv: _key_order(kv[0]))
                for i in range(1, len(pairs)):
                    if _key_order(pairs[i - 1][0]) == _key_order(pairs[i][0]):
                        raise ValueError(f"duplicate MAP key: {pairs[i][0]!r}")
            staged = []
            for k, child in pairs:
                staged.append(self._stage_value(k, depth + 1))
                staged.append(self._stage_value(child, depth + 1))
            return self._emit_container(CKIND_MAP, staged, len(pairs))
        raise TypeError(f"unsupported fval value type: {type(value)!r}")

    def _stage_bytes(self, raw: bytes) -> _StagedSlot:
        n = len(raw)
        if n == 0:
            return _StagedInline(SLOT_EMPTY_BYTES)
        if n == 1:
            return _StagedInline(0xD100_0000 | raw[0])
        if n == 2:
            return _StagedInline(0xD200_0000 | raw[0] | (raw[1] << 8))
        if n == 3:
            return _StagedInline(0xD300_0000 | raw[0] | (raw[1] << 8) | (raw[2] << 16))
        w = self._push_padded_bytes(raw)
        return _StagedSlice(target_word=w, length=n)

    def build(self, value: Any) -> bytes:
        """Encode ``value`` as the root and return the finalized FVal4 buffer."""
        root = self._stage_value(value, 0)
        flags = ROOT_FLAG_SORTED if self.sorted_keys else 0
        if isinstance(root, _StagedDir):
            stride = 2 if root.ckind in (CKIND_MAP, CKIND_TAGGED) else 1
            if root.count <= MAX_ROOT_DIR_COUNT and (
                root.count == 0 or root.dir_word + root.count * stride == self.word_len
            ):
                footer = 0xC000_0000 | (root.ckind << 26) | flags | root.count
                self._push_word(footer)
                return bytes(self.buf)
        if _needs_wide(root, self.word_len):
            desc_word = self._emit_wide_desc(root)
            root = _StagedExtDesc(op=EXT_WIDE, sub_flags=0, desc_word=desc_word)
        root_slot_word = self.word_len
        self._push_word(_encode_staged_slot(root, root_slot_word))
        self._push_word(ROOT_SLOT_AT_PREV | flags)
        return bytes(self.buf)


def encode_flat(
    value: Any,
    *,
    sorted_keys: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> bytes:
    """Encode a Python value into a Part 2 (``fval4``) 4-byte-aligned flat buffer."""
    return FlatBuilder(sorted_keys=sorted_keys, max_depth=max_depth).build(value)


class _FlatDecoder:
    __slots__ = ("buf", "n_words", "root_word_idx", "canonical", "max_depth", "max_nodes", "visited")

    def __init__(
        self,
        data: bytes | bytearray | memoryview,
        *,
        canonical: bool,
        max_depth: int,
        max_nodes: int,
    ):
        mv = memoryview(data)
        if len(mv) < 4 or (len(mv) & 3) != 0:
            raise ValueError("FVal4 buffer must be non-empty and 4-byte aligned")

        n_words = len(mv) // 4
        footer = struct.unpack_from("<I", mv, (n_words - 1) * 4)[0]

        # Strip appended Index Block trailer if ROOT_FLAG_INDEXED is set.
        if (footer >> 24) == (ROOT_SLOT_AT_PREV >> 24) and (footer & ROOT_FLAG_INDEXED) != 0:
            if n_words < 4 or (footer & ROOT_INDEXED_RESERVED_MASK) != 0:
                raise ValueError("invalid FVal4 indexed trailer footer")
            data_words = struct.unpack_from("<I", mv, (n_words - 3) * 4)[0]
            if data_words == 0 or data_words > n_words - 3:
                raise ValueError("invalid FVal4 indexed data_words")
            idx_sorted = (footer & ROOT_FLAG_SORTED) != 0
            mv = mv[: data_words * 4]
            n_words = data_words
            footer = struct.unpack_from("<I", mv, (n_words - 1) * 4)[0]
            if ((footer & ROOT_FLAG_SORTED) != 0) != idx_sorted:
                raise ValueError("FVal4 index trailer SORTED flag mismatch")

        if (footer >> 28) == 0xC:
            if (footer & ROOT_CONTAINER_RESERVED_MASK) != 0:
                raise ValueError("reserved bits set in FVal4 container root footer")
            root_word_idx = n_words - 1
        elif (footer >> 24) == (ROOT_SLOT_AT_PREV >> 24):
            if n_words < 2 or (footer & ROOT_PREV_RESERVED_MASK) != 0:
                raise ValueError("invalid FVal4 ROOT_SLOT_AT_PREV footer")
            root_word_idx = n_words - 2
        else:
            raise ValueError(f"invalid FVal4 root footer 0x{footer:08x}")

        root_sorted = (footer & ROOT_FLAG_SORTED) != 0
        self.buf = mv
        self.n_words = n_words
        self.root_word_idx = root_word_idx
        self.canonical = canonical or root_sorted
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.visited = 0

    def _word(self, idx: int) -> int:
        if idx < 0 or idx >= self.n_words:
            raise ValueError(f"FVal4 word index out of bounds: {idx}")
        return struct.unpack_from("<I", self.buf, idx * 4)[0]

    def _backward_slice(self, base_word: int, rel_words: int, byte_len: int) -> bytes:
        if rel_words == 0 or rel_words > base_word:
            raise ValueError("FVal4 backward rel_words out of bounds")
        start = (base_word - rel_words) * 4
        limit = base_word * 4
        end = start + byte_len
        if end > limit or end > len(self.buf):
            raise ValueError("FVal4 slice extends past base_word")
        return bytes(self.buf[start:end])

    def _decode_uint_slice(self, raw: bytes) -> int:
        if len(raw) == 4:
            v = struct.unpack("<I", raw)[0]
            if v < (1 << 31):
                raise ValueError("non-canonical FVal4 UINT_SLICE(4)")
            return v
        if len(raw) == 8:
            v = struct.unpack("<Q", raw)[0]
            if v <= 0xFFFF_FFFF:
                raise ValueError("non-canonical FVal4 UINT_SLICE(8)")
            return v
        raise ValueError(f"invalid FVal4 UINT_SLICE length {len(raw)}")

    def _decode_neg_slice(self, raw: bytes) -> int:
        if len(raw) == 4:
            v = struct.unpack("<i", raw)[0]
            if v >= -(1 << 29):
                raise ValueError("non-canonical FVal4 NEG_SLICE(4)")
            return v
        if len(raw) == 8:
            v = struct.unpack("<q", raw)[0]
            if v >= -(1 << 31):
                raise ValueError("non-canonical FVal4 NEG_SLICE(8)")
            return v
        raise ValueError(f"invalid FVal4 NEG_SLICE length {len(raw)}")

    def _decode_float_slice(self, raw: bytes) -> float:
        if len(raw) == 4:
            bits = struct.unpack("<I", raw)[0]
            v = struct.unpack("<f", raw)[0]
            if self.canonical and math.isnan(v) and bits != CANONICAL_F32_NAN:
                raise ValueError("non-canonical FVal4 F32 NaN")
            return F32(v)
        if len(raw) == 8:
            bits = struct.unpack("<Q", raw)[0]
            v = struct.unpack("<d", raw)[0]
            if self.canonical and math.isnan(v) and bits != CANONICAL_F64_NAN:
                raise ValueError("non-canonical FVal4 F64 NaN")
            return v
        raise ValueError(f"invalid FVal4 FLOAT_SLICE length {len(raw)}")

    def _decode_vec_at(self, desc_word: int) -> FValVec:
        data_rel = self._word(desc_word)
        count = self._word(desc_word + 1)
        stride = self._word(desc_word + 2)
        if stride == 0:
            raise ValueError("FVal4 VEC stride cannot be 0")
        total = stride * count
        if total == 0:
            if data_rel != 0:
                raise ValueError("FVal4 empty VEC must have data_rel == 0")
            return FValVec(stride=stride, count=count, data=b"")
        raw = self._backward_slice(desc_word, data_rel, total)
        return FValVec(stride=stride, count=count, data=raw)

    def _decode_wide(self, base_word: int, slot: int, depth: int) -> Any:
        rel = slot & 0x00FF_FFFF
        if rel == 0 or rel > base_word:
            raise ValueError("FVal4 WIDE rel out of bounds")
        desc_word = base_word - rel
        if desc_word + 3 > base_word:
            raise ValueError("FVal4 WIDE descriptor overlaps base_word")
        wk = self._word(desc_word)
        target_rel = self._word(desc_word + 1)
        len_or_cnt = self._word(desc_word + 2)

        if len_or_cnt == 0 and wk in (WIDE_LIST, WIDE_SET, WIDE_MAP, WIDE_TAGGED):
            if target_rel != 0:
                raise ValueError("empty WIDE container must have target_rel == 0")
            target_word = 0
        else:
            if target_rel == 0 or target_rel > desc_word:
                raise ValueError("FVal4 WIDE target_rel out of bounds")
            target_word = desc_word - target_rel

        if wk == WIDE_SLICE:
            return self._backward_slice(desc_word, desc_word - target_word, len_or_cnt)
        if wk == WIDE_UINT_SLICE:
            return self._decode_uint_slice(
                self._backward_slice(desc_word, desc_word - target_word, len_or_cnt)
            )
        if wk == WIDE_NEG_SLICE:
            return self._decode_neg_slice(
                self._backward_slice(desc_word, desc_word - target_word, len_or_cnt)
            )
        if wk == WIDE_FLOAT_SLICE:
            return self._decode_float_slice(
                self._backward_slice(desc_word, desc_word - target_word, len_or_cnt)
            )
        if wk == WIDE_VEC:
            if target_word + 3 > desc_word:
                raise ValueError("FVal4 WIDE VEC descriptor out of bounds")
            return self._decode_vec_at(target_word)
        if wk in (WIDE_LIST, WIDE_SET, WIDE_MAP, WIDE_TAGGED):
            ck = wk - 1
            stride = 2 if ck in (CKIND_MAP, CKIND_TAGGED) else 1
            if len_or_cnt > 0 and target_word + len_or_cnt * stride > desc_word:
                raise ValueError("FVal4 WIDE container directory out of bounds")
            return self._decode_container(ck, target_word, len_or_cnt, depth)
        raise ValueError(f"unknown FVal4 WIDE kind {wk}")

    def _decode_container(self, ck: int, dir_word: int, count: int, depth: int) -> Any:
        if depth >= self.max_depth:
            raise ValueError(f"FVal4 nesting exceeds {self.max_depth} levels")

        if ck == CKIND_LIST:
            return [self.decode_slot(dir_word, dir_word + i, depth + 1) for i in range(count)]

        if ck == CKIND_SET:
            result_set: set[Any] = set()
            prev_order: tuple[int, Any] | None = None
            for i in range(count):
                key = self._decode_key_slot(dir_word, dir_word + i, depth + 1)
                order = _key_order(key)
                if self.canonical and prev_order is not None and not (prev_order < order):
                    raise ValueError("unsorted or duplicate FVal4 SET key")
                prev_order = order
                result_set.add(key)
            return result_set

        if ck == CKIND_MAP:
            result_map: dict[Any, Any] = {}
            prev_order = None
            for i in range(count):
                kw = dir_word + 2 * i
                key = self._decode_key_slot(dir_word, kw, depth + 1)
                order = _key_order(key)
                if self.canonical and prev_order is not None and not (prev_order < order):
                    raise ValueError("unsorted or duplicate FVal4 MAP key")
                prev_order = order
                result_map[key] = self.decode_slot(dir_word, kw + 1, depth + 1)
            return result_map

        if ck == CKIND_TAGGED:
            result_tagged = Tagged()
            prev_tag = 0
            for i in range(count):
                self.visited += 1
                if self.visited > self.max_nodes:
                    raise ValueError("FVal4 node limit exceeded")
                tw = dir_word + 2 * i
                raw_tag = self._word(tw)
                if (raw_tag >> 31) != 0 or raw_tag == 0 or raw_tag > MAX_TAG:
                    raise ValueError(f"invalid FVal4 TAGGED tag 0x{raw_tag:08x}")
                if self.canonical and raw_tag <= prev_tag:
                    raise ValueError(f"unsorted or duplicate FVal4 TAGGED tag {raw_tag}")
                prev_tag = raw_tag
                result_tagged[raw_tag] = self.decode_slot(dir_word, tw + 1, depth + 1)
            return result_tagged

        raise ValueError(f"invalid FVal4 container kind {ck}")

    def _decode_key_slot(self, base_word: int, word_idx: int, depth: int) -> int | bytes | bool:
        val = self.decode_slot(base_word, word_idx, depth)
        if isinstance(val, (bool, int, bytes)):
            return val
        raise ValueError(f"invalid FVal4 MAP/SET key kind: {type(val)!r}")

    def decode_slot(self, base_word: int, word_idx: int, depth: int) -> Any:
        self.visited += 1
        if self.visited > self.max_nodes:
            raise ValueError("FVal4 node limit exceeded")

        slot = self._word(word_idx)

        # Inline unsigned int (0 .. 2^31 - 1)
        if (slot >> 31) == 0:
            return slot

        # Inline negative int (-2^29 .. -1)
        if (slot >> 29) == 7:
            return slot - 0x1_0000_0000

        # SLICE (raw bytes >= 4 B)
        if (slot >> 30) == 2:
            rel = (slot >> 16) & 0x3FFF
            blen = slot & 0xFFFF
            if blen < 4:
                raise ValueError(f"FVal4 SLICE length {blen} < 4")
            return self._backward_slice(base_word, rel, blen)

        # CONTAINER DIR (or special container root footer)
        if (slot >> 28) == 0xC:
            ck = (slot >> 26) & 3
            stride = 2 if ck in (CKIND_MAP, CKIND_TAGGED) else 1
            if word_idx == self.n_words - 1:
                # Special container root footer: directory immediately precedes footer.
                count = slot & 0x000F_FFFF
                if count == 0:
                    return self._decode_container(ck, 0, 0, depth)
                dir_words = count * stride
                if dir_words > word_idx:
                    raise ValueError("FVal4 root container directory out of bounds")
                return self._decode_container(ck, word_idx - dir_words, count, depth)

            rel = (slot >> 12) & 0x3FFF
            count = slot & 0x0FFF
            if count == 0:
                if rel != 0:
                    raise ValueError("FVal4 empty container must have rel_words == 0")
                return self._decode_container(ck, 0, 0, depth)
            if rel == 0 or rel > base_word:
                raise ValueError("FVal4 container rel_words out of bounds")
            dir_word = base_word - rel
            if dir_word + count * stride > base_word:
                raise ValueError("FVal4 container directory extends past base_word")
            return self._decode_container(ck, dir_word, count, depth)

        # EXTENSION (bits 31..28 == 0xD)
        if (slot >> 28) == 0xD:
            op = (slot >> 24) & 0xF
            if op in (EXT_INLINE_B0, EXT_INLINE_B1, EXT_INLINE_B2, EXT_INLINE_B3):
                if op < 3 and ((slot & 0x00FF_FFFF) >> (op * 8)) != 0:
                    raise ValueError("non-zero padding in FVal4 INLINE_B slot")
                off = word_idx * 4
                return bytes(self.buf[off : off + op])
            if op == EXT_NONE:
                if slot != SLOT_NONE:
                    raise ValueError("invalid FVal4 NONE slot")
                return None
            if op == EXT_FALSE:
                if slot != SLOT_FALSE:
                    raise ValueError("invalid FVal4 FALSE slot")
                return False
            if op == EXT_TRUE:
                if slot != SLOT_TRUE:
                    raise ValueError("invalid FVal4 TRUE slot")
                return True
            if op == EXT_UINT_SLICE:
                blen = (slot >> 14) & 0x3FF
                rel = slot & 0x3FFF
                return self._decode_uint_slice(self._backward_slice(base_word, rel, blen))
            if op == EXT_NEG_SLICE:
                blen = (slot >> 14) & 0x3FF
                rel = slot & 0x3FFF
                return self._decode_neg_slice(self._backward_slice(base_word, rel, blen))
            if op == EXT_FLOAT_SLICE:
                blen = (slot >> 14) & 0x3FF
                rel = slot & 0x3FFF
                return self._decode_float_slice(self._backward_slice(base_word, rel, blen))
            if op == EXT_VEC:
                rel = slot & 0x3FFF
                if rel == 0 or rel > base_word:
                    raise ValueError("FVal4 VEC rel out of bounds")
                desc_word = base_word - rel
                if desc_word + 3 > base_word:
                    raise ValueError("FVal4 VEC descriptor overlaps base_word")
                return self._decode_vec_at(desc_word)
            if op == EXT_WIDE:
                return self._decode_wide(base_word, slot, depth)
            raise ValueError(f"unsupported FVal4 extension opcode 0x{op:x}")

        raise ValueError(f"invalid FVal4 slot 0x{slot:08x}")


def decode_flat(
    data: bytes | bytearray | memoryview,
    *,
    canonical: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_nodes: int = DEFAULT_MAX_NODES,
) -> Any:
    """Validate and decode a Part 2 (``fval4``) aligned flat buffer into Python values."""
    dec = _FlatDecoder(data, canonical=canonical, max_depth=max_depth, max_nodes=max_nodes)
    return dec.decode_slot(dec.root_word_idx, dec.root_word_idx, 0)
