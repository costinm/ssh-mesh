import math
import struct

import pytest

from dmesh.fval import (
    CANONICAL_F32_NAN,
    CANONICAL_F64_NAN,
    F32,
    FValVec,
    MAX_TAG,
    NeedMoreError,
    ROOT_FLAG_INDEXED,
    ROOT_FLAG_SORTED,
    ROOT_SLOT_AT_PREV,
    Tagged,
    decode_flat,
    decode_wire,
    decode_wire_prefix,
    encode_flat,
    encode_wire,
    probe_wire_end,
)


# ---------------------------------------------------------------------------
# SPEC §4.1 Canonical Test Vectors (Part 1 fval2 <-> Part 2 fval4 bijection)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected_hex",
    [
        (None, "f0"),
        (False, "f9"),
        (True, "fa"),
        (b"", "80"),
        (b"\x00", "8100"),
        (b"\x01", "8101"),
        (b"a", "8161"),
        (b"bb", "826262"),
        (b"sys", "83737973"),
        (0, "00"),
        (127, "7f"),
        (128, "e080"),
        (255, "e0ff"),
        (256, "e10001"),
        (65535, "e1ffff"),
        (65536, "e200000100"),
        ((1 << 31) - 1, "e2ffffff7f"),
        (1 << 31, "e200000080"),
        ((1 << 32) - 1, "e2ffffffff"),
        (b"\xff\xff\xff\xff", "84ffffffff"),
        (1 << 32, "e30000000001000000"),
        ((1 << 64) - 1, "e3ffffffffffffffff"),
        (-1, "d0"),
        (-16, "df"),
        (-17, "e410"),
        (-68, "e443"),
        (-256, "e4ff"),
        (-257, "e50001"),
        (-(1 << 29), "e6ffffff1f"),
        (-(1 << 29) - 1, "e600000020"),
        (-(1 << 31), "e6ffffff7f"),
        (-(1 << 63), "e7ffffffffffffff7f"),
        (F32(0.0), "f700000000"),
        (F32(1.0), "f70000803f"),
        (-1.5, "f8000000000000f8bf"),
        ([], "f1ff"),
        (Tagged({1: 42, 5: -68}), "f4012a05e443ff"),
        ({-1: 0, 1: b"a", b"x": 2}, "f3d000018161817802ff"),
        (
            FValVec(stride=4, count=3, data=struct.pack("<iii", 1, 2, 3)),
            "f50403010000000200000003000000",
        ),
    ],
)
def test_spec_canonical_vectors_wire_and_flat(value, expected_hex):
    wire = encode_wire(value, sorted_keys=True)
    assert wire == bytes.fromhex(expected_hex)
    decoded_wire = decode_wire(wire, canonical=True)
    assert decoded_wire == value
    assert type(decoded_wire) is type(value)

    flat = encode_flat(value, sorted_keys=True)
    assert len(flat) % 4 == 0
    decoded_flat = decode_flat(flat, canonical=True)
    assert decoded_flat == value
    assert type(decoded_flat) is type(value)


def test_spec_worked_example_exact_72_bytes():
    """SPEC §2.4 worked example: exact 72-byte FVal4 layout."""
    value = Tagged(
        {
            1: 42,
            2: [b"a", b"bb", 99],
            5: {b"host": b"esp32c6", b"port": 5227},
        }
    )
    flat = encode_flat(value, sorted_keys=True)
    assert len(flat) == 72
    words = struct.unpack("<18I", flat)
    # Word 0..2: LIST dir ["a", "bb", 99]
    assert words[0] == 0xD100_0061
    assert words[1] == 0xD200_6262
    assert words[2] == 99
    # Word 7..10: MAP dir {"host": "esp32c6", "port": 5227}
    assert words[7] == (0x8000_0000 | (4 << 16) | 4)
    assert words[8] == (0x8000_0000 | (3 << 16) | 7)
    assert words[9] == (0x8000_0000 | (1 << 16) | 4)
    assert words[10] == 5227
    # Word 17: ROOT_CONTAINER(TAGGED, sorted=1, cnt=3)
    assert words[17] == (0xC000_0000 | (3 << 26) | ROOT_FLAG_SORTED | 3)
    assert decode_flat(flat, canonical=True) == value


def test_wire_chunked_bytes_and_root_eom():
    # Chunked bytes valid in Normal mode, rejected in Distinguished mode.
    chunked = bytes.fromhex("eb8268698121ff")
    assert decode_wire(chunked) == b"hi!"
    with pytest.raises(ValueError, match="chunked"):
        decode_wire(chunked, canonical=True)

    # Root EOM valid when allow_eom=True, rejected standalone and in Distinguished mode.
    eom_msg = bytes.fromhex("f401f10203fe")
    assert decode_wire(eom_msg, allow_eom=True) == Tagged({1: [2, 3]})
    with pytest.raises(ValueError, match="EOM"):
        decode_wire(eom_msg)
    with pytest.raises(ValueError, match="EOM"):
        decode_wire(eom_msg, allow_eom=True, canonical=True)


def test_wire_prefix_preserves_trailing_body():
    env = encode_wire(Tagged({1: b"probe", 2: 2, 3: 77}))
    combined = env + b"hello world\xff\xff"
    assert probe_wire_end(combined[:3]) is None
    assert probe_wire_end(combined) == len(env)
    val, consumed = decode_wire_prefix(combined)
    assert val == Tagged({1: b"probe", 2: 2, 3: 77})
    assert combined[consumed:] == b"hello world\xff\xff"


def test_nan_canonicalization():
    f32_wire = encode_wire(F32(float("nan")))
    assert f32_wire == b"\xf7" + struct.pack("<I", CANONICAL_F32_NAN)
    assert math.isnan(decode_wire(f32_wire, canonical=True))

    f64_wire = encode_wire(float("nan"))
    assert f64_wire == b"\xf8" + struct.pack("<Q", CANONICAL_F64_NAN)
    assert math.isnan(decode_wire(f64_wire, canonical=True))

    f32_flat = encode_flat(F32(float("nan")), sorted_keys=True)
    assert math.isnan(decode_flat(f32_flat, canonical=True))

    f64_flat = encode_flat(float("nan"), sorted_keys=True)
    assert math.isnan(decode_flat(f64_flat, canonical=True))


# ---------------------------------------------------------------------------
# SPEC §4.2 Mandatory Rejection Vectors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_hex",
    [
        # Non-minimal uint
        "e07f",
        "e1ff00",
        "e2ffff0000",
        "e3ffffffff00000000",
        # Non-minimal negint
        "e40f",
        "e5ff00",
        # Non-minimal bytes len
        "e84f" + "00" * 79,
        "e9ff00" + "00" * 255,
        # negint overflow (arg == 2^63)
        "e70000000000000080",
        # Bad chunked bytes
        "ebeb8161ffff",
        "eb01ff",
        "eb8161",
        # Invalid TAGGED key (tag 0, tag 2^29, non-uint key)
        "f40001ff",
        "f4e20000002001ff",
        "f4816101ff",
        # Invalid MAP/SET key (float, NONE, container, odd key)
        "f3f70000803f01ff",
        "f3f001ff",
        "f3f1ff01ff",
        "f301ff",
        # Invalid VEC (stride 0, overflow, truncated)
        "f50003",
        "f5e200000100e200000100",
        "f50402010203",
        # Stray / reserved / truncated / embedded EOM
        "ff",
        "f107fe",
        "ec",
        "f6",
        "fb",
        "fd",
        "e101",
        "f70000",
        "f40102",
    ],
)
def test_spec_wire_normal_rejections(bad_hex):
    with pytest.raises(ValueError):
        decode_wire(bytes.fromhex(bad_hex))


def test_spec_wire_eom_trailing_rejected():
    with pytest.raises(ValueError):
        decode_wire(bytes.fromhex("f401f107fe052a"), allow_eom=True)


@pytest.mark.parametrize(
    "bad_hex",
    [
        # Unsorted / duplicate TAGGED
        "f4020a010bff",
        "f4010a010bff",
        # Unsorted / duplicate MAP / SET
        "f302000100ff",
        "f3816101816102ff",
        "f20101ff",
        # Non-canonical NaN
        "f70100c07f",
        "f8010000000000f87f",
    ],
)
def test_spec_wire_distinguished_rejections(bad_hex):
    with pytest.raises(ValueError):
        decode_wire(bytes.fromhex(bad_hex), canonical=True)


def test_integer_range_bounds():
    for bad in (1 << 64, -(1 << 63) - 1):
        with pytest.raises(ValueError):
            encode_wire(bad)
        with pytest.raises(ValueError):
            encode_flat(bad)


def test_flat_wide_slice_and_large_container():
    # Slice > MAX_SLICE_LEN (65532) triggers WIDE descriptor promotion.
    big = b"\xab" * 70_000
    flat = encode_flat(Tagged({1: big, 2: b"tail"}))
    decoded = decode_flat(flat)
    assert decoded == Tagged({1: big, 2: b"tail"})

    # Container with > MAX_DIR_COUNT (4095) nested inside a TAGGED triggers WIDE container.
    many = list(range(4100))
    flat_many = encode_flat(Tagged({1: many}))
    assert decode_flat(flat_many) == Tagged({1: many})


def test_flat_8byte_alignment_for_8byte_primitives():
    # Prefix with 1 word so 8-byte payload must insert a padding word to align to 8 bytes.
    value = [b"abcd", (1 << 40), -(1 << 40), 3.141592653589793, b"01234567"]
    flat = encode_flat(value)
    assert decode_flat(flat) == value


def test_flat_rejects_malformed_structures():
    # Unaligned / empty
    with pytest.raises(ValueError):
        decode_flat(b"")
    with pytest.raises(ValueError):
        decode_flat(b"\x00\x00\x00")

    # Non-zero padding in INLINE_B1
    bad_inline = struct.pack("<II", 0xD100_FF41, ROOT_SLOT_AT_PREV)
    with pytest.raises(ValueError):
        decode_flat(bad_inline)

    # SLICE with byte_len < 4
    bad_slice = struct.pack("<III", 0x4142_4344, 0x8001_0003, ROOT_SLOT_AT_PREV)
    with pytest.raises(ValueError):
        decode_flat(bad_slice)

    # Empty container with non-zero rel_words
    bad_empty = struct.pack("<III", 0, 0xC000_1000, ROOT_SLOT_AT_PREV)
    with pytest.raises(ValueError):
        decode_flat(bad_empty)

    # Forged ROOT_FLAG_SORTED on unsorted TAGGED directory
    unsorted_tagged = bytearray(encode_flat(Tagged({2: 10, 1: 20}), sorted_keys=False))
    # Set ROOT_FLAG_SORTED on the footer word
    footer = struct.unpack_from("<I", unsorted_tagged, len(unsorted_tagged) - 4)[0]
    struct.pack_into("<I", unsorted_tagged, len(unsorted_tagged) - 4, footer | ROOT_FLAG_SORTED)
    with pytest.raises(ValueError, match="unsorted"):
        decode_flat(unsorted_tagged)

    # Forged TAGGED tag == 0 or > MAX_TAG
    bad_tag0 = struct.pack("<III", 0, 42, 0xCC00_0001)
    with pytest.raises(ValueError):
        decode_flat(bad_tag0)
    bad_tag_hi = struct.pack("<III", MAX_TAG + 1, 42, 0xCC00_0001)
    with pytest.raises(ValueError):
        decode_flat(bad_tag_hi)


def test_flat_strips_appended_index_trailer():
    base = encode_flat(Tagged({1: b"ok"}), sorted_keys=True)
    data_words = len(base) // 4
    # Append minimal 3-word index trailer (0 index entries).
    trailer = struct.pack(
        "<III",
        data_words,
        0,
        ROOT_SLOT_AT_PREV | ROOT_FLAG_INDEXED | ROOT_FLAG_SORTED,
    )
    assert decode_flat(base + trailer) == Tagged({1: b"ok"})


def test_set_and_mixed_types_round_trip():
    value = {
        b"set": {-5, 0, 42, b"abc", True},
        b"vec": FValVec(stride=2, count=3, data=b"\x01\x00\x02\x00\x03\x00"),
        b"empty_vec": FValVec(stride=4, count=0, data=b""),
        b"none": None,
        b"bools": [False, True],
    }
    assert decode_wire(encode_wire(value, sorted_keys=True), canonical=True) == value
    assert decode_flat(encode_flat(value, sorted_keys=True), canonical=True) == value
