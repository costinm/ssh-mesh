"""Zero-dependency pure-Python client for local mesh FVal4/FVal2 services."""

from .client import (
    DEFAULT_SOCKETS,
    MAX_FDS_PER_PACKET,
    MAX_RECORD_LEN,
    MeshClient,
    SeqpacketClient,
    StreamClient,
    open_fd,
    resolve_socket,
    seqpacket_path,
)
from .fval import (
    F32,
    FValVec,
    FlatBuilder,
    NeedMoreError,
    Tagged,
    decode_flat,
    decode_wire,
    decode_wire_prefix,
    encode_flat,
    encode_wire,
    probe_wire_end,
)
from .mux import MuxClient
from .record import MeshRecord, UNSET, to_jsonable

__all__ = [
    "DEFAULT_SOCKETS",
    "F32",
    "FValVec",
    "FlatBuilder",
    "MAX_FDS_PER_PACKET",
    "MAX_RECORD_LEN",
    "MeshClient",
    "MeshRecord",
    "MuxClient",
    "NeedMoreError",
    "SeqpacketClient",
    "StreamClient",
    "Tagged",
    "UNSET",
    "decode_flat",
    "decode_wire",
    "decode_wire_prefix",
    "encode_flat",
    "encode_wire",
    "open_fd",
    "probe_wire_end",
    "resolve_socket",
    "seqpacket_path",
    "to_jsonable",
]
