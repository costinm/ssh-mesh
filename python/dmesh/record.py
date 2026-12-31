"""Mesh ``TaggedRecord`` envelope codec over FVal4 (flat) and FVal2 (wire).

Mirrors ``crates/mesh/src/cbor.rs`` (``encode_flat_record`` / ``decode_flat_record``
and ``encode_record`` / ``decode_record``):

Root container is ``TAGGED`` (keys strictly ascending ``1..=14``):
  1  component  (UTF-8 name; omitted for replies or numeric ``cid``)
  2  method     (UTF-8 name or u32 tag; omitted for replies)
  3  id         (correlation ID: uint/int or UTF-8 string/bytes)
  4  params     (LIST of positional arguments)
  5  fields     (TAGGED if all keys are valid 1..MAX_TAG ints, else MAP)
  6  result     (response payload)
  7  error      (error payload)
  8  timeout    (request timeout in milliseconds, u64)
  9  to         (routing destination)
  10 data       (raw binary payload bytes)
  12 from       (peer identity: TAGGED {1:id, 2:email, 3:ip, 4:uid} or str)
  13 cid        (numeric component ID u32; preferred over key 1 when component is int)
  14 event      (numeric event ID u32; decoded into ``method`` if key 2 absent)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .fval import (
    FValVec,
    MAX_TAG,
    Tagged,
    decode_flat,
    decode_wire,
    encode_flat,
    encode_wire,
)

class _UnsetType:
    def __repr__(self) -> str:
        return "UNSET"


# Sentinel distinguishing an absent result/error field from an explicit None/NONE payload.
UNSET: Any = _UnsetType()


def _maybe_str(value: Any) -> Any:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value
    return value


def _encode_fields(fields: Mapping[Any, Any]) -> Tagged | dict[Any, Any]:
    """Encode request fields as TAGGED when all keys are valid numeric tags, else MAP."""
    if not fields:
        return Tagged()
    all_tags = True
    tagged_items: list[tuple[int, Any]] = []
    for k, v in fields.items():
        if isinstance(k, int) and not isinstance(k, bool) and 1 <= k <= MAX_TAG:
            tagged_items.append((k, v))
        else:
            all_tags = False
            break
    if all_tags:
        tagged_items.sort(key=lambda kv: kv[0])
        return Tagged(tagged_items)
    return dict(fields)


def _encode_peer_identity(peer: Any) -> Any:
    if isinstance(peer, Tagged):
        return peer
    if isinstance(peer, Mapping):
        known = {"id": 1, "email": 2, "ip": 3, "uid": 4}
        if all(k in known for k in peer):
            out = Tagged()
            for name, tag in sorted(known.items(), key=lambda kv: kv[1]):
                if name in peer and peer[name] is not None:
                    out[tag] = peer[name]
            return out
        return dict(peer)
    return peer


def to_jsonable(value: Any) -> Any:
    """Recursively convert decoded fval values into JSON-serializable Python objects.

    Valid UTF-8 ``bytes`` become ``str``; non-UTF-8 ``bytes`` become ``{"hex": ...}``;
    ``FValVec`` becomes ``{"stride": ..., "count": ..., "hex": ...}``;
    ``set`` becomes ``list``; ``Tagged`` / ``dict`` keys are stringified as needed.
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return {"hex": value.hex()}
    if isinstance(value, FValVec):
        return {"stride": value.stride, "count": value.count, "hex": value.data.hex()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, bytes):
                try:
                    ks = k.decode("utf-8")
                except UnicodeDecodeError:
                    ks = k.hex()
            else:
                ks = str(k)
            out[ks] = to_jsonable(v)
        return out
    return str(value)


@dataclass
class MeshRecord:
    """Format-neutral mesh RPC envelope shared by FVal4 seqpacket and FVal2 stream."""

    component: str | int | None = None
    method: str | int | None = None
    id: int | str | bytes | None = None
    params: list[Any] = field(default_factory=list)
    fields: dict[Any, Any] = field(default_factory=dict)
    result: Any = UNSET
    error: Any = UNSET
    timeout: int | None = None
    to: Any = None
    data: bytes | None = None
    from_peer: Any = None

    @property
    def is_reply(self) -> bool:
        return self.result is not UNSET or self.error is not UNSET

    @property
    def is_error(self) -> bool:
        return self.error is not UNSET

    @property
    def is_one_way(self) -> bool:
        return not self.is_reply and self.id is None

    @classmethod
    def request(
        cls,
        component: str | int,
        method: str | int,
        *,
        record_id: int | str | bytes | None = 1,
        fields: Mapping[Any, Any] | None = None,
        params: Sequence[Any] = (),
        timeout: int | None = None,
        to: Any = None,
        data: bytes | None = None,
        from_peer: Any = None,
    ) -> "MeshRecord":
        return cls(
            component=component,
            method=method,
            id=record_id,
            params=list(params),
            fields=dict(fields) if fields else {},
            timeout=timeout,
            to=to,
            data=data,
            from_peer=from_peer,
        )

    @classmethod
    def response_ok(cls, record_id: int | str | bytes, result: Any = None) -> "MeshRecord":
        return cls(id=record_id, result=result)

    @classmethod
    def response_error(cls, record_id: int | str | bytes, error: Any) -> "MeshRecord":
        return cls(id=record_id, error=error)

    def to_tagged(self) -> Tagged:
        """Convert this record into a strictly-ascending ``Tagged`` envelope (keys 1..=13)."""
        if self.result is not UNSET and self.error is not UNSET:
            raise ValueError("MeshRecord cannot carry both result and error")

        out = Tagged()
        is_reply = self.is_reply
        if not is_reply:
            if self.component is None or self.component == "":
                raise ValueError("request/message MeshRecord requires component")
            if self.method is None or self.method == "":
                raise ValueError("request/message MeshRecord requires method")
            if isinstance(self.component, str):
                out[1] = self.component.encode("utf-8")
            elif not (isinstance(self.component, int) and not isinstance(self.component, bool) and self.component > 0):
                raise ValueError(f"invalid component: {self.component!r}")

            if isinstance(self.method, str):
                out[2] = self.method.encode("utf-8")
            elif isinstance(self.method, int) and not isinstance(self.method, bool) and self.method >= 0:
                out[2] = self.method
            else:
                raise ValueError(f"invalid method: {self.method!r}")

        if self.id is not None:
            out[3] = self.id
        if self.params:
            out[4] = list(self.params)
        if self.fields:
            out[5] = _encode_fields(self.fields)
        if self.result is not UNSET:
            out[6] = self.result
        if self.error is not UNSET:
            out[7] = self.error
        if self.timeout is not None:
            if isinstance(self.timeout, bool) or not isinstance(self.timeout, int) or self.timeout < 0:
                raise ValueError(f"invalid timeout: {self.timeout!r}")
            out[8] = self.timeout
        if self.to is not None:
            out[9] = self.to
        if self.data is not None:
            out[10] = bytes(self.data)
        if self.from_peer is not None:
            out[12] = _encode_peer_identity(self.from_peer)
        if not is_reply and isinstance(self.component, int) and not isinstance(self.component, bool) and self.component > 0:
            out[13] = self.component
        return out

    @classmethod
    def from_tagged(cls, raw: Mapping[Any, Any]) -> "MeshRecord":
        """Build a ``MeshRecord`` from a decoded ``TAGGED`` or ``MAP`` root container."""
        if not isinstance(raw, Mapping):
            raise ValueError(f"mesh record root must be TAGGED or MAP, got {type(raw)!r}")

        component: str | int | None = None
        method: str | int | None = None
        record_id: Any = None
        params: list[Any] = []
        fields: dict[Any, Any] = {}
        result: Any = UNSET
        error: Any = UNSET
        timeout: int | None = None
        to: Any = None
        data: bytes | None = None
        from_peer: Any = None

        for key, value in raw.items():
            if isinstance(key, bool) or not isinstance(key, int):
                raise ValueError(f"mesh record envelope key must be integer, got {key!r}")
            if key == 1:
                component = _maybe_str(value)
            elif key == 2:
                method = _maybe_str(value)
            elif key == 3:
                record_id = _maybe_str(value)
            elif key == 4:
                if not isinstance(value, list):
                    raise ValueError("mesh record params (key 4) must be a LIST")
                params = value
            elif key == 5:
                if not isinstance(value, Mapping):
                    raise ValueError("mesh record fields (key 5) must be a TAGGED or MAP")
                fields = {_maybe_str(fk): fv for fk, fv in value.items()}
            elif key == 6:
                result = value
            elif key == 7:
                error = value
            elif key == 8:
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ValueError("mesh record timeout (key 8) must be uint")
                timeout = value
            elif key == 9:
                to = _maybe_str(value)
            elif key == 10:
                if not isinstance(value, bytes):
                    raise ValueError("mesh record data (key 10) must be bytes")
                data = value
            elif key == 12:
                from_peer = value
            elif key == 13:
                if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 0xFFFF_FFFF):
                    raise ValueError("mesh record cid (key 13) must be u32")
                if value != 0:
                    component = value
            elif key == 14:
                if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 0xFFFF_FFFF):
                    raise ValueError("mesh record event (key 14) must be u32")
                if value != 0 and method is None:
                    method = value

        if result is not UNSET and error is not UNSET:
            raise ValueError("mesh record cannot contain both result (6) and error (7)")

        is_reply = result is not UNSET or error is not UNSET
        if is_reply:
            component = None
            method = None
        else:
            if component is None:
                raise ValueError("mesh request/message record lacks component (key 1 or 13)")
            if method is None:
                raise ValueError("mesh request/message record lacks method (key 2 or 14)")

        return cls(
            component=component,
            method=method,
            id=record_id,
            params=params,
            fields=fields,
            result=result,
            error=error,
            timeout=timeout,
            to=to,
            data=data,
            from_peer=from_peer,
        )

    def encode_flat(self, *, sorted_keys: bool = False) -> bytes:
        """Encode as an FVal4 (``fval::flat``) buffer for ``SOCK_SEQPACKET`` IPC."""
        return encode_flat(self.to_tagged(), sorted_keys=sorted_keys)

    @classmethod
    def decode_flat(cls, data: bytes | bytearray | memoryview, *, canonical: bool = False) -> "MeshRecord":
        """Decode an FVal4 (``fval::flat``) buffer into a ``MeshRecord``."""
        return cls.from_tagged(decode_flat(data, canonical=canonical))

    def encode_wire(self, *, sorted_keys: bool = False) -> bytes:
        """Encode as a self-delimiting FVal2 (``fval::wire``) record for stream transports."""
        return encode_wire(self.to_tagged(), sorted_keys=sorted_keys)

    @classmethod
    def decode_wire(cls, data: bytes | bytearray | memoryview, *, canonical: bool = False) -> "MeshRecord":
        """Decode a self-delimiting FVal2 (``fval::wire``) record into a ``MeshRecord``."""
        return cls.from_tagged(decode_wire(data, canonical=canonical))

    def to_jsonable(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of this record."""
        out: dict[str, Any] = {}
        if self.component is not None:
            out["component"] = self.component
        if self.method is not None:
            out["method"] = self.method
        if self.id is not None:
            out["id"] = to_jsonable(self.id)
        if self.params:
            out["params"] = to_jsonable(self.params)
        if self.fields:
            out["fields"] = to_jsonable(self.fields)
        if self.result is not UNSET:
            out["result"] = to_jsonable(self.result)
        if self.error is not UNSET:
            out["error"] = to_jsonable(self.error)
        if self.timeout is not None:
            out["timeout"] = self.timeout
        if self.to is not None:
            out["to"] = to_jsonable(self.to)
        if self.data is not None:
            out["data"] = to_jsonable(self.data)
        if self.from_peer is not None:
            out["from"] = to_jsonable(self.from_peer)
        return out
