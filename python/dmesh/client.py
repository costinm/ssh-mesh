"""Local mesh UDS clients: FVal4 over ``SOCK_SEQPACKET`` and FVal2 over streams."""

from __future__ import annotations

import array
import errno
import os
import socket
from typing import Any, Mapping, Sequence

from .fval import OP_MAP, OP_TAGGED, probe_wire_end
from .record import MeshRecord

MAX_RECORD_LEN = 64 * 1024
MAX_FDS_PER_PACKET = 16

DEFAULT_SOCKETS: dict[str, str] = {
    "mesh-init": "/run/mesh/mesh-init/mesh.sock.fval",
    "ssh-mesh": "/run/mesh/ssh-mesh/mesh.sock.fval",
    "lmesh": "/run/mesh/lmesh/mesh.sock.fval",
}

_MSG_CMSG_CLOEXEC = getattr(socket, "MSG_CMSG_CLOEXEC", 0)
_MSG_TRUNC = getattr(socket, "MSG_TRUNC", 0)
_MSG_CTRUNC = getattr(socket, "MSG_CTRUNC", 0)


def seqpacket_path(path: str) -> str:
    """Return the ``.fval`` ``SOCK_SEQPACKET`` socket path, avoiding double suffixes."""
    return path if path.endswith(".fval") else f"{path}.fval"


def resolve_socket(destination: str) -> str:
    """Resolve a service name, ``seqpacket://``/``unix://``/``uds://`` URL, or UDS path."""
    if destination in DEFAULT_SOCKETS:
        return DEFAULT_SOCKETS[destination]
    for prefix in ("seqpacket://", "unix://", "uds://"):
        if destination.startswith(prefix):
            return destination[len(prefix):]
    return destination


def _uds_address(path: str) -> str:
    """Convert ``_``-prefixed abstract UDS names to Linux NUL-prefixed addresses."""
    return "\0" + path[1:] if path.startswith("_") else path


def _close_fds(fds: Sequence[int]) -> None:
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


class MeshClient:
    """Persistent ``AF_UNIX`` ``SOCK_SEQPACKET`` client speaking FVal4 (``fval::flat``).

    Each packet carries one 4-byte-aligned FVal4 ``MeshRecord``. File descriptors
    (``SCM_RIGHTS``) are attached atomically to the same packet via ``sendmsg`` /
    ``recvmsg``, matching ``crates/mesh/src/seqpacket.rs`` and ``mesh-init``.
    """

    def __init__(self, destination: str, *, timeout: float | None = None):
        self.destination = destination
        self.socket_path = resolve_socket(destination)
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._next_id = 1

    def connect(self) -> "MeshClient":
        if self.sock is None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                if self.timeout is not None:
                    sock.settimeout(self.timeout)
                sock.connect(_uds_address(self.socket_path))
            except Exception:
                sock.close()
                raise
            self.sock = sock
        return self

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def __enter__(self) -> "MeshClient":
        return self.connect()

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def _alloc_id(self) -> int:
        rid = self._next_id
        self._next_id += 1
        return rid

    def shutdown_write(self) -> None:
        """Half-close the write side (``SHUT_WR``) while keeping reads open."""
        self.connect()
        assert self.sock is not None
        try:
            self.sock.shutdown(socket.SHUT_WR)
        except OSError as exc:
            if exc.errno != errno.ENOTCONN:
                raise

    def send_packet(self, payload: bytes, fds: Sequence[int] = ()) -> None:
        """Send one raw ``SOCK_SEQPACKET`` message with optional atomic ``SCM_RIGHTS`` fds."""
        if not payload or len(payload) > MAX_RECORD_LEN:
            raise ValueError(f"invalid seqpacket payload length {len(payload)} (1..{MAX_RECORD_LEN})")
        fd_list = list(fds)
        if len(fd_list) > MAX_FDS_PER_PACKET:
            raise ValueError(f"too many descriptors ({len(fd_list)} > {MAX_FDS_PER_PACKET})")
        self.connect()
        assert self.sock is not None
        ancdata = []
        if fd_list:
            ancdata.append((socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fd_list)))
        sent = self.sock.sendmsg([payload], ancdata)
        if sent != len(payload):
            raise OSError(f"short SOCK_SEQPACKET send ({sent} != {len(payload)})")

    def send_body_packets(self, body: bytes) -> None:
        """Send raw body bytes in ordered ``SOCK_SEQPACKET`` chunks up to ``MAX_RECORD_LEN``."""
        for offset in range(0, len(body), MAX_RECORD_LEN):
            self.send_packet(body[offset : offset + MAX_RECORD_LEN])

    def recv_packet(self, *, max_fds: int = MAX_FDS_PER_PACKET) -> tuple[bytes, list[int]] | None:
        """Receive one ``SOCK_SEQPACKET`` message and its attached descriptors.

        Returns ``None`` on clean EOF. Raises ``ValueError`` if the packet or
        ancillary descriptor buffer was truncated (closing any received fds).
        """
        self.connect()
        assert self.sock is not None
        ints = array.array("i")
        ancsize = socket.CMSG_SPACE(max_fds * ints.itemsize) if max_fds > 0 else 0
        data, ancdata, flags, _addr = self.sock.recvmsg(MAX_RECORD_LEN, ancsize, _MSG_CMSG_CLOEXEC)

        for level, kind, cmsg_data in ancdata:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                usable = len(cmsg_data) - (len(cmsg_data) % ints.itemsize)
                ints.frombytes(cmsg_data[:usable])
        fds = list(ints)

        if flags & (_MSG_TRUNC | _MSG_CTRUNC):
            _close_fds(fds)
            raise ValueError("truncated SOCK_SEQPACKET message or descriptors")

        if not data:
            _close_fds(fds)
            return None
        return data, fds

    def send_record(self, record: MeshRecord, *, fds: Sequence[int] = ()) -> None:
        """Encode ``record`` as FVal4 and send it in one packet with optional ``fds``."""
        self.send_packet(record.encode_flat(), fds)

    def recv_record(self, *, max_fds: int = MAX_FDS_PER_PACKET) -> tuple[MeshRecord, list[int]] | None:
        """Receive one FVal4 packet and decode it as ``(MeshRecord, fds)``."""
        packet = self.recv_packet(max_fds=max_fds)
        if packet is None:
            return None
        payload, fds = packet
        try:
            record = MeshRecord.decode_flat(payload)
        except Exception:
            _close_fds(fds)
            raise
        return record, fds

    def request_with_fds(
        self,
        component: str | int,
        method: str | int,
        *,
        fields: Mapping[Any, Any] | None = None,
        params: Sequence[Any] = (),
        record_id: int | str | bytes | None = None,
        timeout: int | None = None,
        to: Any = None,
        data: bytes | None = None,
        fds: Sequence[int] = (),
        max_reply_fds: int = MAX_FDS_PER_PACKET,
    ) -> tuple[MeshRecord, list[int]]:
        """Send a correlated FVal4 request and return ``(reply_record, reply_fds)``."""
        rid = self._alloc_id() if record_id is None else record_id
        req = MeshRecord.request(
            component,
            method,
            record_id=rid,
            fields=fields,
            params=params,
            timeout=timeout,
            to=to,
            data=data,
        )
        self.send_record(req, fds=fds)
        received = self.recv_record(max_fds=max_reply_fds)
        if received is None:
            raise EOFError("mesh seqpacket service closed without a response")
        reply, reply_fds = received
        if not reply.is_reply or reply.id != rid:
            _close_fds(reply_fds)
            raise RuntimeError(f"uncorrelated mesh reply (expected id={rid!r}, got {reply!r})")
        return reply, reply_fds

    def request(
        self,
        component: str | int,
        method: str | int,
        *,
        fields: Mapping[Any, Any] | None = None,
        params: Sequence[Any] = (),
        record_id: int | str | bytes | None = None,
        timeout: int | None = None,
        to: Any = None,
        data: bytes | None = None,
        fds: Sequence[int] = (),
    ) -> MeshRecord:
        """Send a correlated FVal4 request and return the reply ``MeshRecord``."""
        reply, reply_fds = self.request_with_fds(
            component,
            method,
            fields=fields,
            params=params,
            record_id=record_id,
            timeout=timeout,
            to=to,
            data=data,
            fds=fds,
        )
        if reply_fds:
            _close_fds(reply_fds)
            raise RuntimeError("unexpected file descriptors in FVal4 reply")
        return reply

    def notify(
        self,
        component: str | int,
        method: str | int,
        *,
        fields: Mapping[Any, Any] | None = None,
        params: Sequence[Any] = (),
        to: Any = None,
        data: bytes | None = None,
        fds: Sequence[int] = (),
    ) -> None:
        """Send a one-way FVal4 message (no ``id``, no reply expected)."""
        msg = MeshRecord.request(
            component,
            method,
            record_id=None,
            fields=fields,
            params=params,
            to=to,
            data=data,
        )
        self.send_record(msg, fds=fds)


# Alias emphasizing the SOCK_SEQPACKET transport.
SeqpacketClient = MeshClient


class StreamClient:
    """Self-delimiting FVal2 (``fval::wire``) client over ``SOCK_STREAM`` UDS or TCP.

    Speaks the ``[TAGGED/MAP envelope][optional raw body][FIN]`` stream contract
    implemented by ``crates/mesh/src/wire.rs``.
    """

    def __init__(self, destination: str, *, timeout: float | None = None):
        self.destination = destination
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._next_id = 1

    def connect(self) -> "StreamClient":
        if self.sock is not None:
            return self
        if self.destination.startswith("tcp://"):
            target = self.destination[len("tcp://"):]
            host, port_str = target.rsplit(":", 1)
            host = host.strip("[]")
            sock = socket.create_connection((host, int(port_str)), timeout=self.timeout)
            self.sock = sock
            return self

        path = resolve_socket(self.destination)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            if self.timeout is not None:
                sock.settimeout(self.timeout)
            sock.connect(_uds_address(path))
        except Exception:
            sock.close()
            raise
        self.sock = sock
        return self

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def __enter__(self) -> "StreamClient":
        return self.connect()

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def _alloc_id(self) -> int:
        rid = self._next_id
        self._next_id += 1
        return rid

    def shutdown_write(self) -> None:
        self.connect()
        assert self.sock is not None
        try:
            self.sock.shutdown(socket.SHUT_WR)
        except OSError as exc:
            if exc.errno != errno.ENOTCONN:
                raise

    def send_record(self, record: MeshRecord, *, body: bytes = b"") -> None:
        """Write one self-delimiting FVal2 envelope and optional raw stream body."""
        encoded = record.encode_wire()
        if len(encoded) > MAX_RECORD_LEN:
            raise ValueError(f"FVal2 record length {len(encoded)} exceeds {MAX_RECORD_LEN}")
        self.connect()
        assert self.sock is not None
        self.sock.sendall(encoded)
        if body:
            self.sock.sendall(body)

    def recv_header_bytes(self) -> bytes | None:
        """Read one self-delimiting FVal2 envelope without consuming trailing body bytes."""
        self.connect()
        assert self.sock is not None
        first = self.sock.recv(1)
        if not first:
            return None
        if first[0] not in (OP_TAGGED, OP_MAP):
            raise ValueError(f"invalid FVal2 stream record prefix 0x{first[0]:02x}")

        buf = bytearray(first)
        while True:
            end = probe_wire_end(buf)
            if end is not None:
                return bytes(buf[:end])
            if len(buf) >= MAX_RECORD_LEN:
                raise ValueError(f"self-delimiting FVal2 record exceeds {MAX_RECORD_LEN} bytes")
            nxt = self.sock.recv(1)
            if not nxt:
                raise EOFError("truncated self-delimiting FVal2 stream record")
            buf.append(nxt[0])

    def recv_record(self) -> MeshRecord | None:
        """Read and decode one self-delimiting FVal2 ``MeshRecord`` (``None`` on EOF)."""
        raw = self.recv_header_bytes()
        if raw is None:
            return None
        return MeshRecord.decode_wire(raw)

    def request(
        self,
        component: str | int,
        method: str | int,
        *,
        fields: Mapping[Any, Any] | None = None,
        params: Sequence[Any] = (),
        record_id: int | str | bytes | None = None,
        timeout: int | None = None,
        to: Any = None,
        data: bytes | None = None,
    ) -> MeshRecord:
        """Send a correlated FVal2 request on a persistent stream and return its reply."""
        rid = self._alloc_id() if record_id is None else record_id
        req = MeshRecord.request(
            component,
            method,
            record_id=rid,
            fields=fields,
            params=params,
            timeout=timeout,
            to=to,
            data=data,
        )
        self.send_record(req)
        reply = self.recv_record()
        if reply is None:
            raise EOFError("mesh stream service closed without a response")
        if not reply.is_reply or reply.id != rid:
            raise RuntimeError(f"uncorrelated mesh reply (expected id={rid!r}, got {reply!r})")
        return reply

    def notify(
        self,
        component: str | int,
        method: str | int,
        *,
        fields: Mapping[Any, Any] | None = None,
        params: Sequence[Any] = (),
        to: Any = None,
        data: bytes | None = None,
    ) -> None:
        """Send a one-way FVal2 message (no ``id``, no reply expected)."""
        msg = MeshRecord.request(
            component,
            method,
            record_id=None,
            fields=fields,
            params=params,
            to=to,
            data=data,
        )
        self.send_record(msg)

    def exchange_stream(
        self,
        record: MeshRecord,
        *,
        body: bytes = b"",
    ) -> tuple[MeshRecord, bytes]:
        """Send ``[FVal2 header][body][FIN]`` and read ``[FVal2 reply header][reply body][EOF]``."""
        self.send_record(record, body=body)
        self.shutdown_write()
        reply = self.recv_record()
        if reply is None:
            raise EOFError("mesh stream closed without a response envelope")
        assert self.sock is not None
        chunks: list[bytes] = []
        while True:
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        return reply, b"".join(chunks)


def open_fd(path: str, flags: int = os.O_RDONLY) -> int:
    """Open a descriptor for ``SCM_RIGHTS`` passing; callers must close it."""
    return os.open(path, flags)
