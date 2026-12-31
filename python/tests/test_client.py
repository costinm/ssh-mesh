import array
import os
import socket
import threading

import pytest

from dmesh import (
    DEFAULT_SOCKETS,
    MeshClient,
    MeshRecord,
    MuxClient,
    StreamClient,
    Tagged,
    UNSET,
    resolve_socket,
    seqpacket_path,
)
from dmesh.mux import MUX_MSG_HELLO, MUX_PROTOCOL_VERSION, MUX_S_ALIVE


def test_resolve_socket_defaults_and_urls():
    assert resolve_socket("mesh-init") == "/run/mesh/mesh-init/mesh.sock.fval"
    assert resolve_socket("ssh-mesh") == "/run/mesh/ssh-mesh/mesh.sock.fval"
    assert resolve_socket("lmesh") == "/run/mesh/lmesh/mesh.sock.fval"
    assert resolve_socket("seqpacket:///tmp/svc.sock.fval") == "/tmp/svc.sock.fval"
    assert resolve_socket("unix:///tmp/service.sock") == "/tmp/service.sock"
    assert resolve_socket("uds:///tmp/service.sock") == "/tmp/service.sock"
    assert seqpacket_path("/run/mesh/mesh-init/mesh.sock") == "/run/mesh/mesh-init/mesh.sock.fval"
    assert seqpacket_path("/run/mesh/mesh-init/mesh.sock.fval") == "/run/mesh/mesh-init/mesh.sock.fval"
    assert "mesh-init" in DEFAULT_SOCKETS


def test_mesh_record_round_trip_flat_and_wire():
    req = MeshRecord.request(
        "mesh-init",
        "status",
        record_id=7,
        fields={"name": "ssh-mesh"},
        params=[True, None, b"\xf7\x00"],
        timeout=5000,
        to="node-a",
        data=b"\x01\x02\x03",
        from_peer={"id": "alice", "uid": 1000},
    )
    for encode, decode in (
        (MeshRecord.encode_flat, MeshRecord.decode_flat),
        (MeshRecord.encode_wire, MeshRecord.decode_wire),
    ):
        raw = encode(req)
        got = decode(raw)
        assert got.component == "mesh-init"
        assert got.method == "status"
        assert got.id == 7
        assert got.fields == {"name": b"ssh-mesh"}
        assert got.params == [True, None, b"\xf7\x00"]
        assert got.timeout == 5000
        assert got.to == "node-a"
        assert got.data == b"\x01\x02\x03"
        assert got.from_peer == Tagged({1: b"alice", 4: 1000})
        assert not got.is_reply
        assert not got.is_one_way


def test_mesh_record_numeric_cid_and_tagged_fields():
    req = MeshRecord.request(3, 1, record_id=42, fields={1: "ssh-mesh"})
    tagged = req.to_tagged()
    assert 1 not in tagged
    assert tagged[13] == 3
    assert tagged[2] == 1
    assert isinstance(tagged[5], Tagged)
    assert tagged[5] == Tagged({1: "ssh-mesh"})

    decoded = MeshRecord.decode_flat(req.encode_flat())
    assert decoded.component == 3
    assert decoded.method == 1
    assert decoded.id == 42
    assert decoded.fields == {1: b"ssh-mesh"}


def test_mesh_record_reply_and_error_distinguish_none():
    ok_empty = MeshRecord.response_ok(1, None)
    got_ok = MeshRecord.decode_flat(ok_empty.encode_flat())
    assert got_ok.is_reply
    assert not got_ok.is_error
    assert got_ok.result is None
    assert got_ok.error is UNSET

    err = MeshRecord.response_error(2, {"message": "permission denied"})
    got_err = MeshRecord.decode_wire(err.encode_wire())
    assert got_err.is_reply
    assert got_err.is_error
    assert got_err.result is UNSET
    assert got_err.error == {b"message": b"permission denied"}


def test_seqpacket_request_and_atomic_scm_rights():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    received = {}

    def server():
        ints = array.array("i")
        data, ancdata, flags, _ = right.recvmsg(65536, socket.CMSG_SPACE(4 * ints.itemsize))
        assert not (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        for level, kind, payload in ancdata:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                payload = payload[: len(payload) - (len(payload) % ints.itemsize)]
                ints.frombytes(payload)
        req = MeshRecord.decode_flat(data)
        received["record"] = req
        received["fds"] = list(ints)
        reply = MeshRecord.response_ok(req.id, {"started": True})
        right.sendmsg([reply.encode_flat()])

    thread = threading.Thread(target=server)
    thread.start()
    read_fd, write_fd = os.pipe()
    client = MeshClient("unused")
    client.sock = left
    try:
        reply = client.request(
            "mesh-init",
            "start_terminal",
            fields={"fd_count": 2},
            fds=[read_fd, write_fd],
        )
        assert reply.is_reply
        assert reply.id == 1
        assert reply.result == {b"started": True}
    finally:
        os.close(read_fd)
        os.close(write_fd)
        client.close()
    thread.join(timeout=2)

    assert received["record"].component == "mesh-init"
    assert received["record"].method == "start_terminal"
    assert received["record"].fields == {"fd_count": 2}
    assert len(received["fds"]) == 2
    for fd in received["fds"]:
        os.close(fd)
    right.close()


def test_seqpacket_half_close_and_body_packets():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    client = MeshClient("unused")
    client.sock = left
    server_client = MeshClient("unused")
    server_client.sock = right

    def server():
        pkt = server_client.recv_packet()
        assert pkt == (b"hello", [])
        assert server_client.recv_packet() is None
        server_client.send_body_packets(b"world")
        server_client.shutdown_write()

    thread = threading.Thread(target=server)
    thread.start()
    try:
        client.send_body_packets(b"hello")
        client.shutdown_write()
        assert client.recv_packet() == (b"world", [])
        assert client.recv_packet() is None
    finally:
        client.close()
        server_client.close()
    thread.join(timeout=2)


def test_stream_client_fval2_and_trailing_body():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    client = StreamClient("unused")
    client.sock = left
    server = StreamClient("unused")
    server.sock = right

    def handle():
        req = server.recv_record()
        assert req is not None
        assert req.component == "probe"
        assert req.method == "echo"
        body = bytearray()
        while True:
            chunk = right.recv(4096)
            if not chunk:
                break
            body.extend(chunk)
        reply = MeshRecord.response_ok(req.id, {"len": len(body)})
        server.send_record(reply, body=bytes(body)[::-1])
        server.shutdown_write()

    thread = threading.Thread(target=handle)
    thread.start()
    try:
        req = MeshRecord.request("probe", "echo", record_id=9)
        reply, reply_body = client.exchange_stream(req, body=b"abc123\xff\x00")
        assert reply.id == 9
        assert reply.result == {b"len": 8}
        assert reply_body == b"\x00\xff321cba"
    finally:
        client.close()
        server.close()
    thread.join(timeout=2)


def test_seqpacket_rejects_uncorrelated_reply():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    client = MeshClient("unused")
    client.sock = left

    def server():
        data, _, _, _ = right.recvmsg(65536)
        _ = MeshRecord.decode_flat(data)
        right.sendmsg([MeshRecord.response_ok(999, {}).encode_flat()])

    thread = threading.Thread(target=server)
    thread.start()
    try:
        with pytest.raises(RuntimeError, match="uncorrelated"):
            client.request("echo", "ping", record_id=1)
    finally:
        client.close()
        right.close()
    thread.join(timeout=2)


def test_mux_handshake_and_alive_check():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    client = MuxClient("unused")
    client.sock = left

    def packet(payload):
        right.sendall(len(payload).to_bytes(4, "big") + payload)

    def exact(size):
        data = bytearray()
        while len(data) < size:
            data += right.recv(size - len(data))
        return bytes(data)

    def read_packet():
        size = int.from_bytes(exact(4), "big")
        return exact(size)

    def server():
        packet(MUX_MSG_HELLO.to_bytes(4, "big") + MUX_PROTOCOL_VERSION.to_bytes(4, "big"))
        assert read_packet() == MUX_MSG_HELLO.to_bytes(4, "big") + MUX_PROTOCOL_VERSION.to_bytes(4, "big")
        request = read_packet()
        assert int.from_bytes(request[:4], "big") == 0x10000004
        request_id = request[4:8]
        packet(MUX_S_ALIVE.to_bytes(4, "big") + request_id + (1234).to_bytes(4, "big"))

    thread = threading.Thread(target=server)
    thread.start()
    try:
        message_type, _payload = client._read_packet()
        assert message_type == MUX_MSG_HELLO
        client._send_packet(MUX_MSG_HELLO.to_bytes(4, "big") + MUX_PROTOCOL_VERSION.to_bytes(4, "big"))
        assert client.alive() == 1234
    finally:
        client.close()
        right.close()
    thread.join(timeout=2)


def test_cli_seqpacket_invocation(tmp_path, capsys):
    from dmesh.__main__ import main

    sock_path = str(tmp_path / "svc.sock.fval")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(sock_path)
    listener.listen(2)

    def server():
        conn, _ = listener.accept()
        peer = MeshClient("unused")
        peer.sock = conn
        try:
            req, _ = peer.recv_record()
            peer.send_record(MeshRecord.response_ok(req.id, {"method": req.method, "fields": req.fields}))
        finally:
            peer.close()
            listener.close()

    thread = threading.Thread(target=server)
    thread.start()
    main([sock_path, "mesh-init", "status", "--field", "name=ssh-mesh", "--field", "limit=5"])
    thread.join(timeout=2)

    out = capsys.readouterr().out
    assert '"method": "status"' in out
    assert '"name": "ssh-mesh"' in out
    assert '"limit": 5' in out
