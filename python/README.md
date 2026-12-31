# DMesh Python client

`dmesh` is a zero-dependency, pure-Python 3.10+ client for local mesh services.
It implements:

- **FVal4 (`fval::flat`) over `AF_UNIX` `SOCK_SEQPACKET`** (`MeshClient` / `SeqpacketClient`) with atomic `SCM_RIGHTS` file descriptor passing — the native local IPC transport used by `mesh-init` and `ssh-mesh`.
- **FVal2 (`fval::wire`) over `SOCK_STREAM` UDS or TCP** (`StreamClient`) with self-delimiting `[envelope][optional raw body][FIN]` framing.
- **OpenSSH ControlMaster v4** (`MuxClient`) for alive checks and local/remote port forwards.

The package has no third-party runtime dependencies and works directly with Python's standard library or the `devenv#python-tools` flake output.

## Install and test

```bash
cd python
python3 -m pip install -e .

# Run tests with pytest (or via devenv#python-tools)
pytest tests
```

## CLI

```bash
# Default SOCK_SEQPACKET endpoints (mesh-init, ssh-mesh, lmesh -> /run/mesh/<name>/mesh.sock.fval)
python3 -m dmesh mesh-init status
python3 -m dmesh mesh-init status --field name=ssh-mesh

# Explicit socket path or URL with COMPONENT METHOD
python3 -m dmesh /run/mesh/mesh-init/mesh.sock.fval mesh initialize
python3 -m dmesh seqpacket:///run/mesh/lmesh/mesh.sock.fval lmesh.nodes

# FVal2 stream endpoint (UDS or TCP)
python3 -m dmesh unix:///run/mesh/echo/mesh.sock echo ping --stream
python3 -m dmesh tcp://127.0.0.1:9000 echo ping --field message=hello

# OpenSSH ControlMaster mux operations
python3 -m dmesh /run/user/1000/ssh-control --mux-alive
python3 -m dmesh /run/user/1000/ssh-control --forward-local 8080:127.0.0.1:80
```

## Python API

### FVal4 over `SOCK_SEQPACKET`

```python
from dmesh import MeshClient

with MeshClient("mesh-init") as init:
    reply = init.request("mesh-init", "status", fields={"name": "ssh-mesh"})
    print(reply.result)
```

### Atomic `SCM_RIGHTS` descriptor passing

`SOCK_SEQPACKET` attaches descriptors directly to the FVal4 request packet via
one `sendmsg` call (no separate marker byte):

```python
import os
from dmesh import MeshClient

netns = os.open("/proc/self/ns/net", os.O_RDONLY)
try:
    with MeshClient("mesh-init") as init:
        reply = init.request(
            "mesh-init",
            "register_namespace",
            fields={"name": "worker", "kind": "net"},
            fds=[netns],
        )
finally:
    os.close(netns)
```

For requests that expect descriptors back, use `request_with_fds(...)` (callers
must close the returned descriptors).

### FVal2 streams and raw codec

```python
from dmesh import MeshRecord, StreamClient, Tagged, decode_flat, encode_flat, decode_wire, encode_wire

buf = encode_flat(Tagged({1: b"hello", 2: 42}), sorted_keys=True)
assert decode_flat(buf, canonical=True) == Tagged({1: b"hello", 2: 42})

with StreamClient("unix:///run/mesh/echo/mesh.sock") as client:
    req = MeshRecord.request("echo", "ping", record_id=1)
    reply, reply_body = client.exchange_stream(req, body=b"payload")
```
