"""Command line client for local mesh FVal4/SOCK_SEQPACKET, FVal2 stream, and mux sockets."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .client import DEFAULT_SOCKETS, MeshClient, StreamClient
from .mux import MuxClient


def forward_spec(value: str) -> tuple[str, int, str, int]:
    parts = value.split(":")
    if len(parts) == 3:
        return "127.0.0.1", int(parts[0]), parts[1], int(parts[2])
    if len(parts) == 4:
        return parts[0], int(parts[1]), parts[2], int(parts[3])
    raise argparse.ArgumentTypeError(
        "forward must be [listen_host:]listen_port:target_host:target_port"
    )


def _parse_id_or_name(token: str) -> str | int:
    if token.isdigit():
        return int(token)
    return token


def _parse_scalar(text: str) -> Any:
    if text == "true":
        return True
    if text == "false":
        return False
    if text == "null":
        return None
    try:
        return int(text, 10)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    if (text.startswith("{") and text.endswith("}")) or (
        text.startswith("[") and text.endswith("]")
    ):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    return text


def _parse_fields(json_fields: str | None, pairs: list[str]) -> dict[Any, Any]:
    fields: dict[Any, Any] = {}
    if json_fields:
        loaded = json.loads(json_fields)
        if not isinstance(loaded, dict):
            raise ValueError("--fields must be a JSON object")
        for k, v in loaded.items():
            fields[_parse_id_or_name(k)] = v
    for item in pairs:
        if "=" not in item:
            raise ValueError(f"--field must be key=value, got {item!r}")
        key, raw_val = item.split("=", 1)
        if not key:
            raise ValueError(f"--field key cannot be empty: {item!r}")
        fields[_parse_id_or_name(key)] = _parse_scalar(raw_val)
    return fields


def _resolve_component_method(destination: str, target: list[str]) -> tuple[str | int, str | int]:
    if len(target) == 2:
        return _parse_id_or_name(target[0]), _parse_id_or_name(target[1])
    if len(target) == 1:
        token = target[0]
        if "." in token:
            comp, meth = token.split(".", 1)
            return _parse_id_or_name(comp), _parse_id_or_name(meth)
        if destination in DEFAULT_SOCKETS:
            return destination, _parse_id_or_name(token)
    raise ValueError("specify COMPONENT METHOD (or COMPONENT.METHOD)")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Call a local mesh service over FVal4 (SOCK_SEQPACKET), FVal2 stream, or OpenSSH mux"
    )
    parser.add_argument(
        "destination",
        help="service name (mesh-init, ssh-mesh, lmesh), UDS path, seqpacket:///unix:///tcp:// URL, or mux socket",
    )
    parser.add_argument(
        "target",
        nargs="*",
        help="COMPONENT METHOD (or COMPONENT.METHOD; component may be omitted for named defaults)",
    )
    parser.add_argument("--fields", help="JSON object of request fields (key 5)")
    parser.add_argument(
        "--field",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="add a request field (repeatable; numeric keys become integer tags)",
    )
    parser.add_argument("--params", help="JSON array of positional parameters (key 4)")
    parser.add_argument(
        "--stream",
        action="store_true",
        help="use FVal2 over SOCK_STREAM / TCP instead of FVal4 over SOCK_SEQPACKET",
    )
    parser.add_argument(
        "--one-way",
        action="store_true",
        help="send a one-way notification without correlation id",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        help="optional envelope timeout in milliseconds (key 8)",
    )
    parser.add_argument(
        "--mux-alive",
        action="store_true",
        help="use destination as an OpenSSH ControlMaster mux socket",
    )
    parser.add_argument("--forward-local", type=forward_spec, help="open a mux local forward")
    parser.add_argument("--forward-remote", type=forward_spec, help="open a mux remote forward")
    args = parser.parse_args(argv)

    if args.mux_alive or args.forward_local or args.forward_remote:
        with MuxClient(args.destination) as mux:
            if args.mux_alive:
                print(mux.alive())
            if args.forward_local:
                print(mux.open_local_forward(*args.forward_local) or "ok")
            if args.forward_remote:
                print(mux.open_remote_forward(*args.forward_remote) or "ok")
        return

    try:
        component, method = _resolve_component_method(args.destination, args.target)
        fields = _parse_fields(args.fields, args.field)
        params = json.loads(args.params) if args.params else []
        if not isinstance(params, list):
            raise ValueError("--params must be a JSON array")
    except ValueError as exc:
        parser.error(str(exc))

    use_stream = args.stream or args.destination.startswith("tcp://")
    client_cls = StreamClient if use_stream else MeshClient
    with client_cls(args.destination) as client:
        if args.one_way:
            client.notify(component, method, fields=fields, params=params)
            return
        reply = client.request(
            component,
            method,
            fields=fields,
            params=params,
            timeout=args.timeout_ms,
        )
        print(json.dumps(reply.to_jsonable(), indent=2, sort_keys=True))
        if reply.is_error:
            sys.exit(1)


if __name__ == "__main__":
    main()
