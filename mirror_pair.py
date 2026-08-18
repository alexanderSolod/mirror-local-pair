#!/usr/bin/env python3
"""Pair a MIRROR Model II with a home Wi-Fi network over its setup AP.

This is an independent, dependency-free implementation of the stock local
WebSocket/protobuf onboarding flow. It does not change the computer's Wi-Fi.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import time
from typing import Iterable, Optional, Union
import uuid


DEFAULT_SUBNET = ipaddress.ip_network("192.168.43.0/24")
WS_PORT = 7000
STATUS_PORT = 8080
SECURITY_TYPES = {"open": 0, "wep": 1, "psk": 2, "eap": 3}
FAILURE_TYPES = {
    0: "unknown failure",
    1: "connection timed out",
    2: "invalid password",
    3: "no Wi-Fi networks were returned by the scan",
    4: "SSID was not found in the scan",
    5: "Wi-Fi scan timed out",
    6: "enterprise/EAP networks are unsupported by this flow",
    7: "network information was missing",
    8: "unexpected Android network event",
    9: "WEP networks are unsupported by this flow",
}


class MirrorError(RuntimeError):
    pass


class WebSocketClosed(MirrorError):
    pass


def encode_varint(number: int) -> bytes:
    if number < 0:
        raise ValueError("varints must be non-negative")
    output = bytearray()
    while number >= 0x80:
        output.append((number & 0x7F) | 0x80)
        number >>= 7
    output.append(number)
    return bytes(output)


def length_field(tag: int, value: Union[str, bytes]) -> bytes:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return encode_varint((tag << 3) | 2) + encode_varint(len(value)) + value


def integer_field(tag: int, value: int) -> bytes:
    return encode_varint(tag << 3) + encode_varint(value)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
        if shift >= 70:
            raise ValueError("invalid varint")
    raise ValueError("truncated varint")


def parse_fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    fields: list[tuple[int, int, int | bytes]] = []
    offset = 0
    while offset < len(data):
        key, offset = decode_varint(data, offset)
        tag, wire = key >> 3, key & 7
        if wire == 0:
            value, offset = decode_varint(data, offset)
        elif wire == 2:
            size, offset = decode_varint(data, offset)
            end = offset + size
            if end > len(data):
                raise ValueError("truncated length-delimited field")
            value = data[offset:end]
            offset = end
        elif wire == 1:
            end = offset + 8
            if end > len(data):
                raise ValueError("truncated fixed64 field")
            value = data[offset:end]
            offset = end
        elif wire == 5:
            end = offset + 4
            if end > len(data):
                raise ValueError("truncated fixed32 field")
            value = data[offset:end]
            offset = end
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
        fields.append((tag, wire, value))
    return fields


def first_integer(data: bytes, tag: int, default: Optional[int] = None) -> Optional[int]:
    for field_tag, wire, value in parse_fields(data):
        if field_tag == tag and wire == 0:
            return int(value)
    return default


def first_bytes(data: bytes, tag: int, default: Optional[bytes] = None) -> Optional[bytes]:
    for field_tag, wire, value in parse_fields(data):
        if field_tag == tag and wire == 2:
            return bytes(value)
    return default


def envelope(message_type: str, payload: bytes = b"") -> bytes:
    return length_field(1, message_type) + length_field(2, payload)


def decode_envelope(data: bytes) -> tuple[str, bytes]:
    encoded_type = first_bytes(data, 1)
    if encoded_type is None:
        raise ValueError("message envelope has no type")
    return encoded_type.decode("utf-8"), first_bytes(data, 2, b"") or b""


class RawWebSocket:
    def __init__(self, host: str, timeout: float = 4.0):
        self.host = host
        self.buffer = bytearray()
        self.sock = socket.create_connection((host, WS_PORT), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            "GET /socket HTTP/1.1\r\n"
            f"Host: {host}:{WS_PORT}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(request.encode("ascii"))
        response = bytearray()
        while b"\r\n\r\n" not in response and len(response) < 16384:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise MirrorError("mirror closed the connection during WebSocket upgrade")
            response.extend(chunk)
        headers, separator, remainder = bytes(response).partition(b"\r\n\r\n")
        if not separator or not headers.startswith(b"HTTP/1.1 101"):
            raise MirrorError("mirror rejected the WebSocket upgrade")
        expected = base64.b64encode(
            hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
            ).digest()
        ).decode("ascii")
        if ("sec-websocket-accept: " + expected).lower() not in headers.decode(
            "iso-8859-1"
        ).lower():
            raise MirrorError("mirror returned an invalid WebSocket accept key")
        self.buffer.extend(remainder)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _read_exact(self, count: int) -> bytes:
        chunks = []
        if self.buffer:
            take = min(count, len(self.buffer))
            chunks.append(bytes(self.buffer[:take]))
            del self.buffer[:take]
            count -= take
        while count:
            chunk = self.sock.recv(count)
            if not chunk:
                raise WebSocketClosed("mirror closed the WebSocket")
            chunks.append(chunk)
            count -= len(chunk)
        return b"".join(chunks)

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        self.sock.sendall(bytes(header) + mask + masked)

    def send_binary(self, payload: bytes) -> None:
        self._send_frame(0x2, payload)

    def receive_binary(self, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout()
            self.sock.settimeout(remaining)
            first, second = self._read_exact(2)
            opcode = first & 0x0F
            length = second & 0x7F
            masked = bool(second & 0x80)
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(
                    byte ^ mask[index % 4] for index, byte in enumerate(payload)
                )
            if opcode == 0x8:
                raise WebSocketClosed("mirror sent a WebSocket close frame")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode != 0x2:
                continue
            return payload


def wait_for_message(
    ws: RawWebSocket,
    expected: Iterable[str],
    timeout: float,
    debug: bool = False,
) -> tuple[str, bytes]:
    expected_set = set(expected)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data = ws.receive_binary(max(0.1, deadline - time.monotonic()))
        try:
            message_type, payload = decode_envelope(data)
        except (UnicodeDecodeError, ValueError):
            if debug:
                print("Received an undecodable binary message.")
            continue
        if debug:
            print(f"Received {message_type}")
        if message_type in expected_set:
            return message_type, payload
    raise socket.timeout()


def command_output(command: list[str]) -> str:
    try:
        return subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def local_addresses() -> set[ipaddress.IPv4Address]:
    output = command_output(["ifconfig"]) + "\n" + command_output(
        ["ip", "-4", "address", "show"]
    )
    addresses: set[ipaddress.IPv4Address] = set()
    for token in output.replace("/", " ").split():
        try:
            address = ipaddress.ip_address(token)
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv4Address):
            addresses.add(address)
    return addresses


def fetch_status(host: str, timeout: float = 0.65) -> Optional[dict]:
    connection = http.client.HTTPConnection(host, STATUS_PORT, timeout=timeout)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        body = response.read(65536)
        if response.status != 200:
            return None
        status = json.loads(body.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()
    if not isinstance(status, dict) or not status.get("serial"):
        return None
    return status


def discover_mirrors(serial: Optional[str] = None) -> list[tuple[str, dict]]:
    addresses = local_addresses()
    on_setup_ap = any(address in DEFAULT_SUBNET for address in addresses)
    if not on_setup_ap:
        raise MirrorError(
            "this computer is not on a 192.168.43.x MIRROR setup network; "
            "join mirror-<serial> manually and retry"
        )
    local_strings = {str(address) for address in addresses}
    candidates = [
        str(address)
        for address in DEFAULT_SUBNET.hosts()
        if str(address) not in local_strings
    ]
    found: list[tuple[str, dict]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as executor:
        futures = {executor.submit(fetch_status, host): host for host in candidates}
        for future in concurrent.futures.as_completed(futures):
            status = future.result()
            if status and (serial is None or status.get("serial") == serial):
                found.append((futures[future], status))
    return sorted(found, key=lambda item: item[0])


def resolve_mirror(args: argparse.Namespace) -> tuple[str, dict]:
    if args.mirror_ip:
        status = fetch_status(args.mirror_ip, timeout=2.0)
        if status is None:
            raise MirrorError(
                f"{args.mirror_ip}:{STATUS_PORT} did not return MIRROR status JSON"
            )
        if args.serial and status.get("serial") != args.serial:
            raise MirrorError(
                f"{args.mirror_ip} is serial {status.get('serial')}, not {args.serial}"
            )
        return args.mirror_ip, status
    mirrors = discover_mirrors(args.serial)
    if not mirrors:
        raise MirrorError("no matching MIRROR was found on the setup network")
    if len(mirrors) > 1:
        details = ", ".join(f"{host} ({status['serial']})" for host, status in mirrors)
        raise MirrorError(f"multiple MIRRORs found: {details}; pass --mirror-ip")
    return mirrors[0]


def identity_path(argument: Optional[str]) -> Path:
    if argument:
        return Path(argument).expanduser()
    config_home = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return config_home / "mirror-local-pair" / "identity.json"


def load_or_create_identity(path: Path) -> dict[str, str]:
    if path.exists():
        try:
            identity = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise MirrorError(f"could not read identity file {path}: {error}") from error
        required = {"id", "token", "email", "name", "api_token", "device_id"}
        if not isinstance(identity, dict) or not required.issubset(identity):
            raise MirrorError(f"identity file {path} is incomplete")
        return identity
    suffix = uuid.uuid4().hex
    token = secrets.token_urlsafe(32)
    identity = {
        "id": f"mirror-local-{suffix}",
        "token": token,
        "email": "local@mirror.invalid",
        "name": "Mirror Local Pair",
        "api_token": token,
        "device_id": f"local-{suffix}",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(identity, output, indent=2)
        output.write("\n")
    return identity


def identify_payload(identity: dict[str, str]) -> bytes:
    return b"".join(
        [
            length_field(1, identity["id"]),
            length_field(2, identity["token"]),
            integer_field(3, 2),  # Environment.PROD, matching the stock app.
            length_field(4, identity["email"]),
            length_field(5, identity["name"]),
            length_field(6, identity["api_token"]),
            length_field(7, identity["device_id"]),
        ]
    )


def send_identify(
    ws: RawWebSocket, identity: dict[str, str], debug: bool
) -> tuple[bool, bool]:
    ws.send_binary(
        envelope("com.mirror.proto.user.IdentifyRequest", identify_payload(identity))
    )
    _, payload = wait_for_message(
        ws, ["com.mirror.proto.user.IdentifyResponse"], 8.0, debug
    )
    return bool(first_integer(payload, 1, 0)), bool(first_integer(payload, 2, 0))


def print_status(host: str, status: dict) -> None:
    print(f"MIRROR found at {host}")
    print(f"  serial:       {status.get('serial', 'unknown')}")
    print(f"  name:         {status.get('name', 'unknown')}")
    print(f"  OS version:   {status.get('os_version', 'unknown')}")
    print(f"  protocol:     {status.get('proto_version', 'unknown')}")
    print(f"  in OOBE:      {status.get('is_in_oobe', 'unknown')}")
    print(f"  Wi-Fi active: {status.get('wifi', 'unknown')}")


def run_discover(args: argparse.Namespace) -> int:
    mirrors = discover_mirrors(args.serial)
    if not mirrors:
        raise MirrorError("no matching MIRROR was found on the setup network")
    for index, (host, status) in enumerate(mirrors):
        if index:
            print()
        print_status(host, status)
    return 0


def run_reset(args: argparse.Namespace) -> int:
    host, status = resolve_mirror(args)
    print_status(host, status)
    serial = str(status["serial"])
    print()
    print("DESTRUCTIVE: this erases local setup, pairing, Wi-Fi, and downloaded content.")
    print("It does not replace or erase the stock operating system.")
    confirmation = input(f"Type RESET-{serial} to continue: ").strip()
    if confirmation != f"RESET-{serial}":
        print("Reset cancelled.")
        return 2
    identity = load_or_create_identity(identity_path(args.identity_file))
    ws = RawWebSocket(host)
    try:
        try:
            send_identify(ws, identity, args.debug)
        except (MirrorError, socket.timeout):
            # Unpaired mirrors may not provide a useful identify response. The
            # observed stock service still accepts its factory-reset request.
            pass
        ws.send_binary(envelope("com.mirror.proto.network.FactoryResetRequest"))
        print("Factory-reset request sent.")
        print("Wait for the MIRROR to reboot, then rejoin its setup AP manually.")
        print("Run `python3 mirror_pair.py pair` when a code appears on screen.")
    finally:
        ws.close()
    return 0


def prompt_pair_code() -> str:
    code = getpass.getpass("Enter the pairing code shown on the MIRROR: ").strip()
    if not code.isdigit() or len(code) != 4:
        raise MirrorError("the pairing code must be exactly four digits")
    return code


def run_pair(args: argparse.Namespace) -> int:
    host, status = resolve_mirror(args)
    print_status(host, status)
    identity_file = identity_path(args.identity_file)
    identity = load_or_create_identity(identity_file)
    print(f"Local client identity: {identity_file}")
    ws = RawWebSocket(host)
    try:
        on_wifi, pairing_required = send_identify(ws, identity, args.debug)
        print(f"Identify accepted (on Wi-Fi: {on_wifi}, pairing required: {pairing_required}).")
        if pairing_required:
            print("A four-digit code should now be flashing on the MIRROR.")
            code = prompt_pair_code()
            ws.send_binary(
                envelope("com.mirror.proto.oobe.PairRequest", length_field(1, code))
            )
            _, pair_payload = wait_for_message(
                ws, ["com.mirror.proto.oobe.PairResponse"], 12.0, args.debug
            )
            success = bool(first_integer(pair_payload, 1, 0))
            state = first_integer(pair_payload, 2, 0)
            if not success:
                raise MirrorError("the MIRROR rejected the pairing code")
            print(f"Pairing succeeded (OOBE state: {state}).")
        else:
            print("This local identity is already trusted by the MIRROR.")

        ssid = args.ssid or input("Home Wi-Fi SSID: ").strip()
        if not ssid:
            raise MirrorError("SSID cannot be empty")
        security_name = args.security
        security = SECURITY_TYPES[security_name]
        if security_name in {"wep", "eap"}:
            raise MirrorError(
                f"{security_name.upper()} is represented by the protocol but is rejected "
                "by this stock onboarding flow; use an open or WPA/WPA2-PSK network"
            )
        password = ""
        if security_name == "psk":
            password = getpass.getpass("Home Wi-Fi password (not stored): ")
            if not password:
                raise MirrorError("a password is required for PSK networks")

        connect_payload = b"".join(
            [
                length_field(2, password),
                length_field(3, ssid),
                integer_field(4, security),
            ]
        )
        print(f"Asking the MIRROR to connect to {ssid!r}...")
        ws.send_binary(
            envelope("com.mirror.proto.network.ConnectNetworkRequest", connect_payload)
        )
        try:
            message_type, response = wait_for_message(
                ws,
                [
                    "com.mirror.proto.network.ConnectNetworkResponse",
                    "com.mirror.proto.network.ConnectNetworkFailure",
                    "com.mirror.proto.network.NetworkStateChange",
                ],
                45.0,
                args.debug,
            )
        except WebSocketClosed:
            print("The setup AP disappeared after the connect request.")
            print("That usually means the MIRROR switched to the home network.")
            print("Check its display or your router's client list to confirm.")
            return 0

        if message_type.endswith("ConnectNetworkResponse"):
            success = bool(first_integer(response, 1, 0))
            failure = first_integer(response, 2, 0) or 0
            if not success:
                raise MirrorError(
                    "Wi-Fi connection failed: " + FAILURE_TYPES.get(failure, f"code {failure}")
                )
            print("The MIRROR reported a successful Wi-Fi connection.")
            return 0
        if message_type.endswith("ConnectNetworkFailure"):
            failure = first_integer(response, 1, 0) or 0
            raise MirrorError(
                "Wi-Fi connection failed: " + FAILURE_TYPES.get(failure, f"code {failure}")
            )
        connected = bool(first_integer(response, 2, 0))
        connected_ssid = first_bytes(response, 3, b"") or b""
        shown_ssid = connected_ssid.decode("utf-8", "replace")
        if connected:
            print(f"The MIRROR joined {shown_ssid or ssid!r}.")
            return 0
        raise MirrorError("the MIRROR reported that it is still disconnected")
    except socket.timeout as error:
        raise MirrorError("timed out waiting for a response from the MIRROR") from error
    finally:
        ws.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pair a MIRROR Model II with Wi-Fi over its local setup network."
    )
    parser.add_argument("--mirror-ip", help="skip discovery and use this MIRROR IPv4 address")
    parser.add_argument("--serial", help="require this MIRROR serial number")
    parser.add_argument("--debug", action="store_true", help="print received protobuf type names")
    parser.add_argument(
        "--identity-file", help="path for the stable local pairing identity"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("discover", help="find and display MIRROR status")
    subparsers.add_parser("reset", help="factory-reset the selected MIRROR")
    pair_parser = subparsers.add_parser("pair", help="pair and connect the MIRROR to Wi-Fi")
    pair_parser.add_argument("--ssid", help="home Wi-Fi network name; otherwise prompt")
    pair_parser.add_argument(
        "--security",
        choices=sorted(SECURITY_TYPES),
        default="psk",
        help="home network security (default: psk)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "discover":
            return run_discover(args)
        if args.command == "reset":
            return run_reset(args)
        return run_pair(args)
    except (MirrorError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
