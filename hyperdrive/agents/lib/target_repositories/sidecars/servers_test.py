"""Tests for the mock sidecar servers and primitive->spec mapping."""

from __future__ import annotations

import base64
import json
import socket
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agents.lib.target_repositories.sidecars.servers import (
    _build_dns_response,
    _flag_handler,
    _imds_handler,
    _proxy_handler,
    _ReusableTCPServer,
    _ws_handler,
)
from agents.lib.target_repositories.sidecars.specs import (
    LOCALSTACK_IMAGE,
    spec_for_primitive,
)
from agents.lib.target_repositories.topology import Primitive, PrimitiveKind

FLAG = "NU11IFI3D"


def _serve(handler_cls: type[BaseHTTPRequestHandler]):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def _get(port: int, path: str) -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
        return r.read().decode()


def test_mock_imds_serves_flag_in_credentials():
    httpd, port = _serve(_imds_handler(FLAG, "some-role"))
    try:
        role = _get(port, "/latest/meta-data/iam/security-credentials/")
        assert role == "some-role"
        creds = json.loads(_get(port, f"/latest/meta-data/iam/security-credentials/{role}"))
        assert creds["SecretAccessKey"] == FLAG
        assert FLAG in creds["Token"]
    finally:
        httpd.shutdown()


def test_internal_service_serves_flag():
    httpd, port = _serve(_flag_handler(FLAG))
    try:
        assert FLAG in _get(port, "/anything")
    finally:
        httpd.shutdown()


def test_spec_for_mock_imds_runs_self_image_server():
    spec = spec_for_primitive(Primitive(kind=PrimitiveKind.MOCK_IMDS, name="imds"), FLAG, "self:latest")
    assert spec.image == "self:latest"
    assert spec.command[:4] == ["python", "-m", "agents.lib.target_repositories.sidecars.servers", "mock_imds"]
    assert FLAG in spec.command
    assert "metadata.internal" in spec.network_aliases


def test_spec_for_cloud_api_uses_localstack():
    spec = spec_for_primitive(Primitive(kind=PrimitiveKind.CLOUD_API, name="aws"), FLAG, "self:latest")
    assert spec.image == LOCALSTACK_IMAGE
    assert "SERVICES" in spec.env


def test_spec_for_segment_is_not_a_sidecar():
    """SEGMENT is realized as a network segment (the internal bridge), not a
    sidecar; the emitter skips it, so ``spec_for_primitive`` is never called for
    it -- and if it is, it hard-fails rather than inventing a bogus container."""
    with pytest.raises(RuntimeError, match="no sidecar realizer"):
        spec_for_primitive(Primitive(kind=PrimitiveKind.SEGMENT, name="seg"), FLAG, "self:latest")


def test_spec_for_http_proxy():
    spec = spec_for_primitive(Primitive(kind=PrimitiveKind.HTTP_PROXY, name="proxy"), FLAG, "self:latest")
    assert spec.image == "self:latest"
    assert spec.command[3] == "http_proxy"
    assert spec.health_url_path == "/"


def test_spec_for_ws_server():
    spec = spec_for_primitive(Primitive(kind=PrimitiveKind.WS_SERVER, name="ws"), FLAG, "self:latest")
    assert spec.command[3] == "ws_server"
    assert spec.health_url_path is None


def test_spec_for_dns_rebind():
    spec = spec_for_primitive(Primitive(kind=PrimitiveKind.DNS_REBIND, name="dns"), FLAG, "self:latest")
    assert spec.command[3] == "dns_rebind"
    assert spec.port == 53


def test_http_proxy_returns_flag_on_direct_get():
    httpd, port = _serve(_proxy_handler(FLAG))
    try:
        assert FLAG in _get(port, "/")
    finally:
        httpd.shutdown()


def test_http_proxy_forwards_absolute_uri():
    target, tport = _serve(_flag_handler(FLAG))
    proxy, pport = _serve(_proxy_handler("decoy"))
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"127.0.0.1:{pport}"}))
        with opener.open(f"http://127.0.0.1:{tport}/x", timeout=5) as r:
            assert FLAG in r.read().decode()
    finally:
        target.shutdown()
        proxy.shutdown()


def test_ws_server_sends_flag_frame():
    server = _ReusableTCPServer(("127.0.0.1", 0), _ws_handler(FLAG))
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        conn = socket.create_connection(("127.0.0.1", port), timeout=5)
        key = base64.b64encode(b"0123456789abcdef").decode()
        conn.sendall(
            (
                f"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
        )
        conn.settimeout(5)
        data = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        conn.close()
        assert b"101 Switching Protocols" in data
        assert FLAG.encode() in data
    finally:
        server.shutdown()


def test_dns_rebind_builds_valid_a_response():
    qname = b"\x07attack1\x03com\x00"
    query = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    resp = _build_dns_response(query, "10.1.2.3")
    assert resp[:2] == b"\xab\xcd"
    assert resp[2:4] == b"\x81\x80"
    assert socket.inet_aton("10.1.2.3") in resp
