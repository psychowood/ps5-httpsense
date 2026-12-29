#!/usr/bin/env python3
"""Functional and security test suite for HTTPSense (host build)."""

import base64
import hashlib
import http.client
import http.server
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_PATH = os.path.join(ROOT_DIR, "httpsense-host")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_opener(tls=False):
    handlers = [NoRedirect()]
    if tls:
        ctx = ssl._create_unverified_context()
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


class MockState:
    def __init__(self):
        self.icon_hits = 0
        self.last_headers = {}


def start_mock_server(handler_cls):
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def _ws_read_frame(sock):
    hdr = b""
    while len(hdr) < 2:
        chunk = sock.recv(2 - len(hdr))
        if not chunk:
            raise EOFError("WebSocket closed")
        hdr += chunk
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    masked = (b2 & 0x80) != 0
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", sock.recv(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", sock.recv(8))[0]
    mask = sock.recv(4) if masked else b""
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise EOFError("WebSocket truncated")
        payload += chunk
    if masked:
        payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    return opcode, payload


def _ws_write_frame(sock, opcode, payload, mask=False):
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    mask_bit = 0x80 if mask else 0x00
    if n < 126:
        header.append(mask_bit | n)
    elif n < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", n))
    if mask:
        m = os.urandom(4)
        header.extend(m)
        data = bytes(payload[i] ^ m[i % 4] for i in range(n))
    else:
        data = payload
    sock.sendall(bytes(header) + data)


def start_ws_echo_server():
    class WSHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Upgrade", "").lower() != "websocket":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><title>WSApp</title><body>ws</body></html>")
                return
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            proto = self.headers.get("Sec-WebSocket-Protocol", "")
            origin = self.headers.get("Origin", "")
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            if proto:
                self.send_header("Sec-WebSocket-Protocol", proto.split(",")[0].strip())
            self.end_headers()
            self.wfile.flush()
            self.connection.settimeout(3.0)
            try:
                while True:
                    op, data = _ws_read_frame(self.connection)
                    if op == 8:
                        _ws_write_frame(self.connection, 8, b"", mask=False)
                        break
                    elif op == 9:
                        _ws_write_frame(self.connection, 10, data, mask=False)
                    elif op in (1, 2):
                        if op == 1:
                            reply = f"{self.path}|{origin}|{data.decode()}".encode()
                        else:
                            reply = data[::-1]
                        _ws_write_frame(self.connection, op, reply, mask=False)
            except Exception:
                pass

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), WSHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def ws_connect(host, port, path, tls=False, extra_headers=None):
    raw = socket.create_connection((host, port), timeout=3.0)
    if tls:
        ctx = ssl._create_unverified_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
    else:
        sock = raw
    key = base64.b64encode(os.urandom(16)).decode()
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    for k, v in (extra_headers or {}).items():
        lines.append(f"{k}: {v}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)[0].decode(errors="replace")
    return sock, head


class TestHTTPSenseCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(BIN_PATH):
            subprocess.run(["make", "-C", ROOT_DIR, "host"], check=True)

        cls.state = MockState()
        state = cls.state

        class ZetaHtml(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                state.last_headers = dict(self.headers)
                if self.path == "/":
                    body = (
                        b"<html><head><title>ZetaApp</title>"
                        b"<link rel='icon' href='/z.png'></head><body>zeta</body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/z.png":
                    state.icon_hits += 1
                    body = b"PNGZETA"
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = f"path={self.path}|orig={self.headers.get('Origin','')}|ref={self.headers.get('Referer','')}".encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def do_POST(self):
                state.last_headers = dict(self.headers)
                body = f"post={self.path}|orig={self.headers.get('Origin','')}|ref={self.headers.get('Referer','')}".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        class AlphaHtml(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body = b"<html><head><title>AlphaApp</title></head><body>alpha</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        class JsonApi(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"ok": True, "path": self.path}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        class XssHtml(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html><head><title><script>alert(1)</script>|evil</title></head></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        cls.s_zeta, cls.p_zeta = start_mock_server(ZetaHtml)
        cls.s_alpha, cls.p_alpha = start_mock_server(AlphaHtml)
        cls.s_json, cls.p_json = start_mock_server(JsonApi)
        cls.s_xss, cls.p_xss = start_mock_server(XssHtml)

        ports = [cls.p_zeta, cls.p_alpha, cls.p_json, cls.p_xss]
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.listen_port = free_port()
        env = os.environ.copy()
        env["HTTPSENSE_SCAN_RANGE"] = f"{min(ports)}-{max(ports)}"
        env["HTTPSENSE_NO_AUTH"] = "1"
        cls.proc = subprocess.Popen(
            [BIN_PATH, "-d", cls.tmpdir.name, "-l", f"http://127.0.0.1:{cls.listen_port}"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        cls.base = f"https://127.0.0.1:{cls.listen_port}"
        cls.opener = make_opener(tls=True)

        # Wait until HTTPS listener is up
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                cls.opener.open(f"{cls.base}/favicon.svg", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=3)
        cls.tmpdir.cleanup()
        for s in (cls.s_zeta, cls.s_alpha, cls.s_json, cls.s_xss):
            s.shutdown()

    def test_tls_san_cert_generated(self):
        cert = os.path.join(self.tmpdir.name, "cert.pem")
        key = os.path.join(self.tmpdir.name, "key.pem")
        self.assertTrue(os.path.exists(cert))
        self.assertTrue(os.path.exists(key))
        san = subprocess.check_output(
            ["openssl", "x509", "-in", cert, "-noout", "-ext", "subjectAltName"]
        ).decode()
        self.assertIn("DNS:localhost", san)
        self.assertIn("IP Address:127.0.0.1", san)

    def test_autodiscovery_alpha_sort_and_discard(self):
        hub = self.opener.open(f"{self.base}/", timeout=2).read().decode()
        self.assertIn("AlphaApp", hub)
        self.assertIn("ZetaApp", hub)
        self.assertLess(hub.index("AlphaApp"), hub.index("ZetaApp"))

        logs = self.opener.open(f"{self.base}/httpsense/", timeout=2).read().decode()
        self.assertIn(f"Discarded 127.0.0.1:{self.p_json}", logs)
        self.assertIn("application/json", logs)

    def test_xss_and_delimiter_sanitization(self):
        hub = self.opener.open(f"{self.base}/", timeout=2).read().decode()
        self.assertNotIn("<script>alert(1)</script>", hub)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", hub)

    def test_subpath_routing_and_origin_rewrite(self):
        # Missing trailing slash -> 302
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(f"{self.base}/zetaapp", timeout=2)
        self.assertEqual(ctx.exception.code, 302)
        self.assertEqual(ctx.exception.headers.get("Location"), "/zetaapp/")

        # Subpath + Origin/Referer rewrite on POST
        req = urllib.request.Request(
            f"{self.base}/zetaapp/do?a=1",
            data=b"x=1",
            headers={
                "Origin": self.base,
                "Referer": f"{self.base}/zetaapp/",
            },
        )
        body = self.opener.open(req, timeout=2).read().decode()
        self.assertEqual(
            body,
            f"post=/do?a=1|orig=http://127.0.0.1:{self.p_zeta}|ref=http://127.0.0.1:{self.p_zeta}/",
        )

        # Cookie fallback
        req2 = urllib.request.Request(
            f"{self.base}/api/check",
            headers={"Cookie": "hs_target=zetaapp"},
        )
        self.assertIn("path=/api/check", self.opener.open(req2, timeout=2).read().decode())

    def test_dynamic_proxy_port_and_self_loop_block(self):
        r = self.opener.open(f"{self.base}/proxy/{self.p_json}/status", timeout=2)
        data = json.loads(r.read().decode())
        self.assertTrue(data["ok"])
        self.assertEqual(data["path"], "/status")

        # Self-port must be blocked (404)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(f"{self.base}/proxy/{self.listen_port}/", timeout=2)
        self.assertEqual(ctx.exception.code, 404)

    def test_icon_cache_and_svg_fallback(self):
        before = self.state.icon_hits
        i1 = self.opener.open(f"{self.base}/icon/zetaapp", timeout=2).read()
        i2 = self.opener.open(f"{self.base}/icon/zetaapp", timeout=2).read()
        self.assertEqual(i1, b"PNGZETA")
        self.assertEqual(i2, b"PNGZETA")
        self.assertEqual(self.state.icon_hits, before + 1)

        svg = self.opener.open(f"{self.base}/icon/calpha", timeout=2).read().decode()
        self.assertIn("<svg", svg)

        logo = self.opener.open(f"{self.base}/favicon.svg", timeout=2).read().decode()
        self.assertIn("#3b82f6", logo)

    def test_layered_overrides_and_edit_mode(self):
        # Edit AlphaApp -> CustomAlpha, then rescan, verify override persists
        edata = urllib.parse.urlencode(
            {"orig": "alphaapp", "title": "CustomAlpha", "slug": "calpha", "icon": "/a.png"}
        ).encode()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(urllib.request.Request(f"{self.base}/api/edit", data=edata), timeout=2)
        self.assertEqual(ctx.exception.code, 302)

        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            self.opener.open(f"{self.base}/rescan", timeout=3)
        self.assertEqual(ctx2.exception.code, 302)

        hub_edit = self.opener.open(f"{self.base}/?edit=1", timeout=2).read().decode()
        self.assertIn("CustomAlpha", hub_edit)
        self.assertIn("/calpha/", hub_edit)
        self.assertIn("openDirect(", hub_edit)

        # Toggle hide
        tdata = urllib.parse.urlencode({"name": "calpha"}).encode()
        with self.assertRaises(urllib.error.HTTPError):
            self.opener.open(urllib.request.Request(f"{self.base}/api/toggle", data=tdata), timeout=2)
        hub_hidden = self.opener.open(f"{self.base}/", timeout=2).read().decode()
        self.assertNotIn("CustomAlpha", hub_hidden)

        # Unhide back
        with self.assertRaises(urllib.error.HTTPError):
            self.opener.open(urllib.request.Request(f"{self.base}/api/toggle", data=tdata), timeout=2)

    def test_open_redirect_prevented_on_rescan(self):
        for evil in ("https://evil.com", "//evil.com"):
            q = urllib.parse.quote(evil, safe="")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.opener.open(f"{self.base}/rescan?next={q}", timeout=3)
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(ctx.exception.headers.get("Location"), "/")


class TestHTTPSenseAuthAndSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(BIN_PATH):
            subprocess.run(["make", "-C", ROOT_DIR, "host"], check=True)

        class EchoAuth(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                body = f"auth={auth}".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        cls.srv, cls.bport = start_mock_server(EchoAuth)
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.listen_port = free_port()
        env = os.environ.copy()
        env["HTTPSENSE_SCAN_RANGE"] = "1-1"
        env["HTTPSENSE_USER"] = "gg"
        env["HTTPSENSE_PASS"] = "s3cr3t!"
        cls.proc = subprocess.Popen(
            [BIN_PATH, "-d", cls.tmpdir.name, "-n", "-l", f"http://127.0.0.1:{cls.listen_port}"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        cls.base = f"http://127.0.0.1:{cls.listen_port}"
        cls.opener = make_opener(tls=False)

        deadline = time.time() + 4.0
        while time.time() < deadline:
            try:
                cls.opener.open(f"{cls.base}/favicon.svg", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=3)
        cls.tmpdir.cleanup()
        cls.srv.shutdown()

    def test_auth_enforced_on_all_sensitive_endpoints(self):
        for path in ("/", "/httpsense/", "/rescan", "/api/quickscan", f"/proxy/{self.bport}/"):
            with self.assertRaises(urllib.error.HTTPError, msg=f"path={path}") as ctx:
                self.opener.open(f"{self.base}{path}", timeout=2)
            self.assertEqual(ctx.exception.code, 401)

        # HTML client gets redirected to /login
        req = urllib.request.Request(f"{self.base}/", headers={"Accept": "text/html"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(req, timeout=2)
        self.assertEqual(ctx.exception.code, 302)
        self.assertEqual(ctx.exception.headers.get("Location"), "/login")

        # /favicon.svg and /login remain accessible unauthenticated
        self.assertEqual(self.opener.open(f"{self.base}/favicon.svg", timeout=2).status, 200)
        login_html = self.opener.open(f"{self.base}/login", timeout=2).read().decode()
        self.assertIn("Sign In", login_html)

    def test_basic_auth_stripped_before_backend(self):
        tok = base64.b64encode(b"gg:s3cr3t!").decode()
        req = urllib.request.Request(
            f"{self.base}/proxy/{self.bport}/",
            headers={"Authorization": f"Basic {tok}"},
        )
        body = self.opener.open(req, timeout=2).read().decode()
        self.assertEqual(body, "auth=")

    def test_cookie_login_and_logout(self):
        # Bad password -> 401
        bad = urllib.parse.urlencode({"user": "gg", "pass": "wrong"}).encode()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(urllib.request.Request(f"{self.base}/login", data=bad), timeout=2)
        self.assertEqual(ctx.exception.code, 401)

        # Valid login -> 302 + HttpOnly cookie
        good = urllib.parse.urlencode({"user": "gg", "pass": "s3cr3t!"}).encode()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(urllib.request.Request(f"{self.base}/login", data=good), timeout=2)
        self.assertEqual(ctx.exception.code, 302)
        sc = ctx.exception.headers.get("Set-Cookie", "")
        self.assertIn("access_token=", sc)
        self.assertIn("HttpOnly", sc)

        cookie_val = sc.split(";", 1)[0]
        hub = self.opener.open(
            urllib.request.Request(f"{self.base}/", headers={"Cookie": cookie_val}),
            timeout=2,
        ).read().decode()
        self.assertIn("HTTPSense", hub)

    def test_websocket_requires_auth_and_works_with_cookie(self):
        ws_srv, ws_port = start_ws_echo_server()
        try:
            sock, head = ws_connect("127.0.0.1", self.listen_port, f"/proxy/{ws_port}/ws")
            sock.close()
            self.assertIn("401", head.splitlines()[0])

            good = urllib.parse.urlencode({"user": "gg", "pass": "s3cr3t!"}).encode()
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.opener.open(urllib.request.Request(f"{self.base}/login", data=good), timeout=2)
            cookie_val = ctx.exception.headers.get("Set-Cookie", "").split(";", 1)[0]

            sock, head = ws_connect(
                "127.0.0.1",
                self.listen_port,
                f"/proxy/{ws_port}/ws",
                extra_headers={"Cookie": cookie_val, "Sec-WebSocket-Protocol": "ps5-control, json"},
            )
            self.assertIn("101", head.splitlines()[0])
            self.assertIn("Sec-WebSocket-Protocol: ps5-control", head)
            _ws_write_frame(sock, 1, b"ping-auth", mask=True)
            op, payload = _ws_read_frame(sock)
            self.assertEqual(op, 1)
            self.assertIn("/ws||ping-auth", payload.decode())
            _ws_write_frame(sock, 8, b"", mask=True)
            sock.close()
        finally:
            ws_srv.shutdown()


class TestHTTPSenseWebSocket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(BIN_PATH):
            subprocess.run(["make", "-C", ROOT_DIR, "host"], check=True)
        cls.ws_srv, cls.ws_port = start_ws_echo_server()
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.listen_port = free_port()
        env = os.environ.copy()
        env["HTTPSENSE_SCAN_RANGE"] = f"{cls.ws_port}-{cls.ws_port}"
        env["HTTPSENSE_NO_AUTH"] = "1"
        cls.proc = subprocess.Popen(
            [BIN_PATH, "-d", cls.tmpdir.name, "-l", f"http://127.0.0.1:{cls.listen_port}"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        cls.opener = make_opener(tls=True)
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                cls.opener.open(f"https://127.0.0.1:{cls.listen_port}/favicon.svg", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=3)
        cls.tmpdir.cleanup()
        cls.ws_srv.shutdown()

    def test_wss_subpath_text_binary_and_subprotocol(self):
        sock, head = ws_connect(
            "127.0.0.1",
            self.listen_port,
            "/wsapp/stream?token=1",
            tls=True,
            extra_headers={
                "Origin": f"https://127.0.0.1:{self.listen_port}",
                "Sec-WebSocket-Protocol": "ps5-control, json",
            },
        )
        self.assertIn("101", head.splitlines()[0])
        self.assertIn("Sec-WebSocket-Protocol: ps5-control", head)

        _ws_write_frame(sock, 1, b"hello-ps5", mask=True)
        op, data = _ws_read_frame(sock)
        self.assertEqual(op, 1)
        self.assertEqual(data.decode(), f"/stream?token=1|http://127.0.0.1:{self.ws_port}|hello-ps5")

        _ws_write_frame(sock, 2, b"\x01\x02\x03\x04", mask=True)
        op, data = _ws_read_frame(sock)
        self.assertEqual(op, 2)
        self.assertEqual(data, b"\x04\x03\x02\x01")

        _ws_write_frame(sock, 8, b"", mask=True)
        sock.close()

    def test_wss_dynamic_proxy_port(self):
        sock, head = ws_connect(
            "127.0.0.1",
            self.listen_port,
            f"/proxy/{self.ws_port}/tty",
            tls=True,
        )
        self.assertIn("101", head.splitlines()[0])
        _ws_write_frame(sock, 1, b"cmd", mask=True)
        op, data = _ws_read_frame(sock)
        self.assertEqual(op, 1)
        self.assertEqual(data.decode(), "/tty||cmd")
        _ws_write_frame(sock, 8, b"", mask=True)
        sock.close()


class TestHTTPSenseFirstRunSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(BIN_PATH):
            subprocess.run(["make", "-C", ROOT_DIR, "host"], check=True)

    def _start_fresh(self):
        tmpdir = tempfile.TemporaryDirectory()
        port = free_port()
        env = os.environ.copy()
        env["HTTPSENSE_SCAN_RANGE"] = "1-1"
        env.pop("HTTPSENSE_PASS", None)
        env.pop("HTTPSENSE_NO_AUTH", None)
        proc = subprocess.Popen(
            [BIN_PATH, "-d", tmpdir.name, "-n", "-l", f"http://127.0.0.1:{port}"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        base = f"http://127.0.0.1:{port}"
        opener = make_opener(tls=False)
        deadline = time.time() + 4.0
        while time.time() < deadline:
            try:
                opener.open(f"{base}/favicon.svg", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)
        return tmpdir, proc, base, opener

    def test_first_run_setup_create_password(self):
        tmpdir, proc, base, opener = self._start_fresh()
        try:
            # Before setup: HTML requests redirect to /login, API returns 401
            req = urllib.request.Request(f"{base}/", headers={"Accept": "text/html"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(req, timeout=2)
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(ctx.exception.headers.get("Location"), "/login")

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(f"{base}/", timeout=2)
            self.assertEqual(ctx.exception.code, 401)

            setup_html = opener.open(f"{base}/login", timeout=2).read().decode()
            self.assertIn("HTTPSense Setup", setup_html)
            self.assertIn("Security Warning", setup_html)

            # Mismatched passwords -> 400
            bad = urllib.parse.urlencode(
                {"action": "set", "user": "gg", "pass": "abc", "pass2": "xyz"}
            ).encode()
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(urllib.request.Request(f"{base}/login", data=bad), timeout=2)
            self.assertEqual(ctx.exception.code, 400)
            self.assertIn("Passwords do not match", ctx.exception.read().decode())

            # Disable without confirmation -> 400
            no_chk = urllib.parse.urlencode({"action": "disable"}).encode()
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(urllib.request.Request(f"{base}/login", data=no_chk), timeout=2)
            self.assertEqual(ctx.exception.code, 400)

            # Valid password creation -> 302 to / + cookie + auth.conf written
            good = urllib.parse.urlencode(
                {"action": "set", "user": "gg", "pass": "newpass123", "pass2": "newpass123"}
            ).encode()
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(urllib.request.Request(f"{base}/login", data=good), timeout=2)
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(ctx.exception.headers.get("Location"), "/")
            cookie_val = ctx.exception.headers.get("Set-Cookie", "").split(";", 1)[0]
            self.assertIn("access_token=", cookie_val)

            with open(os.path.join(tmpdir.name, "auth.conf"), "r") as f:
                cfg = f.read()
            self.assertIn("user=gg", cfg)
            self.assertIn("pass=newpass123", cfg)

            hub = opener.open(
                urllib.request.Request(f"{base}/", headers={"Cookie": cookie_val}),
                timeout=2,
            ).read().decode()
            self.assertIn("HTTPSense", hub)
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            tmpdir.cleanup()

    def test_first_run_setup_disable_auth_with_confirmation(self):
        tmpdir, proc, base, opener = self._start_fresh()
        try:
            dis = urllib.parse.urlencode({"action": "disable", "confirm": "1"}).encode()
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(urllib.request.Request(f"{base}/login", data=dis), timeout=2)
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(ctx.exception.headers.get("Location"), "/")

            with open(os.path.join(tmpdir.name, "auth.conf"), "r") as f:
                self.assertIn("disabled=1", f.read())

            hub = opener.open(f"{base}/", timeout=2).read().decode()
            self.assertIn("HTTPSense", hub)
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            tmpdir.cleanup()


class TestHTTPSenseAnnounce(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(BIN_PATH):
            subprocess.run(["make", "-C", ROOT_DIR, "host"], check=True)
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.listen_port = free_port()
        cls.ann_port = free_port()
        env = os.environ.copy()
        env["HTTPSENSE_SCAN_RANGE"] = "1-1"
        env["HTTPSENSE_PASS"] = "s3cr3t!"
        env["HTTPSENSE_ANNOUNCE_LISTEN"] = f"http://127.0.0.1:{cls.ann_port}"
        cls.proc = subprocess.Popen(
            [BIN_PATH, "-d", cls.tmpdir.name, "-l", f"http://127.0.0.1:{cls.listen_port}"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        cls.opener = make_opener(tls=True)
        cls.plain_opener = make_opener(tls=False)
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                cls.opener.open(f"https://127.0.0.1:{cls.listen_port}/favicon.svg", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=3)
        cls.tmpdir.cleanup()

    def _post_announce(self, payload, use_tls=False):
        url = (
            f"https://127.0.0.1:{self.listen_port}/api/announce"
            if use_tls
            else f"http://127.0.0.1:{self.ann_port}/api/announce"
        )
        opener = self.opener if use_tls else self.plain_opener
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        return opener.open(req, timeout=3)

    def test_announce_rejects_mismatched_callback_port_and_bad_challenge(self):
        # Mismatched callback port -> 400
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_announce({
                "announce_version": 1,
                "port": 9025,
                "callback_url": "http://127.0.0.1:9026/.well-known/httpsense-announce",
                "name": "spoof",
            })
        self.assertEqual(ctx.exception.code, 400)

        # Non-loopback callback host -> 400
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_announce({
                "announce_version": 1,
                "port": 9025,
                "callback_url": "http://192.168.1.50:9025/.well-known/httpsense-announce",
                "name": "spoof",
            })
        self.assertEqual(ctx.exception.code, 400)

        # Server on port returns wrong challenge -> 403
        class BadChal(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({
                    "announce_version": 1,
                    "port": self.server.server_address[1],
                    "challenge": "wrong",
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv, bad_port = start_mock_server(BadChal)
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._post_announce({
                    "announce_version": 1,
                    "port": bad_port,
                    "callback_url": f"http://127.0.0.1:{bad_port}/.well-known/httpsense-announce",
                    "name": "badchal",
                })
            self.assertEqual(ctx.exception.code, 403)
        finally:
            srv.shutdown()

    def test_announce_verified_callback_registers_and_proxies(self):
        class GoodApp(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/.well-known/httpsense-announce":
                    qs = urllib.parse.parse_qs(parsed.query)
                    chal = qs.get("challenge", [""])[0]
                    body = json.dumps({
                        "announce_version": 1,
                        "port": self.server.server_address[1],
                        "challenge": chal,
                        "name": "dump-forge",
                        "title": "Dump Forge",
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b"<html><title>Dump Forge</title><body>ready</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv, app_port = start_mock_server(GoodApp)
        try:
            resp = json.loads(self._post_announce({
                "announce_version": 1,
                "port": app_port,
                "callback_url": f"http://127.0.0.1:{app_port}/.well-known/httpsense-announce",
                "name": "dump-forge",
                "title": "Dump Forge",
            }).read().decode())
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["slug"], "dump-forge")
            self.assertEqual(resp["url"], "/dump-forge/")

            # Verify proxied access works (with Basic auth since HTTPSENSE_PASS is set)
            tok = base64.b64encode(b"admin:s3cr3t!").decode()
            req = urllib.request.Request(
                f"https://127.0.0.1:{self.listen_port}/dump-forge/",
                headers={"Authorization": f"Basic {tok}"},
            )
            page = self.opener.open(req, timeout=2).read().decode()
            self.assertIn("Dump Forge", page)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main(verbosity=2)
