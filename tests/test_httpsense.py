#!/usr/bin/env python3
"""Functional and security test suite for HTTPSense (host build)."""

import base64
import http.client
import http.server
import json
import os
import socket
import ssl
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
