#!/usr/bin/env python3
"""End-to-end integration tests with realistic dummy PS5 payloads."""

import base64
import http.server
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from test_httpsense import (
    BIN_PATH,
    ROOT_DIR,
    _ws_read_frame,
    _ws_write_frame,
    free_port,
    make_opener,
    start_mock_server,
    start_ws_echo_server,
    ws_connect,
)


class TestDummyPayloadsSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(BIN_PATH):
            subprocess.run(["make", "-C", ROOT_DIR, "host"], check=True)

        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.c_bin = os.path.join(cls.tmpdir.name, "dummy_c_announce")
        subprocess.run(
            [
                "gcc",
                "-Os",
                "-Wall",
                "-Wextra",
                "-pthread",
                os.path.join(ROOT_DIR, "tests", "dummies", "dummy_c_announce.c"),
                os.path.join(ROOT_DIR, "client", "httpsense_announce.c"),
                "-o",
                cls.c_bin,
            ],
            check=True,
        )

        # Dummy 2: Web UI payload (HTML + relative/absolute API + POST Origin check)
        class WebUiPayload(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body = b"<html><head><title>WebUI App</title></head><body>ui</body></html>"
                    ctype = "text/html"
                elif self.path == "/api/status":
                    body = json.dumps({"status": "ok", "app": "webui"}).encode()
                    ctype = "application/json"
                else:
                    body = b"not-found"
                    ctype = "text/plain"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length).decode()
                body = json.dumps({
                    "origin": self.headers.get("Origin", ""),
                    "body": raw,
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        # Dummy 3: WebSocket payload (klog/console style)
        cls.ws_srv, cls.ws_port = start_ws_echo_server()
        cls.web_srv, cls.web_port = start_mock_server(WebUiPayload)

        # Dummy 4: JSON-only unannounced service (ignored by autodiscovery, reachable via /proxy/<port>/)
        class JsonOnlyPayload(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"service": "json-only", "path": self.path}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        cls.json_srv, cls.json_port = start_mock_server(JsonOnlyPayload)

        cls.listen_port = free_port()
        cls.ann_port = free_port()
        scan_ports = [cls.ws_port, cls.web_port, cls.json_port]
        env = os.environ.copy()
        env["HTTPSENSE_SCAN_RANGE"] = f"{min(scan_ports)}-{max(scan_ports)}"
        env["HTTPSENSE_PASS"] = "ps5pass"
        env["HTTPSENSE_ANNOUNCE_LISTEN"] = f"http://127.0.0.1:{cls.ann_port}"

        cls.proc = subprocess.Popen(
            [BIN_PATH, "-d", cls.tmpdir.name, "-l", f"http://127.0.0.1:{cls.listen_port}"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        cls.opener = make_opener(tls=True)
        cls.auth_hdr = {
            "Authorization": "Basic " + base64.b64encode(b"admin:ps5pass").decode()
        }

        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                cls.opener.open(f"https://127.0.0.1:{cls.listen_port}/favicon.svg", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)

        # Launch Dummy 1 (C binary using client/httpsense_announce.c)
        cls.c_proc = subprocess.Popen(
            [cls.c_bin, str(cls.ann_port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        cls.c_port = None
        cls.c_announce_rc = None
        deadline = time.time() + 5.0
        while time.time() < deadline and (cls.c_port is None or cls.c_announce_rc is None):
            line = cls.c_proc.stdout.readline().strip()
            if line.startswith("PORT="):
                cls.c_port = int(line.split("=", 1)[1])
            elif line.startswith("ANNOUNCE="):
                cls.c_announce_rc = int(line.split("=", 1)[1])

    @classmethod
    def tearDownClass(cls):
        cls.c_proc.terminate()
        cls.c_proc.wait(timeout=3)
        cls.proc.terminate()
        cls.proc.wait(timeout=3)
        cls.tmpdir.cleanup()
        cls.ws_srv.shutdown()
        cls.web_srv.shutdown()
        cls.json_srv.shutdown()

    def test_c_dummy_payload_announced_and_proxied(self):
        self.assertIsNotNone(self.c_port)
        self.assertEqual(self.c_announce_rc, 0)

        hub = self.opener.open(
            urllib.request.Request(f"https://127.0.0.1:{self.listen_port}/", headers=self.auth_hdr),
            timeout=2,
        ).read().decode()
        self.assertIn("Dummy C Payload", hub)
        self.assertIn("/dummy-c/", hub)

        info = json.loads(
            self.opener.open(
                urllib.request.Request(
                    f"https://127.0.0.1:{self.listen_port}/dummy-c/api/info",
                    headers=self.auth_hdr,
                ),
                timeout=2,
            ).read().decode()
        )
        self.assertEqual(info["payload"], "dummy-c")
        self.assertEqual(info["port"], self.c_port)

    def test_webui_dummy_post_and_cookie_fallback(self):
        req = urllib.request.Request(
            f"https://127.0.0.1:{self.listen_port}/webui-app/api/status",
            data=b"action=ping",
            headers={**self.auth_hdr, "Origin": f"https://127.0.0.1:{self.listen_port}"},
        )
        res = json.loads(self.opener.open(req, timeout=2).read().decode())
        self.assertEqual(res["origin"], f"http://127.0.0.1:{self.web_port}")
        self.assertEqual(res["body"], "action=ping")

        # Absolute /api/status routed via hs_target cookie
        req2 = urllib.request.Request(
            f"https://127.0.0.1:{self.listen_port}/api/status",
            headers={**self.auth_hdr, "Cookie": "hs_target=webui-app"},
        )
        res2 = json.loads(self.opener.open(req2, timeout=2).read().decode())
        self.assertEqual(res2["app"], "webui")

    def test_ws_dummy_payload_over_wss(self):
        sock, head = ws_connect(
            "127.0.0.1",
            self.listen_port,
            "/wsapp/klog",
            tls=True,
            extra_headers={**self.auth_hdr, "Sec-WebSocket-Protocol": "klog-v1"},
        )
        self.assertIn("101", head.splitlines()[0])
        self.assertIn("Sec-WebSocket-Protocol: klog-v1", head)
        _ws_write_frame(sock, 1, b"klog-line", mask=True)
        op, data = _ws_read_frame(sock)
        self.assertEqual(op, 1)
        self.assertEqual(data.decode(), "/klog||klog-line")
        _ws_write_frame(sock, 8, b"", mask=True)
        sock.close()

    def test_json_only_dummy_excluded_from_hub_but_reachable_via_proxy_port(self):
        hub = self.opener.open(
            urllib.request.Request(f"https://127.0.0.1:{self.listen_port}/", headers=self.auth_hdr),
            timeout=2,
        ).read().decode()
        self.assertNotIn(str(self.json_port), hub)

        res = json.loads(
            self.opener.open(
                urllib.request.Request(
                    f"https://127.0.0.1:{self.listen_port}/proxy/{self.json_port}/ping",
                    headers=self.auth_hdr,
                ),
                timeout=2,
            ).read().decode()
        )
        self.assertEqual(res["service"], "json-only")
        self.assertEqual(res["path"], "/ping")


if __name__ == "__main__":
    unittest.main(verbosity=2)
