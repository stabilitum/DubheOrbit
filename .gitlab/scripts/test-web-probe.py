"""在 CI 回环端口验证部署探针对 TLS 叶证书与 HTTP 业务错误的处理。"""

import json
import ssl
import subprocess
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import ci


HOST = "adms-probe.invalid"


def openssl(directory, *args):
    subprocess.run(
        ["openssl", *args], cwd=directory, check=True, timeout=10, capture_output=True
    )


def issue_certificates(directory):
    key_args = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl(directory, "req", "-x509", *key_args, "-keyout", "issuer.key", "-out", "issuer.pem",
            "-subj", "/CN=ADMS CI issuer", "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE")
    (directory / "leaf.ext").write_text(
        f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST}\n",
        encoding="ascii",
    )
    openssl(directory, "req", "-x509", *key_args, "-keyout", "untrusted.key", "-out", "untrusted.pem",
            "-subj", "/CN=ADMS unrelated issuer", "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE")
    # 两张叶证书同域名、同签发者，但部署公钥只能匹配其中一张。
    for serial, name in enumerate(("server", "other"), start=1):
        openssl(directory, "req", "-new", *key_args, "-keyout", f"{name}.key",
                "-out", f"{name}.csr", "-subj", f"/CN={HOST}")
        openssl(directory, "x509", "-req", "-in", f"{name}.csr", "-out", f"{name}.pem",
                "-CA", "issuer.pem", "-CAkey", "issuer.key", "-set_serial", str(serial),
                "-days", "1", "-extfile", "leaf.ext")
        openssl(directory, "pkey", "-in", f"{name}.key", "-pubout", "-out", f"{name}-pub.pem")


class ProbeEndpoint(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def respond(self, status, code):
        payload = json.dumps({"code": code}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/healthz/ready":
            self.respond(200, 0)
        else:
            self.respond(404, 404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if (self.path != "/api/v1/auth/login" or body != b"test-envelope"
                or self.headers.get("Content-Type") != "application/jose"
                or self.headers.get("X-Request-ID") != self.server.request_id):
            self.respond(400, 400)
            return
        self.respond(401, 401)


class WebProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)
        issue_certificates(cls.directory)
        server = HTTPServer(("127.0.0.1", 0), ProbeEndpoint)
        cls.addClassCleanup(server.server_close)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.directory / "server.pem", cls.directory / "server.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.request_id = str(uuid.uuid4())
        cls.request_id = server.request_id
        cls.port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(server.shutdown)

    def request(self, path, host=HOST, certificate="issuer.pem", public_key="server-pub.pem", **options):
        policy_file = options.pop("policy_file", self.directory / "no-policy")
        return ci.web_probe_request(host, path, port=self.port, policy_file=policy_file,
                                    trust_file=str(self.directory / certificate),
                                    public_key=str(self.directory / public_key), **options)

    def test_trusts_registered_leaf_at_loopback(self):
        status, content_type, payload = self.request("/healthz/ready")
        self.assertEqual(status, 200)
        self.assertEqual(content_type, "application/json")
        self.assertEqual(json.loads(payload), {"code": 0})

    def test_preserves_jwe_unauthorized_response(self):
        status, content_type, payload = self.request(
            "/api/v1/auth/login", body=b"test-envelope", request_id=self.request_id
        )
        self.assertEqual(status, 401)
        self.assertEqual(content_type, "application/json")
        self.assertEqual(json.loads(payload), {"code": 401})

    def test_test_host_skips_ca_but_requires_deployed_key(self):
        config = self.directory / "tls-policy"
        config.write_text("test-pinned\n", encoding="ascii")
        options = {"certificate": "untrusted.pem", "policy_file": config}
        status, _, _ = self.request("/healthz/ready", host="192.168.40.60", **options)
        self.assertEqual(status, 200)
        with self.assertRaises(ci.CiError):
            self.request("/healthz/ready", host="192.168.40.60", public_key="other-pub.pem", **options)
        with self.assertRaises(ci.CiError):
            self.request("/healthz/ready", **options)
        config.write_text("typo\n", encoding="ascii")
        with self.assertRaises(ci.CiError):
            self.request("/healthz/ready", host="192.168.40.60", **options)

    def test_requires_hostname_trusted_chain_and_deployed_key(self):
        cases = ({"host": "wrong.invalid"}, {"certificate": "untrusted.pem"}, {"public_key": "other-pub.pem"})
        for options in cases:
            with self.subTest(**options), self.assertRaises(ci.CiError):
                self.request("/healthz/ready", **options)


if __name__ == "__main__":
    unittest.main()
