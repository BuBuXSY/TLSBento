import http.server
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest


ENTRY = Path(__file__).resolve().parents[1] / "tlsbento.py"


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI required")
class TestTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.cert = Path(temp.name) / "cert.pem"
        key = Path(temp.name) / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:secp384r1", "-days", "2", "-sha384", "-nodes",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
             "-keyout", str(key), "-out", str(cls.cert)],
            check=True, capture_output=True,
        )
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
        cls.addClassCleanup(server.server_close)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        context.set_ecdh_curve("X25519")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        cls.port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join, 2)
        cls.addClassCleanup(server.shutdown)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ENTRY), *args], text=True, capture_output=True, timeout=10,
        )

    def test_public_key_and_negotiated_group_are_reported_separately(self):
        r = self.cli("127.0.0.1", "--port", str(self.port), "--ca-file", str(self.cert))
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertTrue(data["verified"])
        self.assertEqual(data["certificate"]["leaf_public_key_curve"], "secp384r1")
        self.assertEqual(data["certificate"]["leaf_certificate_signature_algorithm"], "ecdsa-with-SHA384")
        self.assertIn(data["negotiated_group"], (None, "X25519"))
        self.assertIn(data["tls_version"], ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(data["certificate"]["presented_chain_length"], 1)
        self.assertGreaterEqual(data["certificate"]["days_remaining"], 0)

    def test_dns_hostname_sni_and_identity(self):
        r = self.cli("localhost", "--port", str(self.port), "--ca-file", str(self.cert))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_expiry_warning_exit_and_override(self):
        base = ["127.0.0.1", "--port", str(self.port), "--ca-file", str(self.cert)]
        r = self.cli(*base)
        self.assertEqual(r.returncode, 0, r.stderr)
        cert = json.loads(r.stdout)["certificate"]
        self.assertEqual(cert["expiry_status"], "warning")
        self.assertEqual(cert["expiry_warning_threshold_days"], 30)

        r = self.cli(*base, "--fail-on-expiry-warning")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertTrue(json.loads(r.stdout)["verified"])

        r = self.cli(*base, "--warn-days", "1", "--fail-on-expiry-warning")
        self.assertEqual(r.returncode, 0, r.stderr)
        cert = json.loads(r.stdout)["certificate"]
        self.assertEqual(cert["expiry_status"], "ok")
        self.assertEqual(cert["expiry_warning_threshold_days"], 1)

    def test_warning_threshold_validation(self):
        for invalid in ("0", "3651", "-1"):
            r = self.cli("127.0.0.1", "--warn-days", invalid)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertFalse(r.stdout)

    def test_untrusted_peer_fails(self):
        r = self.cli("127.0.0.1", "--port", str(self.port))
        self.assertEqual(r.returncode, 1)
        self.assertFalse(r.stdout)
        self.assertIn("verification failed", r.stderr)

    def test_invalid_host_and_ports_fail_before_connecting(self):
        for args in (("https://localhost",), ("localhost", "--port", "65536")):
            self.assertEqual(self.cli(*args).returncode, 2)
