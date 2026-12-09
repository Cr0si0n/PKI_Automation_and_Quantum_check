"""Tests for the infra-code scanner, run against tests/fixtures/sample_infra.

    python3 -m unittest discover -s tests
"""
import datetime as dt
import os
import shutil
import tempfile
import unittest

from pki_agent import infra_scan as S

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "sample_infra")


def _by(findings, component):
    return next(f for f in findings if f.component == component)


class InfraScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Copy the fixtures and add a throwaway committed cert + key, generated
        # here so no key material ever lives in the repository.
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        cls.tmp = tempfile.mkdtemp()
        cls.root = os.path.join(cls.tmp, "infra")
        shutil.copytree(FIX, cls.root)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "intranet.example.com")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
                .sign(key, hashes.SHA256()))
        d = os.path.join(cls.root, "ansible", "files")
        os.makedirs(d)
        open(os.path.join(d, "intranet.crt"), "wb").write(cert.public_bytes(serialization.Encoding.PEM))
        open(os.path.join(d, "intranet.key"), "wb").write(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        cls.findings, cls.stats = S.scan_path(cls.root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_aws(self):
        f = _by(self.findings, "aws_lb_listener.shop_https")
        self.assertEqual(f.automation, S.AUTO_SWITCH)          # imported ACM cert
        self.assertEqual(f.pqc, S.PQC_LEGACY)                   # default 2016-08 policy
        f = _by(self.findings, "aws_lb_listener.api_https")
        self.assertEqual(f.automation, S.AUTO_CLOUD)
        self.assertEqual(f.pqc, S.PQC_ON)                       # PQ policy
        self.assertIn("api.example.com", f.hostnames)
        self.assertEqual(_by(self.findings, "aws_iam_server_certificate.old").automation, S.AUTO_SWITCH)

    def test_azure_gcp(self):
        self.assertEqual(_by(self.findings, "azurerm_application_gateway.portal").automation, S.AUTO_SWITCH)
        self.assertEqual(_by(self.findings, "azurerm_application_gateway.hr").automation, S.AUTO_CLOUD)
        self.assertEqual(_by(self.findings, "google_compute_ssl_certificate.intranet").automation, S.AUTO_SWITCH)
        self.assertEqual(_by(self.findings, "google_compute_managed_ssl_certificate.www").automation, S.AUTO_CLOUD)
        self.assertEqual(_by(self.findings, "google_compute_ssl_policy.lb").pqc, S.PQC_LEGACY)

    def test_kubernetes(self):
        self.assertEqual(_by(self.findings, "Ingress/orders").automation, S.AUTO_ADD)
        self.assertEqual(_by(self.findings, "Ingress/catalog").automation, S.AUTO_TOOL)

    def test_self_hosted_web(self):
        f = _by(self.findings, "legacy.example.com")
        self.assertEqual(f.automation, S.AUTO_MOVE)
        self.assertEqual(f.pqc, S.PQC_LEGACY)                   # TLS 1.0/1.1 on
        self.assertEqual(_by(self.findings, "blog.example.com").automation, S.AUTO_TOOL)
        f = _by(self.findings, "docs.example.com")              # Apache on Debian 13
        self.assertEqual(f.automation, S.AUTO_MOVE)
        self.assertEqual(f.pqc, S.PQC_CAPABLE)                  # groups leave out ML-KEM

    def test_runtimes(self):
        self.assertEqual(_by(self.findings, "Go 1.22").pqc, S.PQC_UPGRADE)
        self.assertEqual(_by(self.findings, "tls.Config").pqc, S.PQC_CAPABLE)
        self.assertEqual(_by(self.findings, "eclipse-temurin:17-jre").pqc, S.PQC_UPGRADE)
        self.assertEqual(_by(self.findings, ".NET 8").pqc, S.PQC_UPGRADE)
        self.assertEqual(_by(self.findings, "debian:trixie").pqc, S.PQC_DEFAULT)

    def test_committed_material(self):
        secrets = [f for f in self.findings if f.category == "secret" and f.severity == "critical"]
        self.assertTrue(any(f.component == "intranet.key" for f in secrets))
        for f in self.findings:                                 # never echo key material
            self.assertNotIn("PRIVATE KEY", f.automation_detail + f.pqc_detail)
        self.assertEqual(_by(self.findings, "intranet.example.com").automation, S.AUTO_BAKED)

    def test_protocol_parsing(self):
        self.assertEqual(S._proto_verdict(S._protocols("-all +TLSv1.2 +TLSv1.3", "apache")), ([], True))
        self.assertEqual(S._proto_verdict(S._protocols("all -SSLv3", "apache"))[0], ["TLSv1", "TLSv1.1"])

    def test_join(self):
        eps = [{"asset": "web01", "subject_cn": "orders.example.com", "sans": []},
               {"asset": "x", "subject_cn": "*.example.com", "sans": []}]
        links = S.join_endpoints(self.findings, eps)
        self.assertTrue(any(f.component == "Ingress/orders" and e["asset"] == "web01" for f, e in links))


if __name__ == "__main__":
    unittest.main()
