import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "ioc_extractor"))
import ioc_extractor  # noqa: E402


class ExtractTests(unittest.TestCase):
    def test_refang(self):
        self.assertEqual(ioc_extractor.refang("hxxp://evil[.]example/x"), "http://evil.example/x")
        self.assertEqual(ioc_extractor.refang("a[at]b(.)c"), "a@b.c")

    def test_hashes_do_not_overlap(self):
        sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        r = ioc_extractor.extract(f"hash {sha}")
        self.assertEqual(r["sha256"], [sha])
        self.assertNotIn("md5", r)
        self.assertNotIn("sha1", r)

    def test_private_ips_dropped_by_default(self):
        r = ioc_extractor.extract("hosts 10.0.0.5 and 203.0.113.9")
        self.assertEqual(r["ipv4"], ["203.0.113.9"])
        r2 = ioc_extractor.extract("hosts 10.0.0.5 and 203.0.113.9", include_private=True)
        self.assertEqual(r2["ipv4"], ["10.0.0.5", "203.0.113.9"])

    def test_cve_and_mitre(self):
        r = ioc_extractor.extract("see cve-2024-6387 and T1110.003")
        self.assertEqual(r["cve"], ["CVE-2024-6387"])
        self.assertEqual(r["mitre_technique"], ["T1110.003"])

    def test_defang_roundtrip(self):
        self.assertEqual(ioc_extractor.defang("http://a.b/c", "url"), "hxxp://a[.]b/c")
        self.assertEqual(ioc_extractor.defang("x@y.z", "email"), "x[at]y[.]z")

    def test_sample_report(self):
        path = os.path.join(HERE, "..", "tools", "ioc_extractor", "sample_report.txt")
        with open(path) as fh:
            r = ioc_extractor.extract(fh.read())
        self.assertIn("login-cibc-verify.top", r["domain"])
        self.assertIn("http://203.0.113.57:8000/x86_64.tar.gz", r["url"])
        self.assertEqual(len(r["mitre_technique"]), 3)


if __name__ == "__main__":
    unittest.main()
