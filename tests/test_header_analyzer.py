import email
import email.policy
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "email_header_analyzer"))
import header_analyzer  # noqa: E402

SAMPLES = os.path.join(HERE, "..", "tools", "email_header_analyzer", "samples")


def load(name):
    with open(os.path.join(SAMPLES, name)) as fh:
        return email.message_from_file(fh, policy=email.policy.default)


class HeaderTests(unittest.TestCase):
    def test_phish_sample(self):
        r = header_analyzer.analyze(load("phish_invoice.eml"))
        self.assertEqual(r["verdict"], "likely phishing")
        self.assertEqual(r["origin_ip"], "203.0.113.88")
        self.assertEqual(r["auth"], {"spf": "fail", "dkim": "none", "dmarc": "fail"})
        self.assertTrue(any("display name" in f for f in r["findings"]))
        self.assertTrue(any("userinfo" in f for f in r["findings"]))

    def test_legit_sample(self):
        r = header_analyzer.analyze(load("legit_newsletter.eml"))
        self.assertEqual(r["verdict"], "clean")
        self.assertEqual(r["findings"], [])

    def test_received_order_is_oldest_first(self):
        r = header_analyzer.analyze(load("phish_invoice.eml"))
        self.assertEqual(r["hops"][0]["from"], "[10.0.0.14]")
        self.assertEqual(r["hops"][-1]["by"], "mx.company.example")


if __name__ == "__main__":
    unittest.main()
