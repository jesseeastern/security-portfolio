import os
import sys
import unittest
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "ssh_triage"))
import ssh_triage  # noqa: E402

SAMPLE = os.path.join(HERE, "..", "tools", "ssh_triage", "sample_auth.log")


class TriageTests(unittest.TestCase):
    def test_parses_failed_and_accepted(self):
        lines = [
            "Dec 14 03:12:07 web-01 sshd[4112]: Failed password for root from 203.0.113.57 port 50291 ssh2\n",
            "Dec 14 03:18:24 web-01 sshd[4184]: Accepted password for deploy from 203.0.113.57 port 44712 ssh2\n",
            "Dec 14 03:18:24 web-01 sshd[4184]: pam_unix(sshd:session): session opened for user deploy\n",
        ]
        ev = ssh_triage.parse_log(lines, 2026)
        self.assertEqual([e["kind"] for e in ev], ["failed", "accepted"])
        self.assertEqual(ev[0]["user"], "root")
        self.assertEqual(ev[1]["ip"], "203.0.113.57")

    def test_sliding_window(self):
        base = datetime(2026, 1, 1, 0, 0, 0)
        ts = [base.replace(second=s) for s in (0, 10, 20, 30, 40)]
        self.assertTrue(ssh_triage.sliding_window_hits(ts, 5, 60))
        self.assertFalse(ssh_triage.sliding_window_hits(ts, 5, 30))

    def test_sample_log_flags_attacker(self):
        with open(SAMPLE) as fh:
            ev = ssh_triage.parse_log(fh.readlines(), 2026)
        r = ssh_triage.analyze(ev, threshold=5, window=300)
        ips = [b["ip"] for b in r["brute_force_sources"]]
        self.assertEqual(ips, ["203.0.113.57"])
        saf = r["success_after_failures"]
        self.assertEqual({s["user"] for s in saf}, {"deploy"})
        self.assertEqual(saf[0]["failures_before_success"], 27)

    def test_low_and_slow_scanner_not_flagged(self):
        with open(SAMPLE) as fh:
            ev = ssh_triage.parse_log(fh.readlines(), 2026)
        r = ssh_triage.analyze(ev, threshold=5, window=300)
        self.assertNotIn("198.51.100.212", [b["ip"] for b in r["brute_force_sources"]])


if __name__ == "__main__":
    unittest.main()
