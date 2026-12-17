import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ENG = os.path.join(HERE, "..", "projects", "detection_engine")
sys.path.insert(0, ENG)
import detect  # noqa: E402


class MatchTests(unittest.TestCase):
    def test_operators(self):
        ev = {"process": {"name": "curl", "cmdline": "curl -o /tmp/x http://a"}, "n": 7}
        self.assertTrue(detect.matches(ev, {"process.name": "curl"}))
        self.assertTrue(detect.matches(ev, {"process.name": ["wget", "curl"]}))
        self.assertTrue(detect.matches(ev, {"process.cmdline|contains": "/TMP/"}))
        self.assertTrue(detect.matches(ev, {"process.cmdline|re": r"-o\s*/tmp/"}))
        self.assertTrue(detect.matches(ev, {"n|gt": 5, "n|lt": 10}))
        self.assertTrue(detect.matches(ev, {"missing|exists": False}))
        self.assertFalse(detect.matches(ev, {"process.name": "wget"}))
        self.assertTrue(detect.matches(ev, {"any": [{"n": 1}, {"n": 7}]}))

    def test_correlation_fires_only_after_count(self):
        rule = detect.Rule({
            "id": "t", "title": "t", "severity": "low",
            "match": {"outcome": "success"},
            "preceded_by": {"match": {"outcome": "failure"}, "same": ["ip"], "count": 3, "within_seconds": 60},
        })
        base = "2026-01-01T00:00:"
        for i in range(2):
            self.assertIsNone(rule.feed({"timestamp": f"{base}{i:02d}Z", "ip": "a", "outcome": "failure"}))
        self.assertIsNone(rule.feed({"timestamp": f"{base}05Z", "ip": "a", "outcome": "success"}))
        rule.feed({"timestamp": f"{base}06Z", "ip": "a", "outcome": "failure"})
        alert = rule.feed({"timestamp": f"{base}07Z", "ip": "a", "outcome": "success"})
        self.assertIsNotNone(alert)
        self.assertEqual(alert["context"]["precursor_count"], 3)
        # A different ip does not share history.
        self.assertIsNone(rule.feed({"timestamp": f"{base}08Z", "ip": "b", "outcome": "success"}))

    def test_overlapping_precursor_and_match(self):
        rule = detect.Rule({
            "id": "t", "title": "t", "severity": "low",
            "match": {"outcome": "failure"},
            "preceded_by": {"match": {"outcome": "failure"}, "same": ["u"], "count": 3, "within_seconds": 60},
        })
        res = [rule.feed({"timestamp": f"2026-01-01T00:00:{i:02d}Z", "u": "x", "outcome": "failure"}) for i in range(5)]
        self.assertEqual([r is not None for r in res], [False, False, False, True, True])

    def test_window_expiry(self):
        rule = detect.Rule({
            "id": "t", "title": "t", "severity": "low",
            "match": {"outcome": "success"},
            "preceded_by": {"match": {"outcome": "failure"}, "same": ["ip"], "count": 2, "within_seconds": 10},
        })
        rule.feed({"timestamp": "2026-01-01T00:00:00Z", "ip": "a", "outcome": "failure"})
        rule.feed({"timestamp": "2026-01-01T00:00:01Z", "ip": "a", "outcome": "failure"})
        self.assertIsNone(rule.feed({"timestamp": "2026-01-01T00:00:30Z", "ip": "a", "outcome": "success"}))


class EndToEndTests(unittest.TestCase):
    def test_sample_events(self):
        subprocess.run([sys.executable, "make_events.py"], cwd=ENG, check=True, capture_output=True)
        rules = detect.load_rules(os.path.join(ENG, "rules"))
        alerts, n = detect.run(rules, detect.load_events(os.path.join(ENG, "sample_events.jsonl")))
        self.assertEqual(n, 433)
        fired = sorted(a["rule"] for a in alerts)
        self.assertEqual(fired, sorted([
            "ssh-success-after-failures", "authorized-keys-modified", "cron-reverse-shell",
            "download-to-tmp", "shell-history-cleared", "sudo-failures-burst",
        ]))


if __name__ == "__main__":
    unittest.main()
