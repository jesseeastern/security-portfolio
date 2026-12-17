import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ADV = os.path.join(HERE, "..", "advisories", "PACG-2026-001")


class AdvisoryTests(unittest.TestCase):
    def _poc(self, target):
        return subprocess.run([sys.executable, "poc.py", target], cwd=ADV,
                              capture_output=True, text=True, timeout=60)

    def test_vulnerable_version_leaks(self):
        r = self._poc("vulnerable_app/fileserve.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("VULNERABLE", r.stdout)

    def test_fixed_version_refuses(self):
        r = self._poc("fixed_app/fileserve.py")
        self.assertEqual(r.returncode, 0)
        self.assertIn("not vulnerable", r.stdout)
        self.assertIn("control request for report.txt: 200 OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
