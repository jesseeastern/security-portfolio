import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CTF = os.path.join(HERE, "..", "ctf")


def run(cwd, *args):
    return subprocess.run([sys.executable, *args], cwd=cwd, capture_output=True, text=True, timeout=120)


class CTFTests(unittest.TestCase):
    def test_01_repeating_xor(self):
        d = os.path.join(CTF, "01_repeating_xor")
        self.assertEqual(run(d, "make_challenge.py").returncode, 0)
        out = run(d, "solve.py", "challenge.bin").stdout
        self.assertIn("key: b'm0nct0n'", out)
        self.assertIn("FLAG{repeating_xor_is_not_encryption}", out)

    def test_02_hidden_exfil(self):
        d = os.path.join(CTF, "02_hidden_exfil")
        self.assertEqual(run(d, "make_challenge.py").returncode, 0)
        out = run(d, "solve.py", "dns.log").stdout
        self.assertIn("suspect domain: cdn-metrics-sync.xyz", out)
        self.assertIn("FLAG{dns_is_a_covert_channel}", out)

    def test_03_obfuscated_python(self):
        d = os.path.join(CTF, "03_obfuscated_python")
        # Rebuild for the running interpreter, since marshal is version bound.
        self.assertEqual(run(d, "make_challenge.py").returncode, 0)
        out = run(d, "solve.py", "crackme.py").stdout
        self.assertIn("FLAG{static_beats_dynamic_when_it_is_this_small}", out)
        check = run(d, "crackme.py", "FLAG{static_beats_dynamic_when_it_is_this_small}")
        self.assertIn("correct", check.stdout)


if __name__ == "__main__":
    unittest.main()
