import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "crypto", "mt19937_recovery"))
import recover_mt  # noqa: E402


class MTTests(unittest.TestCase):
    def test_untemper_inverts_temper(self):
        rng = random.Random(1)
        for _ in range(2000):
            v = rng.getrandbits(32)
            self.assertEqual(recover_mt.untemper(recover_mt.temper(v)), v)

    def test_temper_matches_python(self):
        # Python's getrandbits(32) output is temper(state word). After
        # cloning, the clone's state words should temper to the observed outputs.
        victim = random.Random(99)
        outs = [victim.getrandbits(32) for _ in range(624)]
        clone = recover_mt.clone_from_outputs(outs)
        state = clone.getstate()[1][:624]
        self.assertEqual([recover_mt.temper(w) for w in state], outs)

    def test_clone_predicts_future(self):
        victim = random.Random(2026)
        outs = [victim.getrandbits(32) for _ in range(624)]
        clone = recover_mt.clone_from_outputs(outs)
        for _ in range(1000):
            self.assertEqual(victim.getrandbits(32), clone.getrandbits(32))
        self.assertEqual(victim.random(), clone.random())
        self.assertEqual(victim.randint(0, 10**6), clone.randint(0, 10**6))

    def test_wrong_count_rejected(self):
        with self.assertRaises(ValueError):
            recover_mt.clone_from_outputs([1, 2, 3])


if __name__ == "__main__":
    unittest.main()
