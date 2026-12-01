"""Unit tests for lease TTL countdown math.

100% Python Standard Library — Zero External Dependencies.
"""

from __future__ import annotations

import unittest

from agent_policy_auditor.broker import lease_seconds_remaining


class TestLeaseSecondsRemaining(unittest.TestCase):
    def test_exact_countdown(self):
        self.assertEqual(lease_seconds_remaining({"expires_at": 1100.0}, now=1000.0), 100)

    def test_fraction_truncates_down(self):
        self.assertEqual(lease_seconds_remaining({"expires_at": 1000.9}, now=1000.0), 0)

    def test_expired_clamps_to_zero(self):
        self.assertEqual(lease_seconds_remaining({"expires_at": 999.0}, now=1000.0), 0)

    def test_missing_expires_at_is_zero(self):
        self.assertEqual(lease_seconds_remaining({}, now=1000.0), 0)

    def test_garbage_never_raises(self):
        for bad in (None, "x", 42, {"expires_at": "soon"}, {"expires_at": None}):
            self.assertEqual(lease_seconds_remaining(bad, now=1000.0), 0)

    def test_object_with_attribute(self):
        class L:
            expires_at = 1060.0
        self.assertEqual(lease_seconds_remaining(L(), now=1000.0), 60)

    def test_defaults_to_wall_clock(self):
        import time
        out = lease_seconds_remaining({"expires_at": time.time() + 30})
        self.assertGreaterEqual(out, 29)
        self.assertLessEqual(out, 30)


if __name__ == "__main__":
    unittest.main()
