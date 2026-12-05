import json
import os
import stat
import unittest
from unittest import mock

from helpers import Clock, private_dir
import source_blocks as sb


class SourceBlocksTests(unittest.TestCase):
    def setUp(self):
        self.d = private_dir()
        self.path = os.path.join(self.d, "blocks.json")
        self.clock = Clock()
        self.s = sb.SourceBlocks(self.path, never_block=["10.0.0.0/24"], model_per_hour=3, clock=self.clock)

    def test_model_block_is_capped_at_15_minutes(self):
        r = self.s.add("model", "203.0.113.5", 99999)
        self.assertEqual(r["expires_at"], int(self.clock.t + sb.MODEL_MAX))

    def test_model_extensions_cannot_stack_past_creation_plus_cap(self):
        self.s.add("model", "203.0.113.5", 900)
        self.clock.advance(600)
        r = self.s.add("model", "203.0.113.5", 900)
        self.assertEqual(r["expires_at"], int(self.clock.t - 600 + sb.MODEL_MAX))

    def test_approved_block_is_capped_at_6_hours(self):
        r = self.s.add("approved", "203.0.113.5", 10 ** 7)
        self.assertEqual(r["expires_at"], int(self.clock.t + sb.APPROVED_MAX))

    def test_never_block_list_is_refused(self):
        with self.assertRaises(sb.Refused) as c:
            self.s.add("approved", "10.0.0.7", 60)
        self.assertEqual(c.exception.code, "never_block")

    def test_model_and_approval_cannot_lift_a_block(self):
        self.s.add("model", "203.0.113.5", 900)
        for role in ("model", "approved"):
            with self.assertRaises(sb.Refused) as c:
                self.s.remove(role, "203.0.113.5")
            self.assertEqual(c.exception.code, "role_cannot_unblock")
        self.assertTrue(self.s.is_blocked("203.0.113.5"))

    def test_admin_can_lift_but_not_create(self):
        self.s.add("model", "203.0.113.5", 900)
        self.assertFalse(self.s.remove("admin", "203.0.113.5")["blocked"])
        with self.assertRaises(sb.Refused):
            self.s.add("admin", "203.0.113.6", 60)

    def test_a_block_is_never_shortened(self):
        self.s.add("approved", "203.0.113.5", 3600)
        r = self.s.add("model", "203.0.113.5", 60)
        self.assertEqual(r["role"], "approved")
        self.assertEqual(r["expires_at"], int(self.clock.t + 3600))

    def test_model_rate_cap(self):
        for i in range(3):
            self.s.add("model", f"203.0.113.{i + 1}", 60)
        with self.assertRaises(sb.Refused) as c:
            self.s.add("model", "203.0.113.9", 60)
        self.assertEqual(c.exception.code, "model_rate_cap")

    def test_bad_addresses_and_ttls(self):
        for ip in ("::1", "203.0.113.05", " 203.0.113.5", "203.0.113.5/32", "host.example", 5, None):
            with self.assertRaises(sb.Refused):
                self.s.add("model", ip, 60)
        for ttl in (0, -5, True, "60", 1.5):
            with self.assertRaises(sb.Refused):
                self.s.add("model", "203.0.113.5", ttl)

    def test_expiry(self):
        self.s.add("model", "203.0.113.5", 60)
        self.clock.advance(61)
        self.assertFalse(self.s.is_blocked("203.0.113.5"))
        self.s.reap()
        self.assertEqual(json.load(open(self.path))["blocks"], {})

    def test_state_file_is_owner_only_and_reloads(self):
        self.s.add("model", "203.0.113.5", 600)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        again = sb.SourceBlocks(self.path, clock=self.clock)
        self.assertTrue(again.is_blocked("203.0.113.5"))

    def test_corrupt_state_trips_and_refuses_model_blocks(self):
        with open(self.path, "w") as fh:
            fh.write("{not json")
        os.chmod(self.path, 0o600)
        s = sb.SourceBlocks(self.path, clock=self.clock)
        self.assertTrue(s.tripped)
        with self.assertRaises(sb.Refused) as c:
            s.add("model", "203.0.113.5", 60)
        self.assertEqual(c.exception.code, "tripped")
        self.assertEqual(open(self.path).read(), "{not json")

    def test_persist_failure_rolls_back(self):
        with mock.patch("fileio.write_json_atomic", side_effect=OSError("disk full")):
            with self.assertRaises(sb.Refused) as c:
                self.s.add("model", "203.0.113.5", 60)
        self.assertEqual(c.exception.code, "persist_failed")
        self.assertFalse(self.s.is_blocked("203.0.113.5"))


if __name__ == "__main__":
    unittest.main()
