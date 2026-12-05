"""Adversarial tests for unchanged preparation/lookup semantics."""
from test_protocol import cp,NOW,offer
from twilight import CheckpointStore,RollbackError,EquivocationError,GapError,agree_epoch
import unittest
class StateTransitionTests(unittest.TestCase):
    def test_historical_lookup_does_not_lower_mark(self):
        s=CheckpointStore();a=cp(4,'r4');s.observe(a);s.observe(cp(5,'r5',previous='r4'))
        self.assertEqual(agree_epoch(s.checkpoints(a.issuer),offer(a),NOW).checkpoint,a)
        self.assertEqual(s.high_water(a.issuer),5)
    def test_authorized_gap_does_not_authorize_backfill(self):
        s=CheckpointStore();a=cp(5,'r5');s.observe(a)
        with self.assertRaises(RollbackError):s.observe(cp(4,'r4'),gap_authorized=True)
        self.assertEqual(s.checkpoints(a.issuer),(a,))
    def test_rejected_forward_gap_is_atomic(self):
        s=CheckpointStore();a=cp(5,'r5');s.observe(a)
        with self.assertRaises(GapError):s.observe(cp(7,'r7'))
        self.assertEqual(s.high_water(a.issuer),5);self.assertEqual(s.checkpoints(a.issuer),(a,))
    def test_historical_conflict_precedes_rollback(self):
        s=CheckpointStore();s.observe(cp(4,'r4'));s.observe(cp(5,'r5',previous='r4'))
        with self.assertRaises(EquivocationError):s.observe(cp(4,'fork'))
    def test_duplicate_current_is_idempotent(self):
        s=CheckpointStore();a=cp(5,'r5');s.observe(a);s.observe(a)
        self.assertEqual(s.checkpoints(a.issuer),(a,));self.assertEqual(s.high_water(a.issuer),5)
