import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]/'evaluation'))
from historical_witnesses import StatusTree, verify_path, usable_epoch, history_fixture

class HistoricalWitnessTests(unittest.TestCase):
    def test_sparse_tree_matches_dense_reference(self):
        from historical_witnesses import leaf, branch
        revoked = {0, 3, 7}
        nodes = [leaf(int(i in revoked)) for i in range(8)]
        while len(nodes) > 1:
            nodes = [branch(nodes[i], nodes[i+1]) for i in range(0, len(nodes), 2)]
        tree = StatusTree(revoked, 3)
        self.assertEqual(tree.root, nodes[0])
        for i in range(8):
            self.assertTrue(verify_path(tree.root, i, int(i in revoked), tree.path(i), 3))

    def test_historical_nonrevocation_survives_later_update_only_at_old_root(self):
        old = StatusTree({1}, 3); new = StatusTree({1, 2}, 3)
        self.assertTrue(verify_path(old.root, 2, 0, old.path(2), 3))
        self.assertFalse(verify_path(new.root, 2, 0, old.path(2), 3))
        self.assertTrue(verify_path(new.root, 2, 1, new.path(2), 3))
        self.assertFalse(verify_path(new.root, 2, 0, new.path(2), 3))

    def test_wrong_index_and_corrupted_path_rejected(self):
        tree = StatusTree({1}, 3); path = tree.path(0)
        self.assertFalse(verify_path(tree.root, 1, 0, path, 3))
        self.assertFalse(verify_path(tree.root, 0, 0, (bytes(32),)+path[1:], 3))
        self.assertFalse(verify_path(tree.root, 0, 0, path[:-1], 3))

    def test_roots_without_compatible_evidence_are_unusable(self):
        self.assertIsNone(usable_epoch(-7, -10, 24, 1, 24))
        self.assertEqual(usable_epoch(-7, -10, 24, 4, 24), -10)
        self.assertIsNone(usable_epoch(-7, -11, 24, 4, 24))

    def test_verifier_ahead_needs_only_holders_latest_evidence(self):
        self.assertEqual(usable_epoch(-10, -7, 24, 1, 24), -10)

    def test_evidence_does_not_override_freshness_or_disjoint_roots(self):
        self.assertEqual(usable_epoch(-24, -24, 24, 24, 24), -24)
        self.assertIsNone(usable_epoch(-25, -25, 24, 24, 24))
        self.assertIsNone(usable_epoch(-1, -25, 24, 24, 72))

    def test_evidence_window_nesting_exhaustively(self):
        for h in range(-35, 0):
            for v in range(-35, 0):
                flags = [usable_epoch(h, v, 24, m, 24) is not None for m in (1, 4, 24)]
                self.assertEqual(flags, sorted(flags))

    def test_real_history_and_signed_list_fixture(self):
        result = history_fixture()
        self.assertEqual(len({r['merkle_root'] for r in result['snapshots']}), 24)
        self.assertEqual([r['target_status'] for r in result['snapshots']], [0]*23+[1])
        self.assertEqual(result['old_paths_rejected_at_final_root'], 23)
        self.assertEqual(result['storage'][-1]['merkle_sibling_bytes'], 24*17*32)

    def test_invalid_retention_rejected(self):
        for m in (0, 25):
            with self.assertRaises(ValueError):
                usable_epoch(-7, -10, 24, m, 24)
