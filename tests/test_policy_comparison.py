import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parents[1]/'evaluation'))
from compare_policies import eligible
class PolicyComparisonTests(unittest.TestCase):
    def test_newer_verifier_requires_negotiation(self):
        self.assertEqual(eligible(-7,-6,24,24),dict(latest_only=False,designated=False,twilight=True,holder_carried=True))
    def test_designated_older_checkpoint_is_retained(self):
        self.assertTrue(eligible(-6,-7,24,24)['designated'])
    def test_disjoint_windows_do_not_preclude_holder_carried(self):
        r=eligible(-6,-30,24,24);self.assertFalse(r['twilight']);self.assertTrue(r['holder_carried'])
    def test_age_boundary_is_inclusive(self):
        self.assertTrue(all(eligible(-24,-24,24,24).values()))
        self.assertFalse(any(eligible(-25,-25,24,24).values()))
