import math
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
from analytical_availability import probability
from compare_policies import eligible
from plot_analytical_curves import curve_rows, policy_probabilities, regression_checks


class AnalyticalCurveTests(unittest.TestCase):
    def test_policy_events_match_enumeration(self):
        for mean_lag in (1, 6, 24):
            decay = math.exp(-1 / mean_lag)
            for retained in (1, 4, 24):
                exact = policy_probabilities(mean_lag, retained)
                totals = dict(designated=0.0, twilight=0.0)
                for holder_lag in range(18):
                    for verifier_lag in range(18):
                        weight = (1 - decay) ** 2 * decay ** (holder_lag + verifier_lag)
                        events = eligible(-7 - holder_lag, -7 - verifier_lag, retained, 24)
                        for policy in totals:
                            totals[policy] += weight * events[policy]
                for policy in totals:
                    self.assertAlmostEqual(totals[policy], exact[policy], places=12)

    def test_carried_uses_only_holder_freshness(self):
        for mean_lag in (1, 6, 24):
            decay = math.exp(-1 / mean_lag)
            expected = sum((1 - decay) * decay ** lag for lag in range(18))
            self.assertAlmostEqual(policy_probabilities(mean_lag)["holder_carried"], expected)

    def test_ordering_and_empty_age_budget(self):
        for mean_lag in (1, 6, 24):
            values = list(policy_probabilities(mean_lag).values())
            self.assertEqual(values, sorted(values))
            self.assertEqual(list(policy_probabilities(mean_lag, age_periods=-1).values()), [0, 0, 0])
        with self.assertRaises(ValueError):
            policy_probabilities(0)

    def test_integer_evidence_and_saturation(self):
        policies, evidence = curve_rows()
        self.assertEqual(len(policies), 693)
        self.assertEqual(len(evidence), 72)
        for mean_lag in (1, 6, 24):
            selected = [row for row in evidence if row["mean_lag_hours"] == mean_lag]
            self.assertEqual([row["evidence_depth"] for row in selected], list(range(1, 25)))
            values = [row["probability"] for row in selected]
            self.assertEqual(values, sorted(values))
            self.assertTrue(all(abs(value - values[17]) < 1e-12 for value in values[17:]))
            self.assertAlmostEqual(values[0], probability(math.exp(-1 / mean_lag), 24, 1, 17))

    def test_recorded_comparison_does_not_hide_interval_miss(self):
        checks = regression_checks()
        self.assertEqual(len(checks), 3)
        twilight = next(row for row in checks if row["policy"] == "twilight")
        self.assertFalse(twilight["inside_recorded_pointwise_95_interval"])
        self.assertLess(abs(twilight["difference_percentage_points"]), 0.31)
