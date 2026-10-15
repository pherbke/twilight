import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('paper_results', ROOT / 'scripts/generate_paper_results.py')
PAPER_RESULTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PAPER_RESULTS)


class PaperResultsTests(unittest.TestCase):
    def test_wilson_intervals_contain_estimates(self):
        for successes, trials in [(489, 1000), (650, 1000), (902, 1000), (49382, 100000)]:
            with self.subTest(successes=successes, trials=trials):
                low, high = PAPER_RESULTS.wilson_bounds(successes, trials)
                self.assertLess(low, 100 * successes / trials)
                self.assertGreater(high, 100 * successes / trials)
                self.assertGreaterEqual(low, 0)
                self.assertLessEqual(high, 100)

    def test_wilson_reference_and_sample_size(self):
        low, high = PAPER_RESULTS.wilson_bounds(500, 1000)
        self.assertAlmostEqual(low, 46.90695, places=4)
        self.assertAlmostEqual(high, 53.09305, places=4)
        larger_low, larger_high = PAPER_RESULTS.wilson_bounds(50000, 100000)
        self.assertLess(larger_high - larger_low, high - low)

    def test_plot_outcomes_partition_recorded_trials(self):
        rows = PAPER_RESULTS.rows('availability-results.csv')
        for row in rows:
            total = sum(float(row[key]) for key in ['agreed_percent', 'no_common_percent', 'unknown_stale_percent'])
            self.assertAlmostEqual(total, 100, places=3)
        output = PAPER_RESULTS.generated()['tables.tex']
        self.assertIn(r'\newcommand{\twReadyIntervals}', output)
        self.assertIn(r'\newcommand{\twCompletedIntervals}', output)
        self.assertIn(r'\newcommand{\twOverlapPercent}{90.5}', output)


if __name__ == '__main__':
    unittest.main()
