import math,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'evaluation'))
from analytical_availability import probability,overlap,latest,enumerate_probability
from twilight.coverage import coverage

class CoverageAndAnalysis(unittest.TestCase):
    def test_directional_example(self):
        ids=lambda xs:[('issuer',i,str(i)) for i in xs]
        c=coverage(ids([8,9,10,11]),ids([10,11]))
        self.assertEqual((c.common,c.verifier,c.holder,c.jaccard),(2,1,.5,.5))
    def test_empty_and_duplicates(self):
        self.assertIsNone(coverage([],[]).jaccard)
        self.assertIsNone(coverage([],[('i',1,'r')]).holder)
        self.assertEqual(coverage([('i',1,'r')]*2,[('i',1,'r')]).jaccard,1)
    def test_exact_identity_and_scope(self):
        self.assertEqual(coverage([('i',1,'a')],[('i',1,'b')]).common,0)
        with self.assertRaises(ValueError): coverage([('i',1,'a')],[('j',1,'a')])
    def test_enumeration_and_latest(self):
        for q in (0,.1,.5,.9):
            for a in (-1,0,1,6,17):
                for k in (1,4,24):
                    for m in sorted({1,min(4,k),k}):
                        self.assertAlmostEqual(probability(q,k,m,a),enumerate_probability(q,k,m,a),places=12)
                    self.assertAlmostEqual(probability(q,k,1,a),latest(q,k,a),places=12)
    def test_unbounded_overlap_and_saturation(self):
        for k in (1,4,24):
            self.assertAlmostEqual(probability(.5,k,k,100),overlap(.5,k),places=12)
        q=math.exp(-1/6)
        for m in (1,4,18):
            self.assertAlmostEqual(probability(q,18,m,17),probability(q,48,m,17),places=12)
        self.assertEqual(probability(q,24,24,-1),0)
