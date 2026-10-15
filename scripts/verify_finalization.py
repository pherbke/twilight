#!/usr/bin/env python3
"""Verify added evidence without replacing recorded measurements."""
import csv,hashlib,json,math,random,statistics,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'evaluation'),str(ROOT/'src')]
from analytical_availability import probability,enumerate_probability
from coverage_cases import generate
from simulate_availability import Scenario,lag_pair,newest_epoch_at

def rows(name):return list(csv.DictReader((ROOT/'evaluation'/name).open()))
for r in rows('analytical-results.csv'):
    q=float(r['q']);k,m,a=(int(r[x]) for x in ('k','m','A'))
    assert abs(probability(q,k,m,a)-float(r['analytical_probability']))<1e-14
    assert abs(enumerate_probability(q,k,m,a)-float(r['analytical_probability']))<1e-12
assert generate()==json.loads((ROOT/'evaluation/coverage-cases.json').read_text())
completion=rows('completion-results.csv');timing=rows('completion-timings.csv')
assert len(completion)==9 and sum(int(r['trials']) for r in completion)==9000
assert sum(int(r['VALID']) for r in completion)==len(timing)==6434
for r in completion:
    assert sum(int(r[k]) for k in ('AGREED','NO_COMMON_EPOCH','UNKNOWN_STALE','MISSING_WITNESS'))==int(r['trials'])
    assert r['AGREED']==r['VALID']
    rng=random.Random(int(r['seed']));scenario=Scenario(r['model'],6.,6.,24,24.)
    n=0
    for _ in range(int(r['trials'])):
        h,v=(-newest_epoch_at(6+l) for l in lag_pair(scenario,rng))
        n+=abs(h-v)<24 and max(h,v)<=24 and v-h<int(r['m'])
    assert n==int(r['VALID'])
env=json.loads((ROOT/'evaluation/COMPLETION_ENVIRONMENT.json').read_text())
for file,digest in env['source_hashes'].items():
    assert hashlib.sha256((ROOT/file).read_bytes()).hexdigest()==digest,file
for key,column in [('presentation','presentation_us'),('verification','verification_us')]:
    values=sorted(float(r[column]) for r in timing)
    assert statistics.median(values)==env[key]['median_us']
    assert values[math.ceil(.95*len(values))-1]==env[key]['p95_us']
manifest=json.loads((ROOT/'evaluation/FINALIZATION_MANIFEST.json').read_text())
for file,digest in manifest.items():
    assert hashlib.sha256((ROOT/file).read_bytes()).hexdigest()==digest,file
print('Finalization evidence verified: nine analytical cases, coverage counterexamples, 9000 attempts/6434 completions, timing quantiles and source hashes.')
