#!/usr/bin/env python3
"""Audit executable Lean selection and compare concrete results with Python.

Conflict admission is an external Boolean gate, independently constructed below.
This is differential testing, not a proof of Python refinement or cryptography.
"""
import csv
import hashlib
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT/'src'))
from twilight.agreement import agree_epoch
from twilight.model import Checkpoint, EpochOffer, FreshnessPolicy

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
def tick(t): return int((t-BASE).total_seconds())
def lc(c):
    return f'({{ issuer := {c.issuer}, epoch := {c.epoch}, root := {c.root}, issued := ({tick(c.issued_at)}), expires := ({tick(c.expires_at)}) }} : TwilightExact.Checkpoint)'
def cp(issuer, epoch, root, issued, expires):
    return Checkpoint(str(issuer), epoch, str(root), BASE+timedelta(seconds=issued), BASE+timedelta(seconds=expires))
def offer(ids, age=10, deadline=10):
    return EpochOffer('1', tuple(ids), BASE, FreshnessPolicy(timedelta(seconds=age)), timedelta(seconds=deadline), b'x'*16, 'formal-check', ('test',))
def lo(o):
    ids = ', '.join(f'({i}, {e}, {r})' for i,e,r in o.acceptable)
    return f'({{ issuer := 1, accepted := [{ids}], time := 0, deadline := {tick(o.expires_at)}, age := {int(o.policy.max_age.total_seconds())} }} : TwilightExact.Offer)'

examples=[]
counts=Counter()
def case(xs, o, now, ready):
    # Independent gate: no two observed identities may disagree at issuer/epoch.
    ids=list(o.acceptable)+[c.identity for c in xs]
    gate=all(i!=j or e!=f or r==s for i,e,r in ids for j,f,s in ids)
    result=agree_epoch(xs,o,BASE+timedelta(seconds=now),evidence_ready=lambda c:c in ready)
    counts[result.decision.value]+=1
    expected='none' if result.checkpoint is None else f'some {lc(result.checkpoint)}'
    ready_list='['+', '.join(lc(c) for c in ready)+']'
    holder='['+', '.join(lc(c) for c in xs)+']'
    examples.append(f'example : TwilightExact.select {lo(o)} ({now}) (fun c => decide (c ∈ {ready_list})) {str(gate).lower()} {holder} = {expected} := by decide')

rng=random.Random(20261014)
for n in range(512):
    xs=[cp(rng.choice([1,1,2]), e, 100+e, -rng.randrange(21), rng.randrange(1,21)) for e in rng.sample(range(8),rng.randrange(9))]
    ids=[('1',e,str(100+e)) for e in rng.sample(range(8),rng.randrange(9))]
    if n%13==0 and xs:
        c=xs[0];xs.append(cp(int(c.issuer),c.epoch,int(c.root)+1000,tick(c.issued_at),tick(c.expires_at)))
    case(xs,offer(ids,rng.choice([1,5,10,20]),rng.choice([1,5,10])),rng.randrange(12),[c for c in xs if rng.choice([True,False])])
# Explicit boundary/readiness subsets, first-on-tie and different issuance ordering.
for issued in (-11,-10,0,1):
    for now in (0,1,10,11):
        for mode in range(4):
            a=cp(1,3,103,issued,20);b=cp(1,3,103,issued,21)
            xs=[a,b,cp(1,2,102,-5,20)]
            case(xs,offer([a.identity,xs[2].identity]),now,[c for k,c in enumerate(xs) if mode&(1<<(k%2))])
for xs in ([cp(1,3,103,-5,20),cp(1,3,103,-2,20)], [cp(1,3,103,-2,20),cp(1,3,103,-5,20)]):
    case(xs,offer([xs[0].identity]),0,xs)
# Receipt guard cases: independent integer predicate, not Python correspondence.
receipt_cases=0
for now in (0,1,5,10,11):
    for epsilon,rho in ((0,0),(1,0),(0,1),(1,2),(-1,0)):
        for auth in (False,True):
            for proof in (False,True):
                c=cp(1,3,103,-5,20);o=offer([c.identity])
                expected=auth and proof and 0<=now<=10 and epsilon>=0 and rho>=0 and -5<=now-epsilon-rho and now+epsilon+rho<=20 and now+5+epsilon+rho<=10
                examples.append(f'example : TwilightExact.accept {lo(o)} ({now}) ({epsilon}) ({rho}) {lc(c)} {str(auth).lower()} {str(proof).lower()} = {str(expected).lower()} := by decide')
                receipt_cases+=1

version=subprocess.check_output(['lean','--version'],cwd=HERE,text=True).strip()
assert 'version 4.35.0,' in version
logs=[]
modules = ('Twilight.lean', 'ExactSelection.lean', 'DenialMemory.lean')
named_theorems = 0
for name in modules:
    text=(HERE/name).read_text()
    assert not re.search(r'\b(sorry|admit|axiom|unsafe)\b',text),name
    named_theorems += len(re.findall(r'^theorem ', text, re.M))
    run=subprocess.run(['lean','-DwarningAsError=true',name],cwd=HERE,text=True,capture_output=True,check=True)
    for dep in re.findall(r'depends on axioms: \[([^]]*)\]',run.stdout):
        assert set(dep.split(', ')) <= {'propext','Classical.choice','Quot.sound'},dep
    assert 'sorryAx' not in run.stdout
    logs.append(run.stdout)
with tempfile.TemporaryDirectory(prefix='twilight-exact-') as tmp:
    p=Path(tmp)/'Examples.lean'
    p.write_text((HERE/'ExactSelection.lean').read_text()+'\n'+'\n'.join(examples)+'\n')
    run=subprocess.run(['lean','-DwarningAsError=true',str(p)],cwd=HERE,text=True,capture_output=True)
    if run.returncode:
        print(run.stdout);print(run.stderr);raise SystemExit(run.returncode)
# Each order is an independent verifier run. The input is the recorded receipt
# outcome. The expected output is the separately recorded service decision.
denial_fixtures = {
    'denial-memory-20261125': 'selected_epoch',
    'ordinary-cache-20261125': 'selected',
}
status_tags = {'VALID': 'valid', 'REVOKED': 'revoked'}
decision_tags = {'ALLOW': 'allow', 'DENY_REVOKED': 'denyRevoked',
                 'DENY_REMEMBERED': 'denyRemembered', 'DEFER': 'defer'}
indices = {'target': 94567, 'control': 94566}
traces = {}
for fixture, epoch_column in denial_fixtures.items():
    with (ROOT/'evaluation'/fixture/'recorded/decisions.csv').open() as stream:
        for row in csv.DictReader(stream):
            if row['policy'] != 'credential_denial':
                continue
            status = row['status']
            if status == 'UNKNOWN_STALE':
                observation = '.unverified'
            else:
                index = indices[row['credential']]
                epoch = int(row[epoch_column])
                observation = f'.{status_tags[status]} ⟨1, {index}⟩ {epoch}'
            trace = traces.setdefault((fixture, row.get('order')), [])
            trace.append((observation, decision_tags[row['service']]))
assert sorted(map(len, traces.values())) == [10, 16, 16]

denial_examples = []
for number, trace in enumerate(traces.values()):
    denial_examples.extend([f'namespace Trace{number}', 'def state0 : Memory := []'])
    for step, (observation, decision) in enumerate(trace):
        denial_examples.extend([
            f'def obs{step} : Observation := {observation}',
            f'example : decideAccess state{step} obs{step} = .{decision} := by decide',
            f'def state{step+1} := remember state{step} obs{step}',
        ])
    denial_examples.append(f'end Trace{number}')
with tempfile.TemporaryDirectory(prefix='twilight-denial-') as tmp:
    path = Path(tmp)/'DenialExamples.lean'
    path.write_text((HERE/'DenialMemory.lean').read_text() + '\nopen TwilightDenial\n'
                    + '\n'.join(denial_examples) + '\n')
    subprocess.run(['lean', '-DwarningAsError=true', str(path)], cwd=HERE, check=True,
                   stdout=subprocess.DEVNULL)

build=subprocess.run(['lake','build'],cwd=HERE,text=True,capture_output=True,check=True)
(HERE/'lake-build.log').write_text(build.stdout+build.stderr)
(HERE/'axiom-audit.log').write_text(''.join(logs))
files = ['formal/lean/' + name for name in modules]
files.extend('evaluation/' + name + '/recorded/decisions.csv' for name in denial_fixtures)
files.extend(['formal/lean/check_exact.py', 'formal/lean/lean-toolchain',
              'formal/lean/lakefile.toml', 'src/twilight/agreement.py', 'src/twilight/model.py'])
audited = re.compile(r"^'[^']+' (?:depends on axioms|does not depend on any axioms)", re.M)
report = dict(
    lean_version=version,
    named_theorems=named_theorems,
    main_theorems=sum(len(audited.findall(log)) for log in logs),
    denial_service_decisions=sum(map(len, traces.values())),
    admitted_proofs=0,
    custom_axioms=0,
    allowed_foundational_axioms=['propext', 'Classical.choice', 'Quot.sound'],
    python_selector_cases=sum(counts.values()),
    python_outcomes=dict(counts),
    receipt_guard_cases=receipt_cases,
    generated_examples_sha256=hashlib.sha256('\n'.join(examples).encode()).hexdigest(),
    source_hashes={f: hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files},
    scope=('Lean executable list selector, receipt guard and permanent per-assignment denial '
           'over finite encounter traces. Conflict/authentication admission is external. '
           'Concrete Python comparisons are not a refinement proof. Proof adapter soundness, '
           'canonical metadata binding, clocks, replay state, cache persistence and '
           'cryptography remain external.'),
)
(HERE/'exact-validation.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
