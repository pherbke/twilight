#!/usr/bin/env python3
"""Check frozen file hashes and study invariants; optionally replay the simulation."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from generate_paper_results import RESTART_STUDY, restart_rows

ROOT=Path(__file__).resolve().parents[1]

def check_restart_study():
    recorded = RESTART_STUDY / 'recorded'
    manifest = json.loads((recorded / 'manifest.json').read_text())
    for base, field in ((ROOT, 'input_sha256'), (recorded, 'output_sha256')):
        for name, expected in manifest[field].items():
            if hashlib.sha256((base / name).read_bytes()).hexdigest() != expected:
                raise ValueError(f'Three-credential study hash mismatch for {name}.')
    restart_rows()
    with tempfile.TemporaryDirectory(prefix='twilight-three-credential-') as tmp:
        output = Path(tmp) / 'replay'
        subprocess.run(
            [sys.executable, str(RESTART_STUDY / 'experiment.py'), '--replay',
             str(recorded / 'transcripts.json'), '--output', str(output)],
            check=True,
        )
        for name in ('decisions.csv', 'retention_rows.tex', 'transcripts.json'):
            if (output / name).read_bytes() != (recorded / name).read_bytes():
                raise ValueError(f'Three-credential transcript replay differs in {name}.')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--reproduce',action='store_true')
    args=parser.parse_args()
    manifest=json.loads((ROOT/'evaluation/EVIDENCE_MANIFEST.json').read_text())
    for name,digest in manifest['files'].items():
        actual=hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
        if actual!=digest: raise SystemExit('Hash mismatch: '+name)
    with (ROOT/'evaluation/availability-results.csv').open(newline='') as f:
        rows=list(csv.DictReader(f))
    assert len(rows)==324
    assert sum(int(r['trials']) for r in rows)==32_400_000
    keys={(r['lag_model'],r['offline_hours'],r['mean_sync_hours'],r['retained_epochs'],r['max_age_hours']) for r in rows}
    assert len(keys)==324
    for r in rows:
        total=sum(float(r[k]) for k in ('agreed_percent','no_common_percent','unknown_stale_percent'))
        assert abs(total-100)<0.002
        assert float(r['agreed_ci95_low'])<=float(r['agreed_percent'])<=float(r['agreed_ci95_high'])
    with (ROOT/'evaluation/policy-comparison.csv').open(newline='') as f:
        paired=list(csv.DictReader(f))
    assert len(paired)==12
    for model in ('exponential','lognormal','correlated'):
        group={r['policy']:r for r in paired if r['model']==model}
        assert len(group)==4
        assert len({r['scenario_seed'] for r in group.values()})==1
        assert all(int(r['trials'])==100000 and int(r['retained'])==24 for r in group.values())
        rates=[float(group[p]['percent']) for p in ('latest_only','designated','twilight','holder_carried')]
        assert rates==sorted(rates)
        old=next(r for r in rows if r['lag_model']==model and float(r['offline_hours'])==6 and float(r['mean_sync_hours'])==6 and int(r['retained_epochs'])==24 and float(r['max_age_hours'])==24)
        assert float(old['agreed_percent'])==rates[2]
    sizes=json.loads((ROOT/'evaluation/evidence-sizes.json').read_text())
    assert sizes['signed_body_bytes']==sizes['canonical_body_bytes']+sizes['raw_signature_bytes']
    assert sizes['retained_24_signed_bodies_bytes']==24*sizes['signed_body_bytes']
    assert sizes['retained_24_decoded_lists_bytes']==24*sizes['decoded_list_bytes']
    with (ROOT/'evaluation/witness-retention.csv').open(newline='') as f:
        history_rows=list(csv.DictReader(f))
    assert len(history_rows)==9
    for model in ('exponential','lognormal','correlated'):
        group=sorted((r for r in history_rows if r['model']==model),key=lambda r:int(r['evidence_epochs']))
        counts=[int(r['usable_agreements']) for r in group]
        assert counts==sorted(counts)
        reference=next(r for r in paired if r['model']==model and r['policy']=='twilight')
        assert counts[-1]==int(reference['successes'])
        for r in group:
            assert r['scenario_seed']==reference['scenario_seed']
            assert int(r['root_agreements'])==counts[-1]
            assert int(r['usable_agreements'])+int(r['unavailable_evidence'])==counts[-1]
    sys.path.insert(0,str(ROOT/'evaluation'))
    from historical_witnesses import history_fixture,retention_rows
    assert history_fixture()==json.loads((ROOT/'evaluation/historical-witnesses.json').read_text())
    assert [{k:str(v) for k,v in r.items()} for r in retention_rows()]==history_rows
    from summarize_witness_retention import generate
    with (ROOT/'evaluation/witness-conditional.csv').open(newline='') as f:
        conditional=list(csv.DictReader(f))
    assert [{k:str(v) for k,v in r.items()} for r in generate()]==conditional
    environment=json.loads((ROOT/'evaluation/WITNESS_MEASUREMENT_ENVIRONMENT.json').read_text())
    for name,digest in environment['source_hashes'].items():
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest
    for filename in environment['active_results']:
        with (ROOT/filename).open(newline='') as f:
            measurements=list(csv.DictReader(f))
        assert len(measurements)==(4 if 'core' in filename else 1)
        for row in measurements:
            for key in row:
                if 'median_us' in key:
                    assert 0<float(row[key])<=float(row[key.replace('median','p95')])
    if args.reproduce:
        with tempfile.TemporaryDirectory(prefix='twilight-reproduction-') as tmp:
            output=Path(tmp)/'availability.csv'
            subprocess.run([sys.executable,str(ROOT/'evaluation/simulate_availability.py'),'--output',str(output)],check=True)
            assert output.read_bytes()==(ROOT/'evaluation/availability-results.csv').read_bytes(), 'Simulation differs'
    check_restart_study()
    print('Evidence verified: hashes, 324 scenarios, 32.4M trials, paired policies, historical-witness reproduction, size accounting and three-credential restart replay'+('; full simulation reproduced byte-for-byte' if args.reproduce else ''))

if __name__=='__main__': main()
