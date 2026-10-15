#!/usr/bin/env python3
"""Derived denominators; no additional random draws or proof execution."""
import argparse,csv
from pathlib import Path
ROOT=Path(__file__).resolve().parent

def generate():
    with (ROOT/'witness-retention.csv').open(newline='') as f:
        source=list(csv.DictReader(f))
    rows=[]
    for r in source:
        n=int(r['trials']);shared=int(r['root_agreements']);ready=int(r['usable_agreements'])
        rows.append(dict(model=r['model'],root_epochs=r['root_epochs'],evidence_epochs=r['evidence_epochs'],
            encounters=n,fresh_shared=shared,evidence_ready=ready,missing_witness=shared-ready,
            overall_ready_percent=f'{100*ready/n:.3f}',conditional_ready_percent=f'{100*ready/shared:.3f}',
            conditional_missing_percent=f'{100*(shared-ready)/shared:.3f}'))
    return rows

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,default=ROOT/'reruns/witness-conditional.csv');a=p.parse_args();a.output.parent.mkdir(parents=True,exist_ok=True)
    rows=generate()
    with a.output.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    print(a.output)
