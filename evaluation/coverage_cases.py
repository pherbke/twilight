#!/usr/bin/env python3
"""Deterministic counterexamples: compatibility scores cannot establish safety."""
import json,sys
from dataclasses import asdict
from datetime import datetime,timedelta,timezone
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from twilight.coverage import coverage
from twilight.model import Checkpoint,EpochOffer,FreshnessPolicy
from twilight.agreement import agree_epoch

def generate():
    now=datetime(2026,1,2,tzinfo=timezone.utc)
    def cp(i,age=1):return Checkpoint('issuer',i,str(i),now-timedelta(hours=age),now+timedelta(days=1))
    rows=[]
    for name,h,v,ready in [('directional',[cp(i) for i in (8,9,10,11)],[cp(i) for i in (10,11)],True),
                          ('full_but_stale',[cp(1,25)],[cp(1,25)],True),
                          ('full_without_evidence',[cp(1)],[cp(1)],False),
                          ('single_fresh',[cp(1)],[cp(1)],True),
                          ('empty',[],[],True)]:
        offer=EpochOffer('issuer',tuple(c.identity for c in v),now,FreshnessPolicy(timedelta(hours=24)),timedelta(minutes=2),b'x'*32,'diagnostic',('fixture',))
        outcome=agree_epoch(h,offer,now,evidence_ready=lambda c:ready)
        rows.append(dict(case=name,**asdict(coverage([c.identity for c in h],offer.acceptable)),selection=outcome.decision.value))
    return rows
if __name__=='__main__':
    out=Path(__file__).parent/'coverage-cases.json';out.write_text(json.dumps(generate(),indent=2)+'\n');print(out)
