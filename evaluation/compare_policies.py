#!/usr/bin/env python3
"""Paired policy counterfactual; reuses each recorded k=24 scenario's draws.
All policies retain k=24. Designated offers only V's latest checkpoint;
Twilight permits the exact intersection. Holder-carried changes authorization.
No cryptography, transport, expiry failures or real-world traces are simulated.
"""
import argparse,csv,hashlib,random
from pathlib import Path
from simulate_availability import Scenario,lag_pair,newest_epoch_at,wilson

def eligible(h,v,k,age):
    fresh=lambda e:-e<=age
    return {'latest_only': h==v and fresh(v),
            'designated':h-k+1<=v<=h and fresh(v),
            'twilight':abs(h-v)<k and fresh(min(h,v)),
            'holder_carried':fresh(h)}

def generate():
    rows=[]
    for model in ('exponential','lognormal','correlated'):
        s=Scenario(model,6.0,6.0,24,24.0)
        key=f'2027:{model}:6.0:6.0:24:24.0'
        seed=int.from_bytes(hashlib.sha256(key.encode()).digest()[:8],'big');rng=random.Random(seed)
        counts={p:0 for p in eligible(-1,-1,24,24)}
        for _ in range(100000):
            hl,vl=lag_pair(s,rng);h=newest_epoch_at(6+hl);v=newest_epoch_at(6+vl)
            flags=eligible(h,v,24,24)
            assert flags['latest_only']<=flags['designated']<=flags['twilight']<=flags['holder_carried']
            for p,value in flags.items():counts[p]+=value
        for policy,n in counts.items():
            lo,hi=wilson(n,100000)
            rows.append(dict(model=model,policy=policy,scenario_seed=seed,trials=100000,retained=24,offline_hours=6,mean_lag_hours=6,max_age_hours=24,successes=n,percent=f'{n/1000:.3f}',ci95_low=f'{100*lo:.3f}',ci95_high=f'{100*hi:.3f}'))
    return rows

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,default=Path(__file__).parent/'reruns/policy-comparison.csv');a=p.parse_args();a.output.parent.mkdir(parents=True,exist_ok=True)
    rows=generate()
    with a.output.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    print(a.output)
