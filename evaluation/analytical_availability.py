#!/usr/bin/env python3
"""Exact independent exponential model at publication boundaries.

For integer d/p, ceil(L/p)=X+1 almost surely with P(X=x)=(1-q)q^x.
Freshness permits X,Y <= A=floor(Delta/p)-d/p-1. The candidate has age
(d/p+1+max(X,Y))*p. Readiness requires Y-X <= m-1; overlap also X-Y <= k-1.
No clock errors, expiry failures, crypto, or measured connectivity.
"""
import csv,json,math,random
from pathlib import Path

def overlap(q,k):
    if not 0 <= q < 1 or k < 1: raise ValueError('invalid q or k')
    return 1-2*q**k/(1+q)

def probability(q,k,m,a):
    if not 0 <= q < 1 or not 1 <= m <= k: raise ValueError('invalid parameters')
    if a < 0: return 0.0
    # Sum over holder lag X; verifier Y lies in [X-k+1,X+m-1] intersect [0,A].
    return sum((1-q)*q**x * (q**max(0,x-k+1)-q**(min(a,x+m-1)+1)) for x in range(a+1))

def latest(q,k,a):
    # Independent derivation: y <= x <= y+k-1, with x <= A.
    return sum((1-q)*q**y*(q**y-q**(min(a,y+k-1)+1)) for y in range(a+1))

def enumerate_probability(q,k,m,a):
    return sum((1-q)**2*q**(x+y) for x in range(a+1) for y in range(a+1)
               if abs(x-y)<k and y-x<m)

def main():
    q=math.exp(-1/6); a=17; rows=[]
    old=list(csv.DictReader((Path(__file__).parent/'witness-retention.csv').open()))
    for k in (1,4,24,48):
        for m in sorted({1,min(4,k),k}):
            exact=probability(q,k,m,a)
            assert abs(exact-enumerate_probability(q,k,m,a))<1e-12
            if m==1: assert abs(exact-latest(q,k,a))<1e-12
            rng=random.Random(20271016); trials=100000
            n=sum(abs(x-y)<k and y-x<m and max(x,y)<=a
                  for x,y in ((math.ceil(rng.expovariate(1/6))-1,math.ceil(rng.expovariate(1/6))-1) for _ in range(trials)))
            assert abs(n/trials-exact)<0.006
            frozen=next((r['percent'] for r in old if r['model']=='exponential' and k==24 and int(r['evidence_epochs'])==m),'')
            rows.append(dict(k=k,m=m,q=q,A=a,analytical_probability=exact,
                             monte_carlo_trials=trials,monte_carlo_successes=n,frozen_percent=frozen))
    out=Path(__file__).parent/'analytical-results.csv'
    with out.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    print(json.dumps(rows,indent=2))
if __name__=='__main__': main()
