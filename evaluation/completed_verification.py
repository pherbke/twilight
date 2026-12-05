#!/usr/bin/env python3
"""Executed synthetic non-private encounters, not a network/mobile experiment.

Issuer signs holder key and index; holder signs full offer+checkpoint+credential;
verifier validates both, status, receipt age, and consumes the encounter.
All credentials have a clear bit. Missing evidence is deterministic newest-m
retention; no random cryptographic failures or network delays are introduced.
"""
import csv,hashlib,json,platform,random,statistics,sys,time
from pathlib import Path
from datetime import datetime,timedelta,timezone
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import cryptography
from twilight.presentation import *
from twilight.bitstring import issue_bitstring_checkpoint
from twilight.model import EpochOffer,FreshnessPolicy,Decision
from twilight.agreement import agree_epoch
from twilight.coverage import coverage
from simulate_availability import Scenario,lag_pair,newest_epoch_at

ROOT=Path(__file__).resolve().parents[1]
def key(label): return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())
def run():
    issuer,holder,verifier=(key('public-test-only-'+x) for x in ('issuer','holder','verifier'))
    now=datetime(2026,1,2,tzinfo=timezone.utc); anchor=10000
    credential=issue_credential(issuer,issuer='did:example:completion',holder_key=public_bytes(holder.public_key()),status_index=6,
        valid_from=now-timedelta(days=1),valid_until=now+timedelta(days=1))
    cache={};revoked={101*i for i in range(1298)}
    def snapshot(age):
        if age not in cache:
            cache[age]=issue_bitstring_checkpoint(issuer,issuer=credential.issuer,epoch=anchor-age,
                issued_at=now-timedelta(hours=age),expires_at=now+timedelta(days=1),revoked_indices=revoked)
        return cache[age]
    rows=[]; timing=[];sizes=[]
    for model in ('exponential','lognormal','correlated'):
        rng=random.Random(20271016); scenario=Scenario(model,6.,6.,24,24.)
        pairs=[tuple(-newest_epoch_at(6+l) for l in lag_pair(scenario,rng)) for _ in range(1000)]
        for m in (1,4,24):
            count={'AGREED':0,'NO_COMMON_EPOCH':0,'UNKNOWN_STALE':0,'MISSING_WITNESS':0,'VALID':0}
            cov=[]
            for trial,(ha,va) in enumerate(pairs):
                hw=[snapshot(a).checkpoint for a in range(ha,ha+24)]
                vi=tuple(snapshot(a).checkpoint.identity for a in range(va,va+24))
                offer=EpochOffer(credential.issuer,vi,now,FreshnessPolicy(timedelta(hours=24)),timedelta(minutes=2),
                    hashlib.sha256(f'public-fixture:{model}:{m}:{trial}'.encode()).digest(),'non-private-study',('bitstring-ed25519-v1',))
                c=coverage([cp.identity for cp in hw],vi);cov.append(c.jaccard)
                selection=agree_epoch(hw,offer,now,evidence_ready=lambda cp:cp.epoch>anchor-ha-m)
                count[selection.decision.value]+=1
                expected=abs(ha-va)<24 and max(ha,va)<=24 and va-ha<m
                assert expected==(selection.decision==Decision.AGREED)
                if not expected: continue
                cp=snapshot(anchor-selection.checkpoint.epoch)
                so=sign_offer(offer,verifier)
                start=time.perf_counter_ns();p=present(so,verifier.public_key(),credential,cp,holder);created=time.perf_counter_ns()
                result=Encounter(so).verify(p,issuer.public_key(),verifier.public_key(),now);end=time.perf_counter_ns()
                assert result=='VALID';count[result]+=1
                timing.append(dict(model=model,m=m,trial=trial,presentation_us=(created-start)/1000,verification_us=(end-created)/1000))
                # Exact explicit JSON framing of the response, raw signatures hex encoded.
                wire=encoded({'credential_body':credential.body().decode(),'credential_signature':credential.signature.hex(),
                    'checkpoint_body':cp.canonical_body().decode(),'checkpoint_signature':cp.signature.hex(),
                    'status_index':6,'offer_digest':p.evidence.offer_digest.hex(),'holder_signature':p.signature.hex()})
                sizes.append(len(wire))
            rows.append(dict(model=model,m=m,k=24,trials=1000,seed=20271016,**count,mean_jaccard=sum(cov)/len(cov)))
    for name,data in [('completion-results.csv',rows),('completion-timings.csv',timing)]:
        with (ROOT/'evaluation'/name).open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=data[0]);w.writeheader();w.writerows(data)
    def stats(k):
        values=sorted(x[k] for x in timing)
        return dict(n=len(values),median_us=statistics.median(values),p95_us=values[math.ceil(.95*len(values))-1])
    import math
    report=dict(scope='Synthetic non-private authenticated profile; one registry per issuer. No network, private proof, mobile or interoperability measurement.',
        python=platform.python_version(),platform=platform.platform(),cryptography=cryptography.__version__,warmups=0,
        presentation=stats('presentation_us'),verification=stats('verification_us'),response_bytes_min=min(sizes),response_bytes_max=max(sizes),
        source_hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__),*sorted((ROOT/'src/twilight').glob('*.py'))]})
    (ROOT/'evaluation/COMPLETION_ENVIRONMENT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'results':rows,'measurements':report},indent=2))
if __name__=='__main__':run()
