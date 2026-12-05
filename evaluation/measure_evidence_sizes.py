#!/usr/bin/env python3
"""Deterministic byte accounting; illustrative JSON envelope, not a wire standard."""
import sys,json,random,argparse
from pathlib import Path
from datetime import timedelta
sys.path.insert(0,str(Path(__file__).parents[1]/'src'))
from benchmark_core import NOW
from twilight import Checkpoint,EpochOffer,FreshnessPolicy,issue_bitstring_checkpoint
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def measure():
    cps=tuple(Checkpoint('did:example:issuer',e,f'sha256:{e:064x}',NOW-timedelta(minutes=24-e),NOW+timedelta(days=1)) for e in range(24))
    def size(ids):
        return len(EpochOffer(issuer='did:example:issuer',acceptable=tuple(c.identity for c in ids),verifier_time=NOW,policy=FreshnessPolicy(timedelta(days=1)),valid_for=timedelta(minutes=5),challenge=b't'*32,context='benchmark:offline-gate',proof_suites=('reference-proof-v1',)).canonical_bytes())
    c=issue_bitstring_checkpoint(Ed25519PrivateKey.from_private_bytes(bytes(range(32))),issuer='did:example:evaluation-issuer',epoch=24,issued_at=NOW-timedelta(hours=1),expires_at=NOW+timedelta(days=1),revoked_indices=set(random.Random(2027).sample(range(131072),1298)))
    body=c.canonical_body();record=len(body)+len(c.signature)
    envelope=json.dumps({'checkpoint':json.loads(body),'signature_hex':c.signature.hex(),'status_index':42,'offer_digest_hex':'00'*32},sort_keys=True,separators=(',',':')).encode()
    return dict(designated_offer_bytes=size(cps[-1:]),twilight_offer_bytes=size(cps),empty_identity_envelope_bytes=size(()),signed_body_bytes=record,canonical_body_bytes=len(body),raw_signature_bytes=len(c.signature),encoded_list_bytes=len(c.encoded_list),decoded_list_bytes=c.bit_length//8,retained_24_signed_bodies_bytes=24*record,retained_24_decoded_lists_bytes=24*c.bit_length//8,illustrative_response_json_bytes=len(envelope),scope='No holder authentication, credential proof, transport framing, runtime object overhead or historical delta compression. 24-record storage extrapolates this one fixture; it is not a measured historical workload.')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,default=Path(__file__).parent/'reruns/evidence-sizes.json');a=p.parse_args();a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(measure(),indent=2)+'\n');print(a.output.read_text())
