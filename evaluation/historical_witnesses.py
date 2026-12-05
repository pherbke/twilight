#!/usr/bin/env python3
"""Non-private historical-evidence fixture and paired retention model.

SHA-256 binary sparse Merkle tree over 2**17 status bits. This is a new
standalone experiment, not the predecessor's Poseidon/Groth16 relation or a
wallet adapter. Paths expose the index. Root authentication and credential
assignment are separate: this fixture trusts roots; signed lists are checked
using the existing adapter. No proof-system timings or privacy claims.
"""
import argparse
import csv
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from twilight.bitstring import issue_bitstring_checkpoint, authenticate_checkpoint, decode_status
from simulate_availability import Scenario, lag_pair, newest_epoch_at, wilson

DEPTH = 17

def leaf(value):
    if value not in (0, 1):
        raise ValueError('status must be a bit')
    return hashlib.sha256(b'\x00' + bytes([value])).digest()

def branch(left, right):
    return hashlib.sha256(b'\x01' + left + right).digest()

class StatusTree:
    """Immutable sparse snapshot; absent leaves represent clear status bits."""
    def __init__(self, revoked, depth=DEPTH):
        self.depth = depth
        if depth < 1 or any(i < 0 or i >= 1 << depth for i in revoked):
            raise ValueError('index outside tree')
        self.defaults = [leaf(0)]
        self.levels = [{i: leaf(1) for i in revoked}]
        for level in range(depth):
            nodes = self.levels[-1]
            default = self.defaults[-1]
            self.levels.append({p: branch(nodes.get(2*p, default), nodes.get(2*p+1, default)) for p in {i//2 for i in nodes}})
            self.defaults.append(branch(default, default))
        self.root = self.levels[-1].get(0, self.defaults[-1])

    def path(self, index):
        if not 0 <= index < 1 << self.depth:
            raise ValueError('index outside tree')
        return tuple(self.levels[level].get((index >> level) ^ 1, self.defaults[level]) for level in range(self.depth))

def verify_path(root, index, value, siblings, depth=DEPTH):
    if not 0 <= index < 1 << depth or len(siblings) != depth or value not in (0, 1):
        return False
    current = leaf(value)
    for level, sibling in enumerate(siblings):
        if len(sibling) != 32:
            return False
        current = branch(sibling, current) if (index >> level) & 1 else branch(current, sibling)
    return current == root

def usable_epoch(h, v, k, m, age):
    """Root windows have k epochs; H retains evidence for newest m (1<=m<=k)."""
    if not 1 <= m <= k:
        raise ValueError('evidence retention must be within root retention')
    candidate = min(h, v)
    if candidate < max(h-k+1, v-k+1) or -candidate > age:
        return None
    return candidate if candidate >= h-m+1 else None

def retention_rows():
    rows = []
    for model in ('exponential', 'lognormal', 'correlated'):
        scenario = Scenario(model, 6.0, 6.0, 24, 24.0)
        seed = int.from_bytes(hashlib.sha256(f'2027:{model}:6.0:6.0:24:24.0'.encode()).digest()[:8], 'big')
        rng = random.Random(seed)
        counts = {m: 0 for m in (1, 4, 24)}
        for _ in range(100000):
            hl, vl = lag_pair(scenario, rng)
            h, v = newest_epoch_at(6+hl), newest_epoch_at(6+vl)
            for m in counts:
                counts[m] += usable_epoch(h, v, 24, m, 24) is not None
        for m, n in counts.items():
            lo, hi = wilson(n, 100000)
            rows.append(dict(model=model, scenario_seed=seed, trials=100000, root_epochs=24, evidence_epochs=m,
                             offline_hours=6, mean_lag_hours=6, max_age_hours=24,
                             root_agreements=counts[24], usable_agreements=n,
                             unavailable_evidence=counts[24]-n, percent=f'{n/1000:.3f}',
                             ci95_low=f'{lo*100:.3f}', ci95_high=f'{hi*100:.3f}'))
    return rows

def history_fixture():
    # Public deterministic test key. Never suitable for a real issuer.
    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b'Twilight public history test key').digest())
    public = key.public_key()
    target = 42
    rng = random.Random(20271016)
    updates = rng.sample([i for i in range(1 << DEPTH) if i != target], 24*128)
    revoked = set()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    snapshots = []
    previous = None
    for epoch in range(1, 25):
        revoked.update(updates[(epoch-1)*128:epoch*128])
        if epoch == 24:
            revoked.add(target)
        signed = issue_bitstring_checkpoint(key, issuer='did:example:history', epoch=epoch,
            issued_at=start+timedelta(hours=epoch), expires_at=start+timedelta(days=30),
            revoked_indices=revoked, previous_root=previous)
        assert authenticate_checkpoint(signed, public)
        tree = StatusTree(revoked)
        path = tree.path(target)
        value = int(target in revoked)
        assert verify_path(tree.root, target, value, path)
        assert decode_status(signed.encoded_list, 1 << DEPTH, target) == bool(value)
        snapshots.append(dict(epoch=epoch, revoked_count=len(revoked), target_status=value,
            list_root=signed.root, merkle_root=tree.root.hex(),
            signed_list_bytes=len(signed.canonical_body())+len(signed.signature),
            merkle_sibling_bytes=sum(map(len, path)),
            path=[s.hex() for s in path]))
        previous = signed.root
    final_root = bytes.fromhex(snapshots[-1]['merkle_root'])
    cross_rejected = sum(not verify_path(final_root, target, r['target_status'], tuple(bytes.fromhex(s) for s in r['path'])) for r in snapshots[:-1])
    assert cross_rejected == 23
    return dict(scope='Non-private fixture: trusted Merkle roots; signed lists authenticated. No credential or encounter proof, ZK, timings, or deployment trace.',
        depth=DEPTH, target_index=target, updates_per_epoch=128, final_target_revocation_epoch=24,
        snapshots=snapshots, old_paths_rejected_at_final_root=cross_rejected,
        storage=[dict(evidence_epochs=m, signed_list_bytes=sum(r['signed_list_bytes'] for r in snapshots[-m:]),
                      merkle_sibling_bytes=m*DEPTH*32, decoded_list_bytes=m*(1<<DEPTH)//8) for m in (1, 4, 24)],
        storage_exclusions='Merkle siblings exclude roots, checkpoint authentication, index, metadata, runtime and wallet proof; lists include canonical body+raw signature, not framing. No deduplication in either count.')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, default=Path(__file__).parent/'reruns/history')
    dest = parser.parse_args().output
    dest.mkdir(parents=True, exist_ok=True)
    rows = retention_rows()
    with (dest/'witness-retention.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=rows[0]); writer.writeheader(); writer.writerows(rows)
    (dest/'historical-witnesses.json').write_text(json.dumps(history_fixture(), indent=2)+'\n')
    print(dest)

if __name__ == '__main__':
    main()
