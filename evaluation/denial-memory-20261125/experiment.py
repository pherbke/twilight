"""Apply cross-encounter memory to the fixed-admission lifecycle fixture."""
import argparse
import csv
import hashlib
import json
import platform
import runpy
import secrets
from importlib.metadata import version
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "status-lifecycle-20261125"
fixture = runpy.run_path(str(BASE / "run.py"))
from twilight.agreement import agree_epoch
from twilight.bitstring import issue_bitstring_checkpoint
from twilight.model import EpochOffer, FreshnessPolicy
from twilight.presentation import Encounter, issue_credential, present, public_bytes, sign_offer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from datetime import timedelta


def experiment():
    issuer, holder, verifier = [Ed25519PrivateKey.generate() for _ in range(3)]
    authority, clock = fixture['ISSUER'], fixture['clock']
    credentials = {
        role: issue_credential(issuer, issuer=authority, holder_key=public_bytes(holder.public_key()),
                               status_index=fixture[role.upper()], valid_from=clock(0), valid_until=clock(10))
        for role in ('target', 'control')
    }
    snapshots = []
    for epoch, revoked in enumerate(fixture['from_example']()):
        snapshots.append(issue_bitstring_checkpoint(
            issuer, issuer=authority, epoch=epoch, issued_at=clock(epoch), expires_at=clock(10),
            revoked_indices=revoked, previous_root=snapshots[-1].root if snapshots else None))
    rows = []
    for policy in ('no_memory', 'registry_floor', 'credential_denial'):
        floor = -1
        denials = set()
        for phase, hour, held, ready, installed in fixture['SCHEDULE']:
            now = clock(hour)
            for role, credential in credentials.items():
                before = floor
                allowed = [i for i in installed if i >= floor]
                offer = sign_offer(EpochOffer(
                    authority, tuple(snapshots[i].checkpoint.identity for i in allowed), now,
                    FreshnessPolicy(fixture['BUDGET']), timedelta(minutes=1), secrets.token_bytes(32),
                    'fixed', ('bitstring-ed25519-v1',)), verifier)
                selected = agree_epoch([snapshots[i].checkpoint for i in held], offer.offer, now,
                                       evidence_ready=lambda cp: cp.epoch in ready)
                epoch = None
                outcome = selected.decision.value
                service = 'DEFER'
                if selected.checkpoint is not None:
                    epoch = selected.checkpoint.epoch
                    response = present(offer, verifier.public_key(), credential, snapshots[epoch], holder)
                    outcome = Encounter(offer).verify(response, issuer.public_key(), verifier.public_key(), now)
                    # Consult or update memory only for fully authenticated presentations.
                    if outcome in ('REVOKED', 'VALID'):
                        key = (response.credential.issuer, response.credential.status_index)
                        if outcome == 'REVOKED':
                            service = 'DENY_REVOKED'
                            if policy == 'registry_floor':
                                floor = max(floor, epoch)
                            elif policy == 'credential_denial':
                                denials.add(key)
                        else:
                            service = 'DENY_REMEMBERED' if key in denials else 'ALLOW'
                rows.append(dict(policy=policy, phase=phase, hour=hour, credential=role,
                                 minimum_before=before, offered_epochs=' '.join(map(str, allowed)),
                                 selected_epoch=epoch, status=outcome, service=service,
                                 minimum_after=floor, denial_count=len(denials)))
    return rows


def validate(rows):
    with (BASE / 'recorded/decisions.csv').open() as stream:
        baseline = {(r['phase'], r['credential']): r for r in csv.DictReader(stream) if r['profile']=='fixed'}
    assert len(rows) == len({(r['policy'], r['phase'], r['credential']) for r in rows}) == 30
    for row in rows:
        old = baseline[row['phase'], row['credential']]
        status, epoch = old['outcome'], old['selected_epoch']
        action = {'VALID':'ALLOW','REVOKED':'DENY_REVOKED','UNKNOWN_STALE':'DEFER'}[status]
        if row['phase']=='new_evidence_evicted':
            if row['policy']=='registry_floor':
                status, epoch, action = 'MISSING_WITNESS', '', 'DEFER'
            elif row['policy']=='credential_denial' and row['credential']=='target':
                action = 'DENY_REMEMBERED'
        assert (row['status'], str(row['selected_epoch'] if row['selected_epoch'] is not None else ''), row['service']) == (status, epoch, action), row


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    out = parser.parse_args().output
    rows = experiment()
    validate(rows)
    out.mkdir(parents=True, exist_ok=False)
    with (out / 'decisions.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()
    (out/'manifest.json').write_text(json.dumps(dict(
        python=platform.python_version(), cryptography=version('cryptography'), rows=len(rows),
        driver=digest(Path(__file__)), lifecycle_driver=digest(BASE/'run.py'),
        baseline=digest(BASE/'recorded/decisions.csv'), decisions=digest(out/'decisions.csv')), indent=2)+'\n')
