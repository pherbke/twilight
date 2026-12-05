"""Paired non-private encounters on Twilight's default bounded checkpoint store."""
import argparse
import csv
import hashlib
import json
import platform
import secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))
from twilight.agreement import agree_epoch
from twilight.bitstring import SignedBitstringCheckpoint, authenticate_checkpoint, issue_bitstring_checkpoint
from twilight.model import Checkpoint, EpochOffer, FreshnessPolicy
from twilight.presentation import Encounter, issue_credential, present, public_bytes, sign_offer
from twilight.store import CheckpointStore

AUTHORITY = "did:example:lifecycle"
INDEX = {"target": 94567, "control": 94566}
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)
POLICIES = ("no_memory", "registry_floor", "credential_denial")


@dataclass(frozen=True, kw_only=True)
class HolderEntry(Checkpoint):
    """Keep the signed list with its metadata, under the same eviction rule."""
    snapshot: SignedBitstringCheckpoint


@dataclass
class Memory:
    minimum: int = -1
    denied: set = field(default_factory=set)


def trial(order):
    issuer, holder, verifier = (Ed25519PrivateKey.generate() for _ in range(3))
    end = START + 48 * HOUR
    credentials = {
        role: issue_credential(issuer, issuer=AUTHORITY, holder_key=public_bytes(holder.public_key()),
                               status_index=index, valid_from=START, valid_until=end)
        for role, index in INDEX.items()
    }
    holder_store, verifier_store = CheckpointStore(), CheckpointStore()
    memory = {name: Memory() for name in POLICIES}
    rows = []

    def publish(epoch, hour, previous=None):
        return issue_bitstring_checkpoint(
            issuer, issuer=AUTHORITY, epoch=epoch, issued_at=START + hour * HOUR, expires_at=end,
            revoked_indices={INDEX["target"]} if epoch else set(), previous_root=previous)

    def deliver(snapshot, *, to_holder=True, to_verifier=True):
        if not authenticate_checkpoint(snapshot, issuer.public_key()):
            raise ValueError("Unauthenticated publication")
        if to_holder:
            holder_store.observe(HolderEntry(**vars(snapshot.checkpoint), snapshot=snapshot))
        if to_verifier:
            verifier_store.observe(snapshot.checkpoint)

    def encounter(stage, hour):
        now = START + hour * HOUR
        held = holder_store.checkpoints(AUTHORITY)
        installed = verifier_store.checkpoints(AUTHORITY)
        for policy, history in memory.items():
            for role in order:
                ids = tuple(cp.identity for cp in installed if cp.epoch >= history.minimum)
                offer = sign_offer(EpochOffer(AUTHORITY, ids, now, FreshnessPolicy(2 * HOUR),
                                              timedelta(minutes=1), secrets.token_bytes(32),
                                              "fixed", ("bitstring-ed25519-v1",)), verifier)
                selected = agree_epoch(held, offer.offer, now)
                cp = selected.checkpoint
                status = selected.decision.value
                action = "DEFER"
                if cp is not None:
                    response = present(offer, verifier.public_key(), credentials[role], cp.snapshot, holder)
                    status = Encounter(offer).verify(response, issuer.public_key(), verifier.public_key(), now)
                    key = (response.credential.issuer, response.credential.status_index)
                    if status == "REVOKED":
                        action = "DENY_REVOKED"
                        if policy == "registry_floor":
                            history.minimum = max(history.minimum, cp.epoch)
                        if policy == "credential_denial":
                            history.denied.add(key)
                    elif status == "VALID":
                        action = "DENY_REMEMBERED" if key in history.denied else "ALLOW"
                    else:
                        raise ValueError(f"Unexpected verification result: {status}")
                rows.append(dict(order="_".join(order), stage=stage, hour=hour, policy=policy,
                                 credential=role, holder_first=held[0].epoch, holder_last=held[-1].epoch,
                                 holder_size=len(held), verifier_first=installed[0].epoch,
                                 verifier_last=installed[-1].epoch, verifier_size=len(installed),
                                 selected=cp.epoch if cp else "", status=status, service=action))

    snapshot = publish(0, 0)
    deliver(snapshot)
    encounter("initial", 0)
    snapshot = publish(1, 1, snapshot.root)
    deliver(snapshot, to_verifier=False)
    encounter("holder_refreshed", 1)
    deliver(snapshot, to_holder=False)
    encounter("verifier_refreshed", 1.5)
    encounter("repeat_offline", 2)
    encounter("both_stale", 4)
    # Resume publication after the scheduled pause. Sample either side of the
    # normal 24-entry eviction boundary; do not remove a checkpoint or witness.
    for epoch in range(2, 26):
        hour = epoch + 3
        snapshot = publish(epoch, hour, snapshot.root)
        deliver(snapshot)
        if epoch >= 23:
            encounter(f"both_epoch_{epoch}", hour)
    return rows


def validate(rows):
    expected = {
        "initial": (0, 0, 0), "holder_refreshed": (1, 0, 0),
        "verifier_refreshed": (1, 1, 1), "repeat_offline": (1, 1, 1),
        "both_stale": (1, 1, ""), **{f"both_epoch_{i}": (i, i, i) for i in (23, 24, 25)}
    }
    assert len(rows) == len({(r["order"], r["stage"], r["policy"], r["credential"]) for r in rows}) == 96
    for r in rows:
        h, v, epoch = expected[r["stage"]]
        for name, last in (("holder", h), ("verifier", v)):
            assert (r[name+"_first"], r[name+"_last"], r[name+"_size"]) == (
                max(0, last-23), last, min(24, last+1)), r
        status = "UNKNOWN_STALE" if epoch == "" else (
            "REVOKED" if epoch >= 1 and r["credential"] == "target" else "VALID")
        action = {"UNKNOWN_STALE": "DEFER", "REVOKED": "DENY_REVOKED", "VALID": "ALLOW"}[status]
        assert (r["selected"], r["status"], r["service"]) == (epoch, status, action), r


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    out = parser.parse_args().output
    rows = trial(("target", "control")) + trial(("control", "target"))
    validate(rows)
    out.mkdir(parents=True, exist_ok=False)
    decisions = out / "decisions.csv"
    with decisions.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    inputs = [Path(__file__), *(ROOT / "src/twilight").glob("*.py")]
    manifest = {"python": platform.python_version(), "cryptography": version("cryptography"),
                "rows": len(rows), "sha256": {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                              for p in sorted(inputs)},
                "decisions_sha256": hashlib.sha256(decisions.read_bytes()).hexdigest()}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
