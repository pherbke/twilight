"""Compare four verifier retention policies on the same signed desktop encounters."""
import argparse
import csv
import hashlib
import json
import os
import platform
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))
from table_rows import INDEX, ORDERS, POLICIES, require, table_rows
from twilight.bitstring import (
    BitstringEvidence, SignedBitstringCheckpoint, authenticate_checkpoint, decode_status,
    issue_bitstring_checkpoint,
)
from twilight.model import EpochOffer, FreshnessPolicy
from twilight.presentation import (
    Credential, Encounter, Presentation, SignedOffer, issue_credential, present, public_bytes,
    sign_offer,
)

ISSUER = "did:example:three-credential-registry"
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)
def pack_checkpoint(snapshot):
    return {"body": json.loads(snapshot.canonical_body()), "signature": snapshot.signature.hex()}


def unpack_checkpoint(data):
    body = dict(data["body"])
    require(body.pop("type") == "BitstringStatusListCheckpoint", "Unexpected checkpoint type")
    for key in ("issued_at", "expires_at"):
        body[key] = datetime.fromisoformat(body[key])
    return SignedBitstringCheckpoint(**body, signature=bytes.fromhex(data["signature"]))


def pack_visit(role, offer, presentation):
    return {
        "role": role,
        "offer": json.loads(offer.offer.canonical_bytes()),
        "offer_signature": offer.signature.hex(),
        "credential": json.loads(presentation.credential.body()),
        "credential_signature": presentation.credential.signature.hex(),
        "checkpoint": pack_checkpoint(presentation.evidence.checkpoint),
        "index": presentation.evidence.status_index,
        "offer_digest": presentation.evidence.offer_digest.hex(),
        "holder_signature": presentation.signature.hex(),
    }


def unpack_visit(data):
    body = data["offer"]
    offer = EpochOffer(
        body["issuer"], tuple(tuple(entry) for entry in body["acceptable"]),
        datetime.fromisoformat(body["verifier_time"]),
        FreshnessPolicy(timedelta(microseconds=body["max_age_us"])),
        timedelta(microseconds=body["valid_for_us"]), bytes.fromhex(body["challenge"]),
        body["context"], tuple(body["proof_suites"]), body["version"],
    )
    tag, issuer, key, index, start, end = data["credential"]
    require(tag == "twilight-experimental-credential-v1", "Unexpected credential type")
    credential = Credential(issuer, bytes.fromhex(key), index, datetime.fromisoformat(start),
                            datetime.fromisoformat(end), bytes.fromhex(data["credential_signature"]))
    evidence = BitstringEvidence(unpack_checkpoint(data["checkpoint"]), data["index"],
                                 bytes.fromhex(data["offer_digest"]))
    return (SignedOffer(offer, bytes.fromhex(data["offer_signature"])),
            Presentation(credential, evidence, bytes.fromhex(data["holder_signature"])))


def make_transcript(order):
    issuer = Ed25519PrivateKey.generate()
    reader = Ed25519PrivateKey.generate()
    holders = {role: Ed25519PrivateKey.generate() for role in INDEX}
    end = START + 10 * HOUR
    credentials = {
        role: issue_credential(issuer, issuer=ISSUER, holder_key=public_bytes(holder.public_key()),
                               status_index=INDEX[role], valid_from=START, valid_until=end)
        for role, holder in holders.items()
    }
    older = issue_bitstring_checkpoint(issuer, issuer=ISSUER, epoch=0, issued_at=START,
                                       expires_at=end, revoked_indices=set())
    newer = issue_bitstring_checkpoint(
        issuer, issuer=ISSUER, epoch=1, issued_at=START + HOUR, expires_at=end,
        revoked_indices={INDEX["A"], INDEX["B"]}, previous_root=older.root,
    )
    admitted = (older.checkpoint.identity, newer.checkpoint.identity)

    def visit(role, snapshot, hour):
        offer = sign_offer(EpochOffer(ISSUER, admitted, START + hour * HOUR, FreshnessPolicy(2 * HOUR),
                                     timedelta(minutes=1), secrets.token_bytes(32), "fixed",
                                     ("bitstring-ed25519-v1",)), reader)
        response = present(offer, reader.public_key(), credentials[role], snapshot, holders[role])
        return pack_visit(role, offer, response)

    return {"order": order, "issuer_key": public_bytes(issuer.public_key()).hex(),
            "reader_key": public_bytes(reader.public_key()).hex(), "initial": [visit("A", newer, 1)],
            "return": [visit(role, older, 2) for role in order]}


def open_store(path, initial):
    if initial:
        require(not path.exists(), "Initial worker needs an empty store")
    else:
        require(path.is_file(), "Return worker needs the first worker's stored state")
    db = sqlite3.connect(path)
    if initial:
        db.executescript("""
            CREATE TABLE floors (issuer TEXT PRIMARY KEY, epoch INTEGER NOT NULL);
            CREATE TABLE denials (issuer TEXT, idx INTEGER, PRIMARY KEY (issuer, idx));
            CREATE TABLE lists (issuer TEXT PRIMARY KEY, signed_list TEXT NOT NULL);
        """)
    return db


def decide(db, policy, issuer_key, signed_offer, response, status, now):
    credential = response.credential
    issuer, index = credential.issuer, credential.status_index
    snapshot = response.evidence.checkpoint
    result = {"consulted_epoch": "", "consulted_bit": "", "floor_before": "", "index_known_before": "",
              "service": "Deny" if status == "REVOKED" else "Allow"}
    if policy == "floor":
        entry = db.execute("SELECT epoch FROM floors WHERE issuer=?", (issuer,)).fetchone()
        floor = entry[0] if entry else -1
        result["floor_before"] = floor
        if status == "REVOKED" and snapshot.epoch > floor:
            db.execute("INSERT OR REPLACE INTO floors VALUES (?,?)", (issuer, snapshot.epoch))
        elif status == "VALID" and snapshot.epoch < floor:
            result["service"] = "Defer"
    elif policy == "denials":
        entry = db.execute("SELECT 1 FROM denials WHERE issuer=? AND idx=?", (issuer, index)).fetchone()
        result["index_known_before"] = int(entry is not None)
        if status == "REVOKED":
            db.execute("INSERT OR IGNORE INTO denials VALUES (?,?)", (issuer, index))
        elif entry:
            result["service"] = "Deny"
    elif policy == "list":
        entry = db.execute("SELECT signed_list FROM lists WHERE issuer=?", (issuer,)).fetchone()
        latest = unpack_checkpoint(json.loads(entry[0])) if entry else None
        if latest is None or snapshot.epoch > latest.epoch:
            latest = snapshot
            db.execute("INSERT OR REPLACE INTO lists VALUES (?,?)",
                       (issuer, json.dumps(pack_checkpoint(latest))))
        offer = signed_offer.offer
        require(authenticate_checkpoint(latest, issuer_key), "Invalid retained signature or list")
        require(latest.checkpoint.identity in offer.acceptable and offer.policy.accepts(latest.checkpoint, now),
                "Retained list outside fixed admission or age budget")
        revoked = decode_status(latest.encoded_list, latest.bit_length, index)
        result.update(consulted_epoch=latest.epoch, consulted_bit=int(revoked),
                      service="Deny" if revoked or status == "REVOKED" else "Allow")
    else:
        require(policy == "presented", "Unknown policy")
    return result


def worker(path, policy, phase, data):
    now = START + (1 if phase == "initial" else 2) * HOUR
    issuer_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(data["issuer_key"]))
    reader_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(data["reader_key"]))
    db = open_store(path, phase == "initial")
    rows = []
    try:
        for visit in data["visits"]:
            offer, response = unpack_visit(visit)
            status = Encounter(offer).verify(response, issuer_key, reader_key, now)
            require(status in ("VALID", "REVOKED"), "Encounter did not authenticate")
            with db:
                decision = decide(db, policy, issuer_key, offer, response, status, now)
            rows.append({"credential": visit["role"], "presented_epoch": response.evidence.checkpoint.epoch,
                         "presented_status": status, **decision})
        counts = tuple(db.execute("SELECT count(*) FROM " + table).fetchone()[0]
                       for table in ("floors", "denials", "lists"))
        expected = {"presented": (0, 0, 0), "floor": (1, 0, 0), "denials": (0, 1, 0), "list": (0, 0, 1)}
        require(counts == expected[policy], "Unexpected persisted state")
    finally:
        db.close()
    return {"pid": os.getpid(), "rows": rows}


def audit_transcript(trial):
    order = trial["order"]
    visits = trial["initial"] + trial["return"]
    require([v["role"] for v in visits] == ["A", *order] and len(trial["initial"]) == 1, "Wrong visits")
    require(len({v["offer"]["challenge"] for v in visits}) == 4, "Challenges must be unique")
    new = unpack_checkpoint(visits[0]["checkpoint"])
    old = unpack_checkpoint(visits[1]["checkpoint"])
    require((old.epoch, new.epoch, new.previous_root) == (0, 1, old.root), "Wrong list history")
    require(new.issued_at == START + HOUR and old.issued_at == START, "Wrong list timestamps")
    for visit in trial["return"]:
        require(visit["checkpoint"] == trial["return"][0]["checkpoint"], "Different return list")
    holder_keys = {}
    for visit in visits:
        offer, response = unpack_visit(visit)
        role = visit["role"]
        holder_keys.setdefault(role, response.credential.holder_key)
        require(response.credential.holder_key == holder_keys[role], "Holder changed within trial")
        require(response.credential.status_index == INDEX[role], "Wrong role assignment")
        require(offer.offer.acceptable == (old.checkpoint.identity, new.checkpoint.identity)
                and offer.offer.policy.max_age == 2 * HOUR, "Admission or age differs")
    require(len(set(holder_keys.values())) == 3, "Credentials must have distinct holder keys")
    for role, index in INDEX.items():
        require(not decode_status(old.encoded_list, old.bit_length, index), "Old list is not positive")
        require(decode_status(new.encoded_list, new.bit_length, index) == (role in ("A", "B")),
                "New list differs from declared setup")


def run(trials, directory):
    require(tuple(t["order"] for t in trials) == ORDERS, "Expected every ordering once")
    rows = []
    for trial in trials:
        audit_transcript(trial)
        for policy in POLICIES:
            database = directory / (trial["order"] + "-" + policy + ".sqlite")
            first_pid = None
            for phase in ("initial", "return"):
                packet = {"visits": trial[phase], "issuer_key": trial["issuer_key"],
                          "reader_key": trial["reader_key"]}
                child = subprocess.run([sys.executable, __file__, "--worker", str(database), policy, phase],
                                       input=json.dumps(packet), capture_output=True, text=True)
                if child.returncode:
                    raise RuntimeError(child.stderr)
                evidence = json.loads(child.stdout)
                require(evidence["pid"] != first_pid, "Reader process did not change")
                first_pid = evidence["pid"]
                rows.extend({"order": trial["order"], "phase": phase, "policy": policy, **row}
                            for row in evidence["rows"])
    return rows


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "evaluation/reruns/three-credential-restart")
    parser.add_argument("--replay", type=Path, help="Reuse recorded public signed encounters")
    args = parser.parse_args()
    out = args.output
    if out.exists():
        parser.error("Choose a new output directory")
    trials = json.loads(args.replay.read_text()) if args.replay else [make_transcript(order) for order in ORDERS]
    with tempfile.TemporaryDirectory() as work:
        rows = run(trials, Path(work))
    rendered = table_rows(rows)
    out.mkdir(parents=True, exist_ok=False)
    with (out / "decisions.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    (out / "retention_rows.tex").write_text(rendered)
    (out / "transcripts.json").write_text(json.dumps(trials, indent=2) + "\n")
    files = [Path(__file__).resolve(), HERE / "table_rows.py", *(ROOT / "src/twilight" / file for file in
             ("__init__.py", "agreement.py", "bitstring.py", "model.py", "presentation.py", "store.py"))]
    manifest = {"python": platform.python_version(), "cryptography": version("cryptography"),
                "sqlite": sqlite3.sqlite_version, "orders": len(trials), "decisions": len(rows),
                "initial_decisions": 24, "return_decisions": 72, "independent_reader_restarts": 24,
                "input_sha256": {p.relative_to(ROOT).as_posix(): digest(p) for p in files},
                "output_sha256": {p.name: digest(p) for p in sorted(out.iterdir())}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        path, policy, phase = sys.argv[2:]
        print(json.dumps(worker(Path(path), policy, phase, json.load(sys.stdin))))
    else:
        main()
