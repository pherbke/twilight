"""Run the deterministic event schedule against two Twilight policies and native AnonCreds."""
import argparse
import base64
import csv
import gzip
import hashlib
import json
import platform
import secrets
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

import anoncreds as ac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "extensions/portable_admission")]
from admission import Candidate, PortablePolicy, approve, prepare_offer
from twilight.agreement import agree_epoch
from twilight.bitstring import issue_bitstring_checkpoint
from twilight.model import EpochOffer, FreshnessPolicy
from twilight.presentation import Encounter, issue_credential, present, public_bytes, sign_offer

# W3C Bitstring Status List v1.0 Recommendation, Example 3; Appendix A.1 Example 4 index.
ENCODED = "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
TARGET = 94567
CONTROL = TARGET - 1
ISSUER = "did:example:lifecycle"
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)
BUDGET = 2 * HOUR
# (phase, encounter hour, holder identities, usable holder evidence, verifier identities)
SCHEDULE = [
    ("initial", 0, (0,), (0,), (0,)),
    ("verifier_disconnected", 1, (0, 1), (0, 1), (0,)),
    ("verifier_refreshed", 1.5, (0, 1), (0, 1), (0, 1)),
    ("new_evidence_evicted", 2, (0, 1), (0,), (0, 1)),
    ("both_stale", 4, (0, 1), (0,), (0, 1)),
]


def clock(hour):
    return START + hour * HOUR


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def from_example():
    compressed = base64.urlsafe_b64decode(ENCODED[1:] + "==")
    original = gzip.decompress(compressed)
    assert original == bytes(16384)
    updated = bytearray(original)
    updated[TARGET // 8] |= 1 << (7 - TARGET % 8)
    # Translate the public bit positions into index sets before locally signing.
    return [{8 * byte + bit for byte, value in enumerate(raw) for bit in range(8)
             if value & (128 >> bit)} for raw in (original, updated)]


def twilight_rows():
    issuer, holder, verifier, operator = [Ed25519PrivateKey.generate() for _ in range(4)]
    policy = PortablePolicy(ISSUER, "offline-gate", public_bytes(operator.public_key()))
    credentials = [issue_credential(issuer, issuer=ISSUER, holder_key=public_bytes(holder.public_key()),
                                    status_index=i, valid_from=START, valid_until=clock(10))
                   for i in (TARGET, CONTROL)]
    snapshots = []
    approvals = []
    for epoch, indices in enumerate(from_example()):
        snapshot = issue_bitstring_checkpoint(issuer, issuer=ISSUER, epoch=epoch, issued_at=clock(epoch),
                                               expires_at=clock(10), revoked_indices=indices,
                                               previous_root=snapshots[-1].root if snapshots else None)
        snapshots.append(snapshot)
        approvals.append(Candidate(snapshot, approve(snapshot, policy, operator, clock(epoch), clock(10))))
    for phase, hour, held, ready, installed in SCHEDULE:
        for kind in ("fixed", "portable"):
            for role, credential in zip(("target", "control"), credentials):
                now = clock(hour)
                challenge = secrets.token_bytes(32)
                freshness = FreshnessPolicy(BUDGET)
                duration = timedelta(minutes=1)
                if kind == "portable":
                    offer = prepare_offer(tuple(approvals[i] for i in ready), policy, issuer.public_key(),
                                          verifier, now, freshness, duration, challenge)
                else:
                    allowed = tuple(snapshots[i].checkpoint.identity for i in installed)
                    offer = sign_offer(EpochOffer(ISSUER, allowed, now, freshness, duration, challenge,
                                                  "fixed", ("bitstring-ed25519-v1",)), verifier)
                selection = agree_epoch([snapshots[i].checkpoint for i in held], offer.offer, now,
                                        evidence_ready=lambda cp: cp.epoch in ready)
                epoch = None
                if selection.checkpoint:
                    epoch = selection.checkpoint.epoch
                    response = present(offer, verifier.public_key(), credential, snapshots[epoch], holder)
                    decision = Encounter(offer).verify(response, issuer.public_key(), verifier.public_key(), now)
                else:
                    decision = selection.decision.value
                yield (phase, hour, kind, role, epoch, decision)


def anoncreds_rows(tails_directory):
    schema_id, definition_id, registry_id = (ISSUER + "/" + name for name in ("schema", "def", "registry"))
    schema = ac.Schema.create("access", "1.0", ISSUER, ["category"])
    definition, private, key_proof = ac.CredentialDefinition.create(
        schema_id, schema, ISSUER, "test", "CL", support_revocation=True)
    registry, registry_private = ac.RevocationRegistryDefinition.create(
        definition_id, definition, ISSUER, "test", "CL_ACCUM", 12, tails_dir_path=tails_directory)
    start = int(START.timestamp())
    original = ac.RevocationStatusList.create(definition, registry_id, registry, registry_private,
                                               ISSUER, True, start)
    secret = ac.create_link_secret()
    credentials = []
    for index in (1, 2):
        offer = ac.CredentialOffer.create(schema_id, definition_id, key_proof)
        request, metadata = ac.CredentialRequest.create("example" + str(index), None, definition,
                                                        secret, "holder", offer)
        credential = ac.Credential.create(definition, private, offer, request, {"category": "synthetic"},
            revocation_config=ac.CredentialRevocationConfig(registry, registry_private, original, index))
        credentials.append(credential.process(metadata, secret, definition, registry))
    updated = original.update(definition, registry, registry_private, None, [1], int(clock(1).timestamp()))
    lists = (original, updated)
    witnesses = [[ac.CredentialRevocationState.create(registry, state, index, registry.tails_location)
                  for state in lists] for index in (1, 2)]
    for phase, hour, held, ready, installed in SCHEDULE:
        for kind in ("anoncreds_designated", "anoncreds_interval"):
            exact = kind == "anoncreds_designated"
            for i, role in enumerate(("target", "control")):
                # Application requests its latest locally installed registry time. Inputs pinned in preparation.
                eligible = [e for e in installed if e in held and e in ready]
                epoch = max(installed) if exact else max(eligible)
                if epoch not in held:
                    raise AssertionError("this schedule requires a witness at each requested time")
                if clock(hour) - clock(epoch) > BUDGET:
                    yield (phase, hour, kind, role, None, "AGE_POLICY_DEFERRED")
                    continue
                if epoch not in ready:
                    yield (phase, hour, kind, role, None, "MISSING_WITNESS")
                    continue
                timestamp = int(clock(epoch).timestamp())
                request = ac.PresentationRequest.load({
                    "name": "gate", "version": "1.0", "nonce": ac.generate_nonce(),
                    "requested_attributes": {"category_ref": {"name": "category"}},
                    "requested_predicates": {}, "non_revoked": {"from": timestamp if exact else int((clock(hour) - BUDGET).timestamp()),
                                                   "to": timestamp if exact else int(clock(hour).timestamp())}})
                requested = ac.PresentCredentials()
                requested.add_attributes(credentials[i], "category_ref", timestamp=timestamp, rev_state=witnesses[i][epoch])
                proof = ac.Presentation.create(request, requested, None, secret, {schema_id: schema},
                                               {definition_id: definition})
                ok = proof.verify(request, {schema_id: schema}, {definition_id: definition},
                                  {registry_id: registry}, [lists[epoch]])
                yield (phase, hour, kind, role, epoch, "PROOF_VERIFIED" if ok else "PROOF_FAILED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new output directory")
    destination = parser.parse_args().output
    with tempfile.TemporaryDirectory() as tails:
        rows = [*twilight_rows(), *anoncreds_rows(tails)]
    assert len(rows) == 40
    for phase, hour, profile, role, epoch, decision in rows:
        expected_epoch = {"initial": 0, "verifier_disconnected": int(profile == "portable"),
                          "verifier_refreshed": 1, "new_evidence_evicted": None if profile == "anoncreds_designated" else 0,
                          "both_stale": None}[phase]
        assert epoch == expected_epoch
        revoked = epoch == 1 and role == "target"
        if profile.startswith("anoncreds"):
            expected = "PROOF_FAILED" if revoked else "PROOF_VERIFIED"
            if phase == "both_stale":
                expected = "AGE_POLICY_DEFERRED"
            elif phase == "new_evidence_evicted" and profile == "anoncreds_designated":
                expected = "MISSING_WITNESS"
        else:
            expected = "UNKNOWN_STALE" if epoch is None else "REVOKED" if revoked else "VALID"
        assert decision == expected, (phase, profile, role, decision)
    destination.mkdir(parents=True, exist_ok=False)
    with (destination / "decisions.csv").open("w", newline="") as result:
        csv.writer(result).writerows([("phase", "hour", "profile", "credential", "selected_epoch", "outcome"), *rows])
    files = [Path(__file__).resolve(), ROOT / "extensions/portable_admission/admission.py",
             *sorted((ROOT / "src/twilight").glob("*.py"))]
    manifest = {"python": platform.python_version(), "cryptography": version("cryptography"),
                "anoncreds_wrapper": version("anoncreds"), "native_version": str(ac.library_version()),
                "decision_rows": len(rows), "sha256": {str(p.relative_to(ROOT)): sha(p) for p in files},
                "decisions_sha256": sha(destination / "decisions.csv")}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
