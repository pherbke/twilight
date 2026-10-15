"""Separate synthetic approval-policy study; no timing or deployment claims."""

import argparse
import csv
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "evaluation"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from admission import Candidate, PortablePolicy, approve, prepare_offer
from simulate_availability import Scenario, lag_pair, newest_epoch_at
from twilight.agreement import agree_epoch
from twilight.bitstring import issue_bitstring_checkpoint
from twilight.model import Decision, EpochOffer, FreshnessPolicy
from twilight.presentation import Encounter, issue_credential, present, public_bytes


def run(output, trials):
    output.mkdir(parents=True, exist_ok=False)
    keys = {role: Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(("public-test-only-portable-" + role).encode()).digest())
        for role in ("issuer", "operator", "holder", "verifier")}
    now = datetime(2026, 1, 2, tzinfo=timezone.utc)
    anchor = 10000
    policy = PortablePolicy("did:example:portable", "synthetic-status-gate",
                            public_bytes(keys["operator"].public_key()))
    freshness = FreshnessPolicy(timedelta(hours=24))
    credential = issue_credential(
        keys["issuer"], issuer=policy.issuer, holder_key=public_bytes(keys["holder"].public_key()),
        status_index=6, valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=1))
    snapshots = {}

    def snapshot(age):
        if age not in snapshots:
            snapshots[age] = issue_bitstring_checkpoint(
                keys["issuer"], issuer=policy.issuer, epoch=anchor-age,
                issued_at=now-timedelta(hours=age), expires_at=now+timedelta(days=1),
                revoked_indices={7})
        return snapshots[age]

    approvals = {}

    def candidate(age):
        cache_key = (policy.context, age)
        if cache_key not in approvals:
            checkpoint = snapshot(age)
            approvals[cache_key] = Candidate(checkpoint, approve(
                checkpoint, policy, keys["operator"], checkpoint.issued_at,
                now+timedelta(hours=1)))
        return approvals[cache_key]

    rows = []
    for model in ("exponential", "lognormal", "correlated"):
        rng = random.Random(20271016)
        scenario = Scenario(model, 6., 6., 24, 24.)
        pairs = [tuple(-newest_epoch_at(6+lag) for lag in lag_pair(scenario, rng))
                 for _ in range(trials)]
        for evidence_depth in (1, 4, 24):
            for approval_stride, approval_phase in ((stride, phase) for stride in (1, 2, 4)
                                                     for phase in range(stride)):
                policy = replace(policy, purpose=f"synthetic-approval-{approval_stride}-{approval_phase}")
                counts = dict(fixed_ready=0, portable_ready=0, issuer_carried_ready=0,
                              portable_completed=0, recovered_from_fixed=0)
                for trial, (holder_age, verifier_age) in enumerate(pairs):
                    ready = range(holder_age, holder_age+evidence_depth)
                    approved = [age for age in ready if (anchor-age) % approval_stride == approval_phase]
                    portable = [age for age in approved if age <= 24]
                    fixed = [age for age in portable if verifier_age <= age < verifier_age+24]
                    carried = holder_age <= 24
                    assert not fixed or portable
                    assert not portable or carried
                    if approval_stride == 1:
                        assert bool(portable) == carried
                    counts["fixed_ready"] += bool(fixed)
                    counts["portable_ready"] += bool(portable)
                    counts["issuer_carried_ready"] += carried
                    counts["recovered_from_fixed"] += bool(portable) and not fixed
                    window = [snapshot(age).checkpoint for age in range(holder_age, holder_age+24)]
                    accepted = tuple(snapshot(age).checkpoint.identity
                                     for age in range(verifier_age, verifier_age+24)
                                     if (anchor-age) % approval_stride == approval_phase)
                    challenge = hashlib.sha256(
                        f"public-portable:{model}:{evidence_depth}:{approval_stride}:{approval_phase}:{trial}".encode()).digest()
                    fixed_offer = EpochOffer(policy.issuer, accepted, now, freshness,
                                             timedelta(minutes=2), challenge, "fixed-study",
                                             ("bitstring-ed25519-v1",))
                    fixed_result = agree_epoch(window, fixed_offer, now,
                                                evidence_ready=lambda checkpoint:
                                                checkpoint.epoch > anchor-holder_age-evidence_depth)
                    assert (fixed_result.decision == Decision.AGREED) == bool(fixed)
                    if not portable:
                        continue
                    selected = min(portable)
                    signed_offer = prepare_offer(
                        (candidate(selected),), policy, keys["issuer"].public_key(),
                        keys["verifier"], now, freshness, timedelta(minutes=2), challenge)
                    presentation = present(signed_offer, keys["verifier"].public_key(),
                                           credential, snapshot(selected), keys["holder"])
                    result = Encounter(signed_offer, verifier_error=policy.verifier_error).verify(
                        presentation, keys["issuer"].public_key(), keys["verifier"].public_key(), now)
                    assert result == "VALID"
                    counts["portable_completed"] += 1
                rows.append(dict(model=model, evidence_depth=evidence_depth,
                                 approval_stride=approval_stride, approval_phase=approval_phase,
                                 trials=trials, **counts))
    with (output / "results.csv").open("w", newline="") as destination:
        writer = csv.DictWriter(destination, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    sources = [Path(__file__), Path(__file__).with_name("admission.py"),
               Path(__file__).with_name("test_admission.py"),
               ROOT/"evaluation/simulate_availability.py", *sorted((ROOT/"src/twilight").glob("*.py"))]
    report = dict(
        scope="Synthetic typed non-private extension; no network, timing, deployment or security-benefit measurement.",
        seed=20271016, trials_per_cell=trials, cells=len(rows),
        distinct_lag_pairs=trials*3, paired_policy_trial_cells=trials*len(rows),
        executed_portable_completions=sum(row["portable_completed"] for row in rows),
        assumptions="Hourly checkpoints; epoch anchor=10000; k=24; d=s=6h; Delta=24h; newest-m evidence. Approval exists exactly when epoch modulo stride equals phase; all phases are enumerated. Each approval pattern is a separate counterfactual. Tokens available during preparation, valid through receipt. Zero clock error, no proof failure, no transport failure, no approval-generation latency. All credential status bits clear.",
        invariants=["fixed_ready <= portable_ready <= issuer_carried_ready per paired trial",
                    "stride=1 portable_ready equals issuer_carried_ready per paired trial",
                    "fixed selection matches the unchanged kernel per paired trial",
                    "all modeled portable-ready cases complete signature/status verification"],
        source_sha256={str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in sources})
    report["results_sha256"] = hashlib.sha256((output/"results.csv").read_bytes()).hexdigest()
    (output/"report.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=1000)
    arguments = parser.parse_args()
    if arguments.trials <= 0:
        parser.error("trials must be positive")
    run(arguments.output, arguments.trials)
