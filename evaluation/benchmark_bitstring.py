#!/usr/bin/env python3
"""Benchmark the executable signed-Bitstring adapter path."""

import argparse
import csv
import os
import random
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from twilight import (  # noqa: E402
    EpochOffer,
    FreshnessPolicy,
    StatusResult,
    create_bitstring_evidence,
    issue_bitstring_checkpoint,
    verify_bitstring_evidence,
)


WARMUPS = 500
TRIALS = 5_000
NOW = datetime(2026, 8, 28, 12, 0, tzinfo=timezone.utc)


def percentile(values: list[int], p: float) -> float:
    ordered = sorted(values)
    return ordered[round((len(ordered) - 1) * p)] / 1_000


def main() -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    revoked_indices = set(random.Random(2027).sample(range(131_072), 1_298))
    checkpoint = issue_bitstring_checkpoint(
        key,
        issuer="did:example:evaluation-issuer",
        epoch=24,
        issued_at=NOW - timedelta(hours=1),
        expires_at=NOW + timedelta(days=1),
        revoked_indices=revoked_indices,
    )
    offer = EpochOffer(
        issuer=checkpoint.issuer,
        acceptable=(checkpoint.checkpoint.identity,),
        verifier_time=NOW,
        policy=FreshnessPolicy(timedelta(hours=24)),
        valid_for=timedelta(minutes=5),
        challenge=b"b" * 16,
        context="benchmark:offline-gate",
        proof_suites=("bitstring-ed25519-v1",),
    )
    evidence = create_bitstring_evidence(checkpoint, 42, offer)

    def verify_once() -> None:
        result = verify_bitstring_evidence(evidence, key.public_key(), offer, NOW)
        if result is not StatusResult.VALID:
            raise RuntimeError(result)

    for _ in range(WARMUPS):
        verify_once()
    samples: list[int] = []
    for _ in range(TRIALS):
        start = time.perf_counter_ns()
        verify_once()
        samples.append(time.perf_counter_ns() - start)

    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=os.path.join(os.path.dirname(__file__), "reruns", "bitstring-benchmark-results.csv"))
    output = parser.parse_args().output
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    with open(output, "w", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=(
                "bit_length",
                "revoked_count",
                "encoded_list_bytes",
                "signature_bytes",
                "trials",
                "verify_median_us",
                "verify_p95_us",
            ),
        )
        writer.writeheader()
        writer.writerow(
            {
                "bit_length": checkpoint.bit_length,
                "revoked_count": len(revoked_indices),
                "encoded_list_bytes": len(checkpoint.encoded_list.encode()),
                "signature_bytes": len(checkpoint.signature),
                "trials": TRIALS,
                "verify_median_us": f"{statistics.median(samples) / 1_000:.3f}",
                "verify_p95_us": f"{percentile(samples, 0.95):.3f}",
            }
        )
    print(output)


if __name__ == "__main__":
    main()
