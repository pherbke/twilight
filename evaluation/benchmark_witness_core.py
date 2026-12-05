#!/usr/bin/env python3
"""Microbenchmark of explicit all-ready identity-cache selection."""

from __future__ import annotations

import argparse
import csv
import gc
import hashlib
import os
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from twilight import Checkpoint, EpochOffer, FreshnessPolicy, agree_epoch  # noqa: E402


RUNS = 20_000
WARMUP_RUNS = 2_000
NOW = datetime(2026, 8, 27, 12, 0, tzinfo=timezone.utc)


def percentile(values: list[int], q: float) -> float:
    ordered = sorted(values)
    return float(ordered[round((len(ordered) - 1) * q)])


def main() -> None:
    rows: list[dict[str, object]] = []
    for count in (1, 4, 24, 168):
        checkpoints = tuple(
            Checkpoint(
                "did:example:issuer",
                epoch,
                f"sha256:{epoch:064x}",
                NOW - timedelta(minutes=count - epoch),
                NOW + timedelta(days=1),
                f"sha256:{epoch - 1:064x}" if epoch else None,
            )
            for epoch in range(count)
        )
        offer = EpochOffer(
            issuer="did:example:issuer",
            acceptable=tuple(c.identity for c in checkpoints),
            verifier_time=NOW,
            policy=FreshnessPolicy(timedelta(days=1)),
            valid_for=timedelta(minutes=5),
            challenge=b"t" * 32,
            context="benchmark:offline-gate",
            proof_suites=("reference-proof-v1",),
        )
        ready_ids = {c.identity for c in checkpoints}
        def evidence_ready(c):
            return c.identity in ready_ids
        for _ in range(WARMUP_RUNS):
            if agree_epoch(checkpoints, offer, NOW, evidence_ready=evidence_ready).checkpoint is None:
                raise RuntimeError("benchmark warm-up scenario failed to agree")

        selection_samples: list[int] = []
        binding_samples: list[int] = []
        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            for _ in range(RUNS):
                start = time.perf_counter_ns()
                result = agree_epoch(checkpoints, offer, NOW, evidence_ready=evidence_ready)
                selection_samples.append(time.perf_counter_ns() - start)
                if result.checkpoint is None:
                    raise RuntimeError("benchmark scenario failed to agree")
                start = time.perf_counter_ns()
                hashlib.sha256(offer.canonical_bytes()).digest()
                binding_samples.append(time.perf_counter_ns() - start)
        finally:
            if gc_was_enabled:
                gc.enable()
        encoded = offer.canonical_bytes()
        rows.append(
            {
                "runs": RUNS,
                "warmup_runs": WARMUP_RUNS,
                "retained_epochs": count,
                "offer_bytes_json": len(encoded),
                "selection_median_us": round(statistics.median(selection_samples) / 1000, 3),
                "selection_p95_us": round(percentile(selection_samples, 0.95) / 1000, 3),
                "binding_median_us": round(statistics.median(binding_samples) / 1000, 3),
                "binding_p95_us": round(percentile(binding_samples, 0.95) / 1000, 3),
                "python": sys.version.split()[0],
                "platform": os.uname().machine,
            }
        )
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "reruns" / "witness-core-benchmark-results.csv")
    output = parser.parse_args().output
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {output}")


if __name__ == "__main__":
    main()
