#!/usr/bin/env python3
"""Monte Carlo model of Twilight common-checkpoint availability.

This is a protocol-level model, not a deployment trace. Each device's last
successful preparation precedes a fixed offline duration plus exponential,
lognormal, or shared-outage synchronization lag. Checkpoints are periodic.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import math
import random
from dataclasses import dataclass
from pathlib import Path


SEED = 2027
TRIALS = 100_000
EPOCH_HOURS = 1.0


@dataclass(frozen=True)
class Scenario:
    lag_model: str
    offline_hours: float
    mean_sync_hours: float
    retained_epochs: int
    max_age_hours: float


def newest_epoch_at(age_hours: float) -> int:
    """Epoch identifiers are relative; epoch 0 is issued at encounter time."""
    return math.floor(-age_hours / EPOCH_HOURS)


def lag_pair(s: Scenario, rng: random.Random) -> tuple[float, float]:
    """Draw two preparation lags with the declared marginal mean."""
    if s.lag_model == "exponential":
        return (
            rng.expovariate(1.0 / s.mean_sync_hours),
            rng.expovariate(1.0 / s.mean_sync_hours),
        )
    if s.lag_model == "lognormal":
        sigma = 1.0
        mu = math.log(s.mean_sync_hours) - sigma * sigma / 2
        return rng.lognormvariate(mu, sigma), rng.lognormvariate(mu, sigma)
    if s.lag_model == "correlated":
        # A shared outage and an independent device delay each contribute half
        # of the mean.  The resulting pair has correlation 0.5.
        half_mean = s.mean_sync_hours / 2
        shared = rng.expovariate(1.0 / half_mean)
        return (
            shared + rng.expovariate(1.0 / half_mean),
            shared + rng.expovariate(1.0 / half_mean),
        )
    raise ValueError(f"unknown lag model: {s.lag_model}")


def outcome(s: Scenario, rng: random.Random) -> str:
    holder_lag, verifier_lag = lag_pair(s, rng)
    holder_age = s.offline_hours + holder_lag
    verifier_age = s.offline_hours + verifier_lag
    holder_latest = newest_epoch_at(holder_age)
    verifier_latest = newest_epoch_at(verifier_age)
    candidate = min(holder_latest, verifier_latest)
    oldest_holder = holder_latest - s.retained_epochs + 1
    oldest_verifier = verifier_latest - s.retained_epochs + 1
    if candidate < max(oldest_holder, oldest_verifier):
        return "NO_COMMON_EPOCH"
    candidate_age = -candidate * EPOCH_HOURS
    if candidate_age > s.max_age_hours:
        return "UNKNOWN_STALE"
    return "AGREED"


def wilson(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    radius = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return center - radius, center + radius


def main() -> None:
    scenarios = [
        Scenario(model, d, sync, retained, max_age)
        for model in ("exponential", "lognormal", "correlated")
        for d in (1.0, 6.0, 24.0, 72.0)
        for sync in (1.0, 6.0, 24.0)
        for retained in (1, 4, 24)
        for max_age in (24.0, 72.0, 168.0)
    ]
    rows: list[dict[str, object]] = []
    for scenario in scenarios:
        scenario_key = (
            f"{SEED}:{scenario.lag_model}:{scenario.offline_hours}:"
            f"{scenario.mean_sync_hours}:{scenario.retained_epochs}:{scenario.max_age_hours}"
        )
        scenario_seed = int.from_bytes(hashlib.sha256(scenario_key.encode()).digest()[:8], "big")
        rng = random.Random(scenario_seed)
        counts = {"AGREED": 0, "NO_COMMON_EPOCH": 0, "UNKNOWN_STALE": 0}
        for _ in range(TRIALS):
            counts[outcome(scenario, rng)] += 1
        lo, hi = wilson(counts["AGREED"], TRIALS)
        rows.append(
            {
                "seed": SEED,
                "scenario_seed": scenario_seed,
                "trials": TRIALS,
                "lag_model": scenario.lag_model,
                "epoch_hours": EPOCH_HOURS,
                "offline_hours": scenario.offline_hours,
                "mean_sync_hours": scenario.mean_sync_hours,
                "retained_epochs": scenario.retained_epochs,
                "max_age_hours": scenario.max_age_hours,
                "agreed_percent": round(100 * counts["AGREED"] / TRIALS, 3),
                "agreed_ci95_low": round(100 * lo, 3),
                "agreed_ci95_high": round(100 * hi, 3),
                "no_common_percent": round(100 * counts["NO_COMMON_EPOCH"] / TRIALS, 3),
                "unknown_stale_percent": round(100 * counts["UNKNOWN_STALE"] / TRIALS, 3),
            }
        )
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "reruns" / "availability-results.csv")
    output = parser.parse_args().output
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} scenarios to {output}")


if __name__ == "__main__":
    main()
