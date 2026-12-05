"""Paired policy and evidence-age study. Replay the archived synthetic lag draws."""
from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path

import numpy as np

from simulate_availability import Scenario, lag_pair, newest_epoch_at

HERE = Path(__file__).resolve().parent
POLICIES = ("Designated", "Twilight", "Carried")


def age_bounds(holder, verifier, k, limit):
    """Inclusive ages of newest/oldest eligible evidence; empty iff low > high."""
    capped = np.minimum
    return {
        "Designated": (np.maximum(holder, verifier), capped(capped(holder+k-1, verifier), limit)),
        "Twilight": (np.maximum(holder, verifier), capped(np.minimum(holder, verifier)+k-1, limit)),
        "Carried": (holder, capped(holder+k-1, limit)),
    }


def check_bounds():
    for h in range(1, 7):
        for v in range(1, 7):
            for k in (1, 2, 4):
                for limit in (1, 3, 6):
                    hs, vs = set(range(h, h+k)), set(range(v, v+k))
                    fresh = set(range(1, limit+1))
                    expected = [hs & {v} & fresh, hs & vs & fresh, hs & fresh]
                    for (lo, hi), eligible in zip(age_bounds(h, v, k, limit).values(), expected):
                        assert set(range(lo, hi+1)) == eligible


def summarize(ages):
    if ages.size == 0:
        return {"count": 0, "median_h": "", "p95_h": "", "age_gt_12h_count": 0}
    median, p95 = np.quantile(ages, [.5, .95], method="inverted_cdf")
    return {"count": ages.size, "median_h": int(median), "p95_h": int(p95),
            "age_gt_12h_count": int(np.count_nonzero(ages > 12))}


def write_csv(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def replay(row):
    d, s = float(row["offline_hours"]), float(row["mean_sync_hours"])
    k, limit = int(row["retained_epochs"]), int(float(row["max_age_hours"]))
    n = int(row["trials"])
    model = row["lag_model"]
    scenario = Scenario(model, d, s, k, limit)
    rng = random.Random(int(row["scenario_seed"]))
    pairs = (lag_pair(scenario, rng) for _ in range(n))
    samples = np.fromiter((-newest_epoch_at(d+lag) for pair in pairs for lag in pair),
                          dtype=np.int32, count=2*n).reshape(n, 2)
    bounds = age_bounds(samples[:, 0], samples[:, 1], k, limit)
    ready = {p: low <= high for p, (low, high) in bounds.items()}
    assert np.all(~ready["Designated"] | ready["Twilight"])
    assert np.all(~ready["Twilight"] | ready["Carried"])
    assert round(100 * np.mean(ready["Twilight"]), 3) == float(row["agreed_percent"])
    base = {key: row[key] for key in ("lag_model", "offline_hours", "mean_sync_hours",
                                      "retained_epochs", "max_age_hours", "scenario_seed", "trials")}
    summaries, histograms, paired = [], [], []
    for policy, (low, high) in bounds.items():
        for choice, ages in (("newest", low), ("oldest", high)):
            selected = ages[ready[policy]]
            summaries.append(dict(**base, policy=policy, choice=choice, **summarize(selected)))
            counts = np.bincount(selected)
            # Sparse histograms preserve every age and allow other revocation times.
            histograms.append(dict(seed=row["scenario_seed"], policy=policy, choice=choice,
                                   counts={str(i): int(counts[i]) for i in np.flatnonzero(counts)}))
    for restricted, broader in (("Designated", "Twilight"), ("Twilight", "Carried")):
        common = ready[restricted] & ready[broader]
        added = ready[broader] & ~ready[restricted]
        diffs = bounds[broader][0][common] - bounds[restricted][0][common]
        paired.append(dict(**base, restricted=restricted, broader=broader, both=int(common.sum()),
                           restricted_only=int((ready[restricted] & ~ready[broader]).sum()),
                           broader_only=int(added.sum()), neither=int((~ready[broader] & ~ready[restricted]).sum()),
                           both_broader_younger=int((diffs<0).sum()), both_same_age=int((diffs==0).sum()),
                           both_broader_older=int((diffs>0).sum()),
                           broader_only_age_gt_12h=int((bounds[broader][0][added]>12).sum())))
    return summaries, histograms, paired


def paper_table(rows):
    focused = {(r["policy"], r["choice"]): r for r in rows
               if r["lag_model"] == "exponential" and float(r["offline_hours"]) == 6
               and float(r["mean_sync_hours"]) == 6 and int(r["retained_epochs"]) == 24
               and float(r["max_age_hours"]) == 24}
    lines = []
    for policy in POLICIES:
        lo, hi = focused[policy, "newest"], focused[policy, "oldest"]
        rate = lambda r: 100 * r["age_gt_12h_count"] / r["count"]
        lines.append(f"{policy} & {lo['count']:,} & {lo['median_h']}/{lo['p95_h']} & "
                     f"{rate(lo):.1f} & {rate(hi):.1f} " + r"\\")
    return "\n".join(lines)+"\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE/"reruns/checkpoint-exposure")
    args = parser.parse_args()
    check_bounds()
    with (HERE/"availability-results.csv").open() as f:
        scenarios = list(csv.DictReader(f))
    assert len({r["scenario_seed"] for r in scenarios}) == len(scenarios) == 324
    summaries, histograms, matched = [], [], []
    for scenario in scenarios:
        s, h, m = replay(scenario)
        summaries.extend(s)
        histograms.extend(h)
        matched.extend(m)
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out/"policy-age.csv", summaries)
    write_csv(out/"paired.csv", matched)
    (out/"age-histograms.jsonl").write_text("".join(json.dumps(h, separators=(",",":"))+"\n" for h in histograms))
    (out/"exposure_rows.tex").write_text(paper_table(summaries))


if __name__ == "__main__":
    main()
