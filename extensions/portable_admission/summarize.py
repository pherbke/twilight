"""Generate extension-only paper values from the separately recorded results."""

import argparse
import csv
import hashlib
import json
from pathlib import Path


def summarize(results, destination):
    root = Path(__file__).resolve().parents[2]
    report = json.loads((results / "report.json").read_text())
    assert hashlib.sha256((results / "results.csv").read_bytes()).hexdigest() == report["results_sha256"]
    for name, expected in report["source_sha256"].items():
        assert hashlib.sha256((root/name).read_bytes()).hexdigest() == expected, name
    with (results / "results.csv").open(newline="") as source:
        rows = list(csv.DictReader(source))
    assert len(rows) == report["cells"]
    assert sum(int(row["portable_completed"]) for row in rows) == report["executed_portable_completions"]
    for row in rows:
        assert int(row["fixed_ready"]) <= int(row["portable_ready"]) <= int(row["issuer_carried_ready"])
        assert row["portable_ready"] == row["portable_completed"]
        if row["approval_stride"] == "1":
            assert row["portable_ready"] == row["issuer_carried_ready"]
    selected = next(row for row in rows if row["model"] == "exponential"
                    and row["evidence_depth"] == "1" and row["approval_stride"] == "1")
    values = dict(twPortableCells=f'{len(rows):,}',
                  twPortableTrials=f'{report["trials_per_cell"]:,}',
                  twPortableAttempts=f'{report["paired_policy_trial_cells"]:,}',
                  twPortableCompletions=f'{report["executed_portable_completions"]:,}',
                  twPortableFixedLatest=f'{100*int(selected["fixed_ready"])/int(selected["trials"]):.1f}',
                  twPortableReadyLatest=f'{100*int(selected["portable_ready"])/int(selected["trials"]):.1f}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("".join("\\newcommand{\\"+name+"}{"+value+"}\n"
                                   for name, value in values.items()))
    print(json.dumps(values, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--latex", type=Path, required=True)
    arguments = parser.parse_args()
    summarize(arguments.results, arguments.latex)
