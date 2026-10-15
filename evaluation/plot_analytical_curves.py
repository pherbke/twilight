"""Render exact Section 7.3 sensitivities, not measured completion rates."""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

from analytical_availability import latest, probability

ROOT = Path(__file__).resolve().parents[1]
STEM = "twilight_analytical_curves"


def policy_probabilities(mean_lag, retained=24, age_periods=17):
    if mean_lag <= 0 or retained < 1:
        raise ValueError("positive mean lag and retention required")
    decay = math.exp(-1 / mean_lag)
    return {
        "designated": latest(decay, retained, age_periods),
        "twilight": probability(decay, retained, retained, age_periods),
        "holder_carried": 0.0 if age_periods < 0 else 1 - decay ** (age_periods + 1),
    }


def curve_rows():
    policies = []
    for step in range(231):
        mean_lag = 1 + step / 10
        for policy, value in policy_probabilities(mean_lag).items():
            policies.append(dict(mean_lag_hours=mean_lag, policy=policy, probability=value))
    evidence = []
    for mean_lag in (1, 6, 24):
        decay = math.exp(-1 / mean_lag)
        for depth in range(1, 25):
            evidence.append(dict(mean_lag_hours=mean_lag, evidence_depth=depth,
                                 probability=probability(decay, 24, depth, 17)))
    return policies, evidence


def regression_checks():
    exact = policy_probabilities(6)
    rows = list(csv.DictReader((ROOT / "evaluation/policy-comparison.csv").open()))
    checks = []
    for row in rows:
        if row["model"] != "exponential" or row["policy"] not in exact:
            continue
        predicted = 100 * exact[row["policy"]]
        difference = predicted - float(row["percent"])
        assert abs(difference) < 0.31
        checks.append(dict(policy=row["policy"], analytical_percent=predicted,
                           simulation_percent=float(row["percent"]),
                           difference_percentage_points=difference,
                           inside_recorded_pointwise_95_interval=(
                               float(row["ci95_low"]) <= predicted <= float(row["ci95_high"]))))
    assert len(checks) == 3
    return checks


def render(policies, evidence, destination):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MultipleLocator

    settings = {
        "font.family": "STIXGeneral", "mathtext.fontset": "stix",
        "font.size": 8.5, "axes.titlesize": 9.5, "axes.titleweight": "bold",
        "axes.labelsize": 8.5, "xtick.labelsize": 8, "ytick.labelsize": 8,
        "legend.fontsize": 8, "axes.linewidth": 0.65,
        "pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "path",
        "svg.hashsalt": "twilight-analytical-sensitivity-v1",
        "savefig.facecolor": "white",
    }
    blue, green, gray, orange = "#547A95", "#356B52", "#687880", "#B56F2A"
    with plt.rc_context(settings):
        figure, axes = plt.subplots(1, 2, figsize=(7, 2.24))
        figure.subplots_adjust(left=0.065, right=0.985, top=0.84, bottom=0.30, wspace=0.30)
        for axis in axes:
            axis.set(xlim=(1, 24), ylim=(0, 100), xticks=(1, 6, 12, 18, 24))
            axis.yaxis.set_major_locator(MultipleLocator(20))
            axis.grid(axis="y", color="#D9DFE3", linewidth=0.5)
            axis.set_axisbelow(True)
            axis.tick_params(direction="in", length=3, width=0.65)
            for spine in axis.spines.values():
                spine.set_color(gray)
        for policy, label, color, line in (
            ("designated", "Designated", blue, "--"),
            ("twilight", "Twilight", green, "-"),
            ("holder_carried", r"Carried$^{\dagger}$", gray, "-."),
        ):
            selected = [row for row in policies if row["policy"] == policy]
            axes[0].plot([row["mean_lag_hours"] for row in selected],
                         [100 * row["probability"] for row in selected],
                         label=label, color=color, linestyle=line, linewidth=1.45)
        for mean_lag, color, line, marker in (
            (1, blue, "--", "s"), (6, green, "-", "o"), (24, orange, "-.", "D"),
        ):
            selected = [row for row in evidence if row["mean_lag_hours"] == mean_lag]
            axes[1].plot([row["evidence_depth"] for row in selected],
                         [100 * row["probability"] for row in selected],
                         label=rf"$s={mean_lag}$ h", color=color, linestyle=line,
                         marker=marker, markersize=2.2, linewidth=1.35, markeredgewidth=0.3)
        axes[0].set(title="(a) Checkpoint-selection policies",
                    xlabel=r"Mean synchronization lag $s$ (h)",
                    ylabel="Readiness probability (%)")
        axes[1].set(title="(b) Evidence-retention sensitivity",
                    xlabel=r"Retained evidence versions $m$",
                    ylabel="Evidence-ready probability (%)")
        for axis in axes:
            axis.legend(loc="upper center", bbox_to_anchor=(0.5, -0.40),
                        ncol=3, frameon=False, handlelength=2.4,
                        handletextpad=0.4, columnspacing=0.9, borderaxespad=0)
        figure.savefig(destination / (STEM + ".pdf"),
                       metadata={"Creator": "Twilight analytical model", "CreationDate": None,
                                 "ModDate": None, "Title": "Analytical sensitivity, not measured encounters"})
        figure.savefig(destination / (STEM + ".svg"), metadata={"Date": None})
        figure.savefig(destination / (STEM + ".png"), dpi=300)
        for axis, suffix in zip(axes, ("policies", "evidence")):
            for other in axes:
                other.set_visible(other is axis)
            axis.set_title(axis.get_title()[4:])
            figure.canvas.draw()
            bounds = axis.get_tightbbox(figure.canvas.get_renderer())
            bounds = bounds.transformed(figure.dpi_scale_trans.inverted()).padded(0.03)
            name = "twilight_analytical_" + suffix
            figure.savefig(destination / (name + ".pdf"), bbox_inches=bounds,
                           metadata={"Creator": "Twilight analytical model", "CreationDate": None,
                                     "ModDate": None, "Title": axis.get_title()})
            figure.savefig(destination / (name + ".svg"), bbox_inches=bounds,
                           metadata={"Date": None})
            figure.savefig(destination / (name + ".png"), bbox_inches=bounds, dpi=300)
        plt.close(figure)
    return matplotlib.__version__


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outdir", type=Path, required=True)
    arguments = parser.parse_args()
    destination = arguments.outdir
    names = [STEM + suffix for suffix in (".pdf", ".svg", ".png")]
    names += ["twilight_analytical_" + panel + suffix
              for panel in ("policies", "evidence") for suffix in (".pdf", ".svg", ".png")]
    names += ["policy-curves.csv", "evidence-curves.csv", "validation.json"]
    if any((destination / name).exists() for name in names):
        raise SystemExit("Use a fresh output directory; recorded files are not overwritten.")
    policies, evidence = curve_rows()
    checks = regression_checks()
    destination.mkdir(parents=True, exist_ok=True)
    for name, rows in (("policy-curves.csv", policies), ("evidence-curves.csv", evidence)):
        with (destination / name).open("w", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    version = render(policies, evidence, destination)
    inputs = ["evaluation/plot_analytical_curves.py", "evaluation/analytical_availability.py",
              "evaluation/policy-comparison.csv", "tests/test_analytical_curves.py"]
    report = dict(scope="Exact analytical predictions under independent exponential lags; not measurements or field validation.",
                  parameters=dict(publication_hours=1, offline_hours=6, max_age_hours=24,
                                  retained_checkpoints=24, A=17),
                  policy_rows=len(policies), evidence_rows=len(evidence), matplotlib=version,
                  figure_inches=[7, 2.24], font_family="STIXGeneral",
                  regression_tolerance_percentage_points=0.31, regression_checks=checks,
                  interval_note="The tolerance is not each point's confidence interval. Twilight lies just outside its recorded pointwise 95% interval.",
                  evidence_depth_note="Only integer depths 1 through 24 are evaluated; connecting lines guide the eye.",
                  source_sha256={name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in inputs},
                  output_sha256={name: hashlib.sha256((destination / name).read_bytes()).hexdigest()
                                 for name in names if name != "validation.json"})
    (destination / "validation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
