"""Generate the paper heatmap from the archived hourly overlap trials."""
import argparse
import csv
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODELS = ("exponential", "lognormal", "correlated")
ROWS = list(product((1, 6, 24, 72), (1, 6, 24)))
COLS = list(product((24, 72, 168), (1, 4, 24)))


def render(output):
    values = {}
    with (ROOT / "evaluation/availability-results.csv").open() as stream:
        for row in csv.DictReader(stream):
            key = (row["lag_model"], *(float(row[field]) for field in (
                "offline_hours", "mean_sync_hours", "max_age_hours", "retained_epochs")))
            if key in values or int(row["trials"]) != 100000:
                raise ValueError(f"Invalid scenario {key}")
            values[key] = float(row["agreed_percent"])
    if len(values) != len(MODELS) * len(ROWS) * len(COLS):
        raise ValueError("Incomplete grid")
    lines = [r"\begin{tikzpicture}[x=0.54cm,y=0.35cm,font=\footnotesize]"]
    for i, model in enumerate(MODELS):
        left = i * 9.5
        lines.append(rf"\node at ({left + 4},2.9) {{\textbf{{{model.capitalize()}}}}};")
        for j, (age, depth) in enumerate(COLS):
            x = left + j
            if j % 3 == 1:
                lines.append(rf"\node at ({x},1.9) {{$\Delta={age}$}};")
            lines.append(rf"\node at ({x},1) {{{depth}}};")
            for h, (duration, lag) in enumerate(ROWS):
                y = -h - 0.18 * (h // 3)
                value = values[model, duration, lag, age, depth]
                label = str(round(value))
                ink = "white" if value >= 55 else "black"
                lines.append(rf"\fill[twblue!{value:.2f}] ({x-.49},{y-.47}) rectangle ({x+.49},{y+.47});")
                lines.append(rf"\node[text={ink}] at ({x},{y}) {{{label}}};")
                if i == j == 0:
                    lines.append(rf"\node[anchor=east] at (-0.55,{y}) {{{duration}, {lag}}};")
    lines.extend([r"\node[anchor=east] at (-0.55,1) {$(d,s)$};",r"\end{tikzpicture}"])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "paper/results/retention_heatmap.tex")
    render(parser.parse_args().output)
