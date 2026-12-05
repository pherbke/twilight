# Analytical sensitivities, separate single-column figures

Figures 5 and 6 use the same analytical probabilities as the previous combined
plot. Only presentation and figure references changed. No measurements were
rerun. Both probability axes cover 0–100 percent; evidence depth is integer.
Carried permits admission without the verifier's fixed checkpoint set.

From the artifact root, install `matplotlib==3.11.2`, then run:

```
python3 evaluation/plot_analytical_curves.py --outdir build/analytical-rerun
```

Use a fresh output directory. The generator exports separate policy and evidence
PDF/SVG/PNG files as well as the combined preview, numerical CSVs and validation
report. The paper uses only the separate vector PDFs. The single-axis exports
retain the original typography and trim unused surrounding canvas.

All three analytical predictions at mean lag six hours differ from the recorded
simulation by less than 0.31 percentage points. This maximum half-width tolerance
is not each point's own confidence interval: Twilight's prediction lies slightly
outside its recorded pointwise 95 percent interval. The report preserves that
distinction. These are model checks, not validation against real connectivity.
