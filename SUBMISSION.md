# Twilight for IFIP SEC 2027

[Read the 14-page manuscript](paper/twilight.pdf) or open the [LaTeX source](paper/main.tex). The named submission uses Springer's IFIP proceedings format. From the repository root, run `python3 scripts/build_paper.py` to build the PDF.

The [IFIP SEC 2027 review package](https://github.com/pherbke/twilight/releases/tag/ifip-sec-2027-review-v2) contains the PDF exported from Overleaf, the LaTeX source ZIP, the reproducibility artifact ZIP and their SHA-256 checksums. The Open Science Statement on page 13 links to the read-only Zenodo draft for reviewers.

The [artifact README](README.md) gives the reproduction commands. [Handset evidence](evaluation/iphone-e2e/evidence/) covers three USB sequences and twenty local Wi-Fi sequences. The [Lean model](formal/lean/DenialMemory.lean) specifies the denial-memory rule. The root `MANIFEST.json` verifies the 150 artifact files, and `paper/MANIFEST.json` verifies the 36 manuscript source files.

The [review branch](https://github.com/pherbke/twilight/tree/c5c84192bd4944a469ce02e6f4e94e80759b325d) contains the exact artifact ZIP and its extracted contents. Its SHA-256 is `afd1bb55ffcf0e80648647b3096477cdc5dde15fda70b431614bef689fdaa4fc`. The October manuscript and its review notes are preserved under `archive/pre-ifip-october-2026/`.
