# Twilight: Limits of Retained Status Information in Offline Credential Verification

Companion repository for the IFIP SEC 2027 manuscript. This snapshot contains the current paper, executable artifact and recorded evidence.

## Start here

| Resource | Contents |
| --- | --- |
| [Paper](paper/twilight.pdf) | Current 14-page manuscript |
| [Reviewer guide](docs/REVIEWER-GUIDE.md) | Claims, evidence, limitations and reproduction commands |
| [Artifact ZIP](release/Twilight-anonymous-artifact.zip) | Self-contained code, tests, proofs and recorded evidence |
| [LaTeX source ZIP](release/Twilight-LaTeX-source.zip) | Self-contained manuscript source; open `main.tex` in Overleaf |
| [Release checksums](release/SHA256SUMS.json) | SHA-256 hashes of both ZIPs and the paper |

## Research question and evidence

What must an offline reader retain after learning that a credential is revoked? Twilight characterizes when retained information determines a credential assignment's status at a reference checkpoint. In the signed three-credential restart experiment, consulting the complete newer status list denied both a returning revoked credential and a revoked credential on its first visit, while admitting the valid control. An individual denial record covered only the revocation previously observed. These results assume permanent revocation, stable assignments and faithful restoration.

The artifact includes the four-policy desktop comparison, an independent go-statuslist component check, signed handset records, Lean models and the [full 324-cell sensitivity grid](paper/figures/fig_ifip_retention.pdf). The grid models checkpoint availability and evidence age; it is synthetic. The handset study used one adapted wallet and reader and compared two policies. The Lean results establish specified decision-level properties and do not establish end-to-end cryptographic security. Private-wallet and IoT implementations remain future work.

## Reproduce the checks

From the repository root, with Python 3.11+:

```sh
python3 -m pip install -e . pytest
python3 -m pytest -q -p no:cacheprovider tests extensions/portable_admission/test_admission.py
python3 scripts/verify_evidence.py
python3 scripts/verify_finalization.py
```

The [reviewer guide](docs/REVIEWER-GUIDE.md) gives Lean, Go, handset-replay and full-grid reproduction instructions, including prerequisites and evidence limits. Fresh benchmark runs write separately; recorded measurements retain their original scope.

## Build the paper

The sole manuscript entry point is `paper/main.tex`. With a full TeX Live installation and Poppler (`pdfinfo`):

```sh
python3 scripts/build_paper.py --output build/ifip-sec2027
```

The build checks the pinned Springer template, named authors, standard dimensions, references, overfull boxes and the 14-page limit. The source ZIP uses a flat layout for Overleaf and includes its own manifest and build script.

`MANIFEST.json` records every file in this repository snapshot except itself. Each downloadable ZIP has a separate internal manifest. The default branch contains the current reviewer snapshot. This is a research reference artifact; no additional redistribution licence is granted by this snapshot.
