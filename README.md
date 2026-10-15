# Twilight

Exact checkpoint agreement for bounded-freshness offline credential verification.

Twilight studies an **optional verifier-preapproval policy**: the verifier fixes its admitted checkpoint identities during preparation and imports no new identities at the encounter. An offline holder selects the newest exact issuer/epoch/checkpoint-digest identity shared with that set, subject to a maximum evidence age. Independent approval can itself be carried offline; it does not require matching caches. If the verifier permits importing issuer-signed state or portable admission evidence, the fixed-set assumption is relaxed. The paired synthetic Carried comparison measures issuer-authenticated state under its more permissive policy; it does not evaluate a portable-approval mechanism.

## Evaluated scope

- Immutable checkpoint, policy, offer, and agreement objects; canonical offer JSON.
- Exact intersection and newest-fresh selection with separate unavailable, stale, expired, and locally observed fork outcomes.
- Bounded per-issuer history with predecessor checks, caller-authorized gaps, and an in-memory high-water mark independent of eviction.
- Non-private Ed25519-signed compressed Bitstring status checking and a separate signed credential/index/encounter profile.
- 80 core/analysis tests, 16 separate portable-admission tests, 324 reproducible scenarios (32.4 million synthetic trials), and local processing benchmarks.

The status-only component adapter's `StatusResult.VALID` means a clear authenticated status bit. It does not authenticate a credential, prove possession, or bind that credential to the supplied index. The public offer digest can be recomputed and does not authenticate the holder. No private proof, mobile wallet, production wire parser, persistent protected store, or measured transport is implemented.

## Reproduce

Python 3.11+ and `cryptography>=43` are required. `pytest` is used for validation.

```sh
python3 -m pip install -e . pytest
python3 -m pytest -q -p no:cacheprovider tests
python3 scripts/verify_evidence.py
python3 scripts/verify_evidence.py --reproduce
```

The final command reproduces all simulations in a temporary directory and compares bytes. Benchmark repeats write to `evaluation/reruns/`, preserving recorded CSVs:

```sh
python3 evaluation/benchmark_core.py
python3 evaluation/benchmark_bitstring.py
```

Timing varies by host and load; reproduce the procedure rather than expect identical timings.

## Finalization evidence

The experimental non-private presentation profile adds issuer-authenticated holder/index binding, verifier-signed offers, holder signatures over the complete encounter, conservative clock margins, per-session replay rejection, and local byte/decode budgets. It exposes holder key and status index; it is not a privacy fallback or a W3C/OpenID wallet.

`evaluation/completed_verification.py` executes synthetic encounters; `completion-results.csv` records 9,000 attempts and 6,434 completed presentations. Timing rows and source hashes are separate from the frozen status-only component benchmarks. `analytical_availability.py` derives the independent-exponential model; `coverage_cases.py` demonstrates why overlap ratios are not trust scores. Run `python3 scripts/verify_finalization.py` to check added evidence. Use a separate copy for fresh measurement runs.

Full protocol algorithms, derivations and optional recovery design: `docs/FORMAL-PROTOCOL-AND-ANALYSIS.md`. Private wallet integration and erasure-coded recovery are not implemented.


This anonymous reference artifact is provided for review. Public redistribution licensing remains to be resolved. No predecessor keys or repository history are included.

## Manuscript

The current anonymous manuscript is `paper/twilight.pdf` (10 pages). Its entry point is `paper/main.tex`. Run `python3 scripts/build_paper.py --output build/paper` with TeX Live and Poppler installed.

The analytical contribution treats checkpoint retention, witness depth, and freshness jointly under fixed admission. Existing historical-status and authentication mechanisms are composed, not introduced as new cryptographic primitives. Timings retain their recorded provenance; the chip model and independent-session variability were not recorded.

Additional validation: `python3 scripts/verify_finalization.py` and `python3 -m pytest -q extensions/portable_admission`. Lean instructions are in `formal/lean/README.md`.
