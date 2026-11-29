# Twilight

Exact checkpoint agreement for bounded-freshness offline credential verification.

Twilight studies an **optional verifier-preapproval policy**: the verifier fixes its admitted checkpoint identities during preparation and imports no new identities at the encounter. An offline holder selects the newest exact issuer/epoch/checkpoint-digest identity shared with that set, subject to a maximum evidence age. Independent approval can itself be carried offline; it does not require matching caches. If the verifier permits importing issuer-signed state or portable admission evidence, the fixed-set assumption is relaxed. The paired synthetic Carried comparison measures issuer-authenticated state under its more permissive policy; it does not evaluate a portable-approval mechanism.

## Evaluated scope

- Immutable checkpoint, policy, offer, and agreement objects; canonical offer JSON.
- Exact intersection and newest-fresh selection with separate unavailable, stale, expired, and locally observed fork outcomes.
- Bounded per-issuer history with predecessor checks, caller-authorized gaps, and an in-memory high-water mark independent of eviction.
- Non-private Ed25519-signed compressed Bitstring status checking and a separate signed credential/index/encounter profile.
- 80 core/analysis tests, 16 separate portable-admission tests, 324 reproducible scenarios (32.4 million synthetic trials), and local processing benchmarks.

The status-only component adapter's `StatusResult.VALID` means a clear authenticated status bit. Credential authentication, proof of possession and index binding require a presentation profile. In the separate handset study, an adapted EUDI iOS reference wallet presented synthetic credentials to a Mac verifier over paired USB and local Wi-Fi. Both services checked the presented list, and the per-credential service also consulted its recorded denials. The Mac retained the complete signed newer list in its receipt log in two USB sequences. In a third USB sequence a fresh process signed the minimal receipt-log inventory before issuing the second offer. Twenty further sequences used the Mac Wi-Fi interface and supplied 20 offer-to-commit measurements for each of the three decisions. The artifact includes public verification inputs, timing records and the limits of first-list replay. See [handset evidence and reproduction](evaluation/iphone-e2e/evidence/README.md).

## Reproduce

Python 3.11+ and `cryptography>=43` are required. `pytest` is used for validation.

```sh
python3 -m pip install -e . pytest
python3 -m pytest -q -p no:cacheprovider tests
python3 scripts/verify_evidence.py
python3 scripts/verify_evidence.py --reproduce
```

The optional `--reproduce` run regenerates the 324-scenario availability grid in a temporary directory and compares the CSV byte for byte. To repeat the Table 4 selection and encoding measurements and the signed-list checks, run the following commands. They write fresh timings under `evaluation/reruns/`.

```sh
python3 evaluation/benchmark_witness_core.py
python3 evaluation/benchmark_bitstring.py
```

Table 4 times selection with an all-ready witness lookup and, separately, offer encoding with SHA-256. The 2,000 warm-ups apply to selection. The historical driver `benchmark_core.py` omits the witness lookup. Timings vary with hardware and load.

## Finalization evidence

For the per-credential service policy, `formal/lean/DenialMemory.lean` proves denial after an authenticated revocation across any finite history, continued access for an unrevoked control with valid evidence, and identical subsequent decisions after membership-preserving restoration. Run `formal/lean/check_exact.py` with the pinned toolchain to compare the executable model with the recorded decisions.

The experimental non-private presentation profile adds issuer-authenticated holder/index binding, verifier-signed offers, holder signatures over the complete encounter, conservative clock margins, per-session replay rejection, and local byte/decode budgets. It exposes holder key and status index; it is not a privacy fallback or a W3C/OpenID wallet.

`evaluation/completed_verification.py` executes synthetic encounters; `completion-results.csv` records 9,000 attempts and 6,434 completed presentations. Timing rows and source hashes are separate from the frozen status-only component benchmarks. `analytical_availability.py` derives the independent-exponential model; `coverage_cases.py` demonstrates why overlap ratios are not trust scores. Run `python3 scripts/verify_finalization.py` to check added evidence. Use a separate copy for fresh measurement runs.

Full protocol algorithms, derivations and optional recovery design: `docs/FORMAL-PROTOCOL-AND-ANALYSIS.md`. Private wallet integration and erasure-coded recovery are not implemented.


This anonymous reference artifact is provided for review. Public redistribution licensing remains to be resolved. No predecessor keys or repository history are included.
