# Evaluation evidence

`availability-results.csv` contains 324 scenarios with 100,000 trials each (32.4M total), seed 2027. Independent exponential, lognormal, and shared-outage lag models vary offline duration, synchronization lag, retained history and maximum age. The shared-outage model changes both dependence and the marginal distribution. These are synthetic outcomes, not deployment forecasts. A complete reproduction on 14 October 2026 matched the original file byte-for-byte.

`core-benchmark-results.csv` and `bitstring-benchmark-results.csv` record sequential local reruns after the final adapter checks were added on 14 October 2026. Original timing results were preserved in the local revision archive. `MEASUREMENT_ENVIRONMENT.json` records environment and sampling details. These earlier core timings cover selection and canonical encoding/hash; the current paper uses the readiness-aware timings identified below. Adapter timings cover signed-list status checking. Credential possession, private proofs, radio, energy and complete wallet latency are excluded.

From the artifact root:

```sh
python3 scripts/verify_evidence.py
python3 scripts/verify_evidence.py --reproduce
python3 evaluation/benchmark_witness_core.py
python3 evaluation/benchmark_bitstring.py
```

The verification script checks recorded hashes and study invariants. The optional `--reproduce` step regenerates the 324-cell availability grid in a temporary directory and compares exact bytes. Standalone simulation and benchmark repeats write under `evaluation/reruns/` by default; `--output PATH` chooses another location. Do not overwrite recorded evidence accidentally. Timing repeats vary by hardware, dependencies, scheduling and load.

The artifact is Python 3.11+; the frozen local rerun used Python 3.12.4, cryptography 43.0.3, arm64, macOS 26.6.2. `EVIDENCE_MANIFEST.json` binds source and evidence files. The paper's figures/tables and stated values must remain consistent with these CSVs.

## Paired policy comparison and byte accounting

```sh
python3 evaluation/compare_policies.py
python3 evaluation/measure_evidence_sizes.py
python3 -m unittest discover -s tests -v
```

Expected: 12 comparison rows (3 models x 4 policies), 100,000 paired draws/model, and 72 Python tests in the current artifact. The policy script reuses the exact recorded k=24 scenario seeds; it does not add 300,000 independent observations to the original study. All policies retain 24 versions. `designated` offers only V's latest version; `twilight` offers V's window; `latest_only` requires equal latest versions; `holder_carried` admits H's latest authentic state without verifier preapproval. Epoch intervals and age checks are implemented separately from the protocol kernel. All policies operate on the same draw per trial.

The comparison tests enforce the expected nesting latest-only <= designated <= Twilight <= holder-carried. The Twilight column must exactly equal the corresponding original CSV row. The original k=1 row uses a different scenario seed and must not be confused with the paired latest-only counterfactual.

`evidence-sizes.json` reports deterministic fixture bytes, not timings. A hypothetical response JSON contains the canonical checkpoint body, hexadecimal signature, status index and public offer digest. It is not a standardized wire profile or authenticated credential presentation. The 24-record storage estimate multiplies one fixture's size; it omits object overhead, witness variation, delta compression, keys and full credential proofs. Repeated execution must produce byte-identical comparison CSV and size JSON.

## Historical evidence retention (14 October follow-up)

`historical_witnesses.py` produces `witness-retention.csv` and `historical-witnesses.json` (default output: `reruns/history/`). It reuses the three existing fixed-k scenario seeds with evidence depths 1/4/24. The model assumes consecutive available evidence and excludes cryptographic failures. A separate 24-state signed-list/trusted-root sparse-Merkle fixture tests later revocation, path retention and serialized payload accounting. It is non-private and does not authenticate a credential's assigned index. Path bytes and signed-list bytes exclude different metadata and must not be described as equal-function wire formats. The historical study is covered by nine tests; `verify_evidence.py` reconstructs this new study exactly. Original executable kernel/adapter and timing evidence are unchanged.

## Readiness-aware kernel revision (supersedes prior executable/timing counts)

The kernel now checks local evidence readiness after conflict, overlap and freshness checks. The October readiness revision had 53 tests. The separate consecutive-history checker compares 588 cases against the Python history model. Original result CSVs remain unchanged; current paper timings come from `witness-core-benchmark-results.csv` and `witness-bitstring-benchmark-results.csv`. The core benchmark includes an all-ready identity-set lookup callback, excluding witness reconstruction and storage IO. `WITNESS_MEASUREMENT_ENVIRONMENT.json` records exact current source hashes. Run `benchmark_witness_core.py` and `benchmark_bitstring.py` to reproduce measurements into separate files.

`witness-conditional.csv` derives overall and conditional readiness from the original nine retention rows. Denominators are respectively all encounters and fresh shared-root encounters. These are modeled selection opportunities, not accepted private proofs. `summarize_witness_retention.py` regenerates this table without random draws. The original 32.4M-trial data and historical fixture remain unchanged.

## Finalization additions (supersedes earlier test-count summaries)

The October finalization suite contained 72 Python tests. The IFIP revision has 80 core and analysis tests and 16 separate portable-admission tests. The original 53 tests, raw CSVs, core code and timings remain unchanged. New modules implement compatibility diagnostics and a separate authenticated non-private profile.

- `analytical_availability.py` / `analytical-results.csv`: exact independent-exponential formulas, enumeration and nine 100k-draw Monte Carlo configurations.
- `coverage_cases.py` / `coverage-cases.json`: directional ratios and stale/missing-evidence counterexamples.
- `completed_verification.py` / `completion-results.csv` / `completion-timings.csv`: 9,000 controlled synthetic attempts, 6,434 authenticated non-private completions. All fixture credentials have a clear status bit; missing evidence follows newest-m retention. Counts are not deployment availability estimates.
- `COMPLETION_ENVIRONMENT.json`: no-warm-up sequential timing distribution, response serialization size, environment and exact executed source hashes.
- `FINALIZATION_MANIFEST.json`: hashes for added evidence and formal model.

Run `python3 scripts/verify_finalization.py` after the original evidence verifier. New experiment scripts write to their named CSVs; use a separate extracted copy for reruns. Private proof, network, mobile and energy results remain absent. Detailed algorithms and the optional unimplemented recovery design are in `docs/FORMAL-PROTOCOL-AND-ANALYSIS.md`.

## Formal verification and final reproduction

Lean 4.35.0 checks 19 main theorems across the consecutive-history, arbitrary-list and denial-memory modules. `formal/lean/check.py` retains 588 availability-model examples; `check_exact.py` adds 578 comparisons against the actual Python selector and 100 receipt checks. It also checks 42 recorded per-credential service decisions against the executable denial model. Cryptography and Python refinement remain outside the proofs. Build and axiom logs are packaged.

For a fresh executed-completion run, copy the source and evaluation scripts into a separate artifact root before running `completed_verification.py`, because it writes timing and environment files. Compare `completion-results.csv` with the recorded outcome file; timings are expected to vary and must remain separately labeled. Finalization uses a separate replay folder and preserves every recorded CSV.
