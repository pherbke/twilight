# Twilight: final response to the reviews

The revision scopes exact checkpoint selection under verifier authorization,
bounded historical freshness and evidence readiness. An optional portable
admission composition is distinguished from the main fixed-set profile.
Citation keys, labels, plotted values and equations are retained. No deployment,
private-wallet or end-to-end formal-verification result is added.

| Review concern | Final resolution | Evidence and remaining scope |
|---|---|---|
| Preapproval lacks a precise purpose | Scope the installed fixed set as a closed-set constraint, not a consequence of independent approval. Add an optional bounded portable-approval advertisement before the ordinary offer. | Deployment demand and operator-review benefit remain unvalidated. Existing modeled policy costs are unchanged. The separate portable prototype has 16 tests and 63 synthetic phase-swept cells, not field evidence or transferred timing/Lean guarantees. |
| Holder clock can invalidate completion | Retain the implemented local time checks. Conditional completion requires an active local offer, nonempty eligible set, successful evidence processing/delivery and selected-state receipt validity. | Common-clock experimental conditions are explicit; no unconditional liveness result. |
| Status root and checkpoint identity are conflated | R_e represents status state; h_e hashes the canonical unsigned body containing that state and metadata. The encounter digest binds h_e to the complete offer. | Legacy `root` fields denote h_e. No wire format or measured executable was changed. |
| Lean scope could be overstated | C1 now explicitly says typed guards, not end-to-end verification. Retain the Lean modules, checkers, build and axiom logs. | 16 main theorems, 24 named including helpers; no admissions/custom axioms. 578 selector comparisons, 100 receipt cases and 588 earlier model cases do not prove Python refinement. Authentication, metadata binding, conflict admission, replay, persistence and cryptography remain outside the checked refinement. |
| Recorded experiments were not reproduced | Rerun all 324 availability scenarios and execute the 9,000 non-private encounters in an isolated copy. | Both outcome CSVs match exactly. Fresh replay timings remain separate; the paper retains the recorded timing measurements. This is internal reproduction, not an external independent audit. |
| Model results resemble protocol-performance claims | Abstract, evaluation, conclusion, Figure 3 and Table 2 identify modeled readiness or fresh overlap. State excluded acquisition, transport, proof failure, expiry, clocks and storage. | The 32.4 million trials model hourly indices. The separate 9,000 typed non-private executions are not field availability. No new connectivity/mobile/proof experiment is claimed. |
| False-acceptance testing is not enumerated | Record actual verifier calls made by the existing fixture tests, preserving every assertion and executable. Generate paper counts from these recorded outcomes. | Authenticated profile: 16 negative cases in eight classes, zero VALID; two positive controls. Status-only adapter: ten negative cases, two controls and one documented accepted public-digest rebind. Full matrix and changes are in the CSV. Finite fixtures give no security advantage bound. |
| Overlap, readiness and completion are conflated | Define overlap, fresh overlap, readiness, selection/agreement, completion and VALID explicitly. Figure 3 shows modeled overlap; Figure 4 distinguishes modeled readiness and executed completion. | In particular, 90.5% modeled fresh overlap is not end-to-end validation success. Conditional readiness rates have an explicitly different denominator. |
| Protocol/documentation inconsistencies | Define coverage on identity sets; define NO_COMMON_EPOCH relative to the offered set; distinguish initial simulated windows from unmodeled acquisition. | Security/novelty/threat documents now distinguish the status-only component from the implemented signed presentation profile. |
| Presentation and template | Retain normal ACM dimensions, single-column tables and native vector figures; revise short prose endings. | The literature revision adds three primary sources; current pagination, reference count and clean checks are recorded in the submission audit. |

The selection rule is elementary. The contribution rests on the joint
retention/freshness characterization and the gap between shared checkpoints,
usable evidence and completed verification. AnonCreds, PRC, CoSi and HRCred
bound claims about historical selection, portable proof, approval and stale
acceptance. A fixed set needs an external closed-set requirement. Where every
checkpoint has available portable approval, cache intersection adds no benefit.

Full private protocol proofs, deployment validation and mobile integration
remain future work. Clearer reporting does not supply external validity.

## Enumerated negative fixtures

| Authenticated-profile class | Cases |
|---|---:|
| Credential binding | 4 |
| Offer authentication | 1 |
| Offer rebinding | 2 |
| Admission | 1 |
| Time or clock margin | 4 |
| Capacity | 2 |
| Credential expiry | 1 |
| Duplicate response | 1 |
| Total negative cases | 16 |

Observed outcomes: nine REJECTED_EVIDENCE, one NO_COMMON_EPOCH, two
UNKNOWN_STALE, two OFFER_EXPIRED and two RESOURCE_DEFERRED. No negative
case returns VALID. Two controls return one VALID and one REVOKED.
These are 18 calls in 14 test methods, not 18 independently sampled attacks.
Several cases alter receipt time, configured clock margins or capacity rather
than mutating response bytes. The CSV identifies each specific input change.

The status-only adapter has 13 calls in ten methods: ten negative cases
(eight REJECTED_EVIDENCE, one NO_COMMON_EPOCH, one OFFER_EXPIRED), one
VALID control, one REVOKED control, and one intentionally accepted public
digest rebind. That last case documents missing holder authentication; it is
not acceptance by the authenticated presentation profile.

Reproduce without replacing recorded results:

```sh
python3 evaluation/report_security_cases.py --output build/security-fixture-rerun --latex build/security-rerun.tex
```

Compare `cases.csv` and `report.json` with
`evaluation/security-fixtures-20261015/`. The CSV contains all 31 calls;
the report pins fixture and verifier source hashes. Output directories must
not already exist. Paper values are in `results/security_cases.tex` in the
source archive. No wire fuzzing, mutation-score analysis, cryptographic
reduction, statistical attack-rate bound or full-protocol proof is claimed.

## Propositions, executable checks and uncovered scope

This is a traceability map, not a claim that tests prove the propositions.
Names are existing test methods. The negative fixtures above enumerate
presentation-verifier calls, not all state-machine tests.

| Proposition | Existing checks | Boundary of the evidence |
|---|---|---|
| P1: exact-checkpoint acceptance | `tests/test_presentation.py`: `test_unoffered_checkpoint`, `test_wrong_index_is_not_revocation`, `test_credential_tamper`, `test_wrong_holder`, `test_wrong_issuer`. `tests/test_bitstring.py`: `test_signed_payload_tampering_is_rejected`. Lean: `TwilightExact.acceptance_checks`. | Typed membership and guards are checked in Lean; authentication and evidence soundness remain assumptions. Tests do not prove signature security or Python refinement. |
| P2: receipt-age bound | `tests/test_presentation.py`: `test_stale_and_offer_expiry`, `test_clock_margin`. Lean: `TwilightExact.accepted_physical_age`. | Conditional on the stated issuer-time and verifier-clock bounds. No measured field-clock distribution. |
| P3: cross-offer replay and downgrade | `tests/test_presentation.py`: `test_replay_new_challenge_even_recomputed_digest`, `test_changed_policy`, `test_forged_offer`, `test_valid_and_single_use`. `tests/test_protocol.py`: `test_canonical_offer_binds_policy_and_context`. `tests/test_bitstring.py`: `test_unsupported_offer_version_or_suite_is_rejected`. | Fixed typed cases and in-memory replay state, not exhaustive wire mutation or durable replay protection. The accepted public-digest rebind in the status-only adapter remains a documented boundary. No formal cryptographic replay theorem. |
| P4: locally observed rollback and fork detection | `tests/test_protocol.py`: `test_rollback_detected`, `test_same_epoch_equivocation_detected`, `test_broken_predecessor_detected`, `test_gap_requires_explicit_authorization`, `test_window_eviction_preserves_high_water`, `test_equal_epoch_different_root_signals_fork`, `test_common_same_epoch_roots_signal_fork`, `test_noncommon_holder_branch_still_signals_fork`. `tests/test_state_transitions.py`: all five methods. `tests/test_witness_selection.py`: `test_conflicting_unready_root_is_not_hidden`. | In-memory observed-state checks only. No persistent-store crash testing, global fork discovery or Lean state-machine refinement. |
| P5: offline recency limitation | Information argument in the manuscript: identical available evidence cannot establish a later, unobserved revocation. | No direct empirical fixture or Lean theorem is claimed for this impossibility argument. |
| P6: conditional completion | `tests/test_presentation.py`: `test_valid_and_single_use`. `tests/test_witness_selection.py`: `test_falls_back_across_arbitrary_witness_gap`, `test_selects_newest_ready_regardless_of_input_order`, `test_missing_is_distinct_and_has_no_checkpoint`, `test_callback_failure_propagates_without_agreement`. Recorded execution: 9,000 attempts, 6,434 completions. Lean: `TwilightExact.select_complete`, `TwilightExact.no_witness_no_selection`. | Lean establishes selection properties, not network liveness or proof construction. Completion depends on successful processing, delivery and authoritative receipt guards; the execution fixture uses common clocks and non-private evidence. |

Witness substitution is also checked by the historical-evidence fixture:
all 23 earlier Merkle paths fail against the final state root. These are
non-private, status-only checks, not proof of a private credential adapter.
