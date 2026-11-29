# Twilight: checked executable selection and conditional receipt safety

The pinned Lean 4.35.0 project uses only Std. Run from this directory:

```sh
lake build
python3 check.py
python3 check_exact.py
```

The Python artifact dependencies must be available. Both checkers compile with warnings as errors. `check_exact.py` preserves `lake-build.log`, `axiom-audit.log` and `exact-validation.json`, including source hashes. It rejects admissions/custom axioms and dependencies outside `propext`, `Classical.choice`, and `Quot.sound`. No `sorryAx`, native-decision oracle or external proof oracle is used.

## Executable exact selection

`ExactSelection.lean` defines checkpoint identities as issuer/epoch/root triples, integer timestamps, issuer-scoped offers, arbitrary checkpoint lists, and a local readiness predicate. Root and issuer identifiers are opaque natural-number tokens. The legacy `root` field models the checkpoint digest h_e; it is distinct from the authenticated status commitment R_e. Cryptographic interpretation and canonical signed metadata binding remain external.

`select` filters the list by exact identity, issuer, freshness and readiness, then recursively computes a lexicographic maximum by epoch and issuance time. Equal ranks retain the first list member, matching Python's `max`. The proofs concern this executable function, rather than an assumed argmax oracle:

- `select_sound`: a returned checkpoint is a holder-list member and is eligible.
- `select_complete`: an active offer, successful prior admission and a nonempty eligible set imply a returned checkpoint.
- `select_maximal`: every eligible list member has a rank no greater than the selected rank. This describes the honest holder's supplied inventory; it does not force a malicious holder to reveal witnesses.
- `no_witness_no_selection`: an everywhere-false readiness predicate returns no checkpoint.
- `acceptance_checks`: successful receipt acceptance implies authenticated admission, active offer, exact offered identity and issuer, the conservative physical-age budget, and a successful proof check.
- `accepted_physical_age`: with bounded issuer and verifier clocks, accepted physical age is at most the offered maximum age.
- `acceptance_evidence`: semantic evidence validity follows only under the explicitly supplied adapter-soundness premise. This is a conditional bridge, not cryptographic verification.

The receipt function executes authentication, time, identity and age guards before returning the adapter's result. Readiness is not substituted for proof validity. The selection gate abstracts prior authentication/conflict admission; the Lean proofs do not implement or verify those checks. Offer pre-time behavior is rejection in Lean but an exception in Python, so concrete comparisons start at or after offer time.

## Tests versus proofs

`check_exact.py` generates 578 comparisons against the actual Python `agree_epoch` selector, with arbitrary windows, witness gaps, issuer scope, conflicting roots, stale/future issuance, expiry, equal ranks and differing issuance times. It compares the complete selected checkpoint, or no selection; it does not claim equivalent failure labels. An independent pairwise consistency check supplies the external gate. The 17 observed fork outcomes therefore test composition with that gate, not a proved fork detector. A further 100 kernel-checked examples compare the receipt guard with an integer predicate. These are finite tests, not Python refinement or equivalence proofs.

`Twilight.lean` retains the earlier consecutive-history model: selection, retention monotonicity, stale-state exclusion, and two clock inequalities. `check.py` retains 588 concrete comparisons against the availability model. That model's closed-form selector is distinct from arbitrary-list selection.

## Denial across encounters

`DenialMemory.lean` models the service that runs after the receipt checks. Its inputs are authenticated positives and revocations with a stable issuer/index and checkpoint epoch, or an unverified encounter. The verifier retains one denial set across the trace. The model assumes permanent revocation and one registry per issuer.

- `remembered_iff` characterises membership after any finite sequence by membership in the initial set or an authenticated revocation of that assignment in the sequence.
- `no_reauthorization` denies any subsequent authenticated positive for a recorded assignment across arbitrary intervening encounters and checkpoint epochs.
- `valid_control_allowed` permits an authenticated positive for an assignment absent from the initial set and never observed revoked in the sequence.

`restored_decisions` proves that restoring the same denial-set membership preserves all later decisions for any finite continuation. The storage implementation must establish faithful restoration.

The checker compares 42 service decisions across the recorded withheld-witness run and both orders of the complete-list control. These comparisons start at the receipt outcome. The model assumes the binding of that outcome to the assignment and the continuity of local denial state. Protected storage, recovery, reinstatement and unlinkable presentations are outside its scope.

There are 28 named theorems across three modules, including 20 main results and eight order/list helper lemmas. Each reported theorem compiles under the pinned toolchain. The stored axiom audit lists every main theorem.

## Scope for Friday

Verified: executable Lean list selection, conditional selection completion, receipt guard safety, and per-assignment denial across encounters; previous consecutive-window results remain available.

Not verified: Python refinement, signatures/hashes, canonical offer encoding, Groth16/PLONK constraints or security, proof-generation success, full encounter completion, replay/nonce state, rollback/cache transitions, protected persistence, network recovery, or actual clock accuracy. Successful selection alone does not guarantee completed verification. Cache invariants and directional-coverage formalization are future extensions.

Lean strengthens the evidence for Twilight's existing protocol contribution. It adds neither a new research question nor empirical cryptographic performance evidence.
