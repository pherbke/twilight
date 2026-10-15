# Experimental portable checkpoint admission

This optional **typed, non-private research prototype** does not replace the
main fixed-admission protocol or its recorded measurements. It adds one local
holder-to-verifier advertisement before the ordinary offer and response.
The holder and verifier are assumed to know the installed admission policy.
Issuer and operator keys are pinned separately; organizational independence
and the correctness of the operator's review are assumptions, not test results.

## What changes

The holder advertises a bounded tuple of issuer-signed checkpoints and
operator-signed approvals. Each approval binds an exact issuer/epoch/digest,
the installed policy context and a validity interval. The verifier checks both
signatures, issuer/purpose scope, epoch floor, conservative approval validity,
candidate count and serialized-body budgets. Conflicting advertised digests
for the same epoch are rejected. The resulting ordinary signed offer names
the admitted exact identities and binds the installed policy through its
context. The earliest approval expiry caps the response lifetime.

The existing authenticated presentation and receipt verification are then
used unchanged. Admission is not a status conclusion. A fresh issuer-signed
checkpoint without the required operator approval is insufficient. This is
not a new approval/signature primitive or a claim that approval requires a
fixed cache. A replayed advertisement cannot itself complete an encounter;
the later presentation remains bound to the fresh signed offer.

The caller supplies trusted time, uses `policy.verifier_error` in the later
`Encounter`, serializes session access, and enforces its protected-history
conflict policy before signing an offer. The helper has no persistent store
or untrusted-wire parser. The byte budget applies to already constructed typed
inputs, not memory allocated by an upstream parser. Status decoding remains
bounded by the existing presentation verifier. No private fallback is implied.

## Evidence and reproducibility

Run from the extracted artifact/repository root, with its declared dependencies:

```sh
PYTHONPATH=src:extensions/portable_admission python3 -m unittest discover -s extensions/portable_admission -v
python3 extensions/portable_admission/experiment.py --output build/portable-rerun
python3 extensions/portable_admission/summarize.py --results build/portable-rerun --latex build/portable-values.tex
```

The experiment refuses to reuse an existing output directory. Recorded final
evidence is in `evaluation/portable-admission-20261015-phase-sweep/`.
Its 63 cells reuse 3,000 distinct synthetic lag pairs: three lag models,
evidence depths 1/4/24, approval strides 1/2/4, and **all** possible phases.
There are 1,000 paired trials per cell (63,000 trial-cells, not 63,000 independent
lag draws). Approvals for each pattern are separate counterfactuals. The epoch
anchor is 10000; checkpoints are hourly, k=24, d=s=6 hours, Delta=24 hours.

Under this synthetic model, approvals are already available during preparation,
remain valid at receipt and use the same approval decisions for both policies.
Fixed-ready cases are a subset of portable-ready cases, themselves a subset
of issuer-carried-ready cases. Every-checkpoint approval matches issuer-carried
readiness trial-for-trial. All 48,591 portable-ready cases complete issuer,
operator, offer, credential, holder and status verification. These are repeated
synthetic executions with clear credential status bits, not deployment success
rates or independent security trials. Sixteen separate unit tests cover invalid
signatures, approval substitution, scope, expiry, margins, replay, status and
resource limits. The original 75-test suite remains separate and unchanged.

The source hashes and result CSV hash are in `report.json`; the paper-value
generator checks them. No timings are collected. Existing performance numbers
and Lean proofs do **not** apply to the added admission step.

## What this does not establish

- No evidence that any deployment needs exact preinstalled identities or that
  an operator's review adds security. An external closed-set requirement is
  needed to justify the frozen profile; otherwise portable state may be preferable.
- No unconditional portable-policy availability advantage: missing/expired
  approvals, preparation latency, extra message loss, or policy discovery can
  offset the removal of verifier-cache intersection. These costs are not modeled.
- No live revocation/withdrawal of offline approval certificates, persistent
  rollback/fork integration, threshold cosigning, wallet interoperability,
  private proof, transport, mobile or cryptographic-performance evaluation.
- No new cryptographic novelty claim. The extension composes existing signed
  approval with Twilight's evidence-readiness and receipt-validation boundary.
