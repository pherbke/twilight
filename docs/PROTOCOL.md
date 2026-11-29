# Protocol and executable profile

## Applicability

The verifier fixes its exact admitted checkpoint identities during preparation and imports no new identities at the encounter. A verifier permitted to import holder-carried signed state or portable independent approval can accept new identities without an identical local cached copy. Independent approval alone does not require the fixed-set restriction. The intersection study assumes this fixed set. The separate prototype in `extensions/portable_admission/` authenticates holder-carried operator approvals before issuing an offer.

## Preparation

Authenticate checkpoint metadata and issuer signature externally before admitting it to the kernel/store. Track issuer, monotonic epoch, authenticated root, issuance/expiry, and predecessor root. The bounded store rejects newly received epochs below its in-memory high-water mark, conflicting observed roots, and broken adjacent links. Gaps need an explicit caller authorization; persistent integrity protection and global fork discovery are external.

## Offer and selection

The issuer-scoped offer includes version, challenge, verifier time, lifetime, maximum age, accepted identities, suites, and context. Canonical JSON covers every field. Selection rejects expired/inconsistent inputs, intersects exact identities, filters by issuance, expiry and age at the supplied processing time, then chooses the greatest epoch/issuance pair. The reference uses caller-supplied common-clock estimates for advisory holder filtering; receipt-time acceptance requires the verifier clock and explicit error allowances.

Kernel outcomes: `AGREED`, `NO_COMMON_EPOCH`, `UNKNOWN_STALE`, `MISSING_WITNESS`, `OFFER_EXPIRED`, `FORK_DETECTED`. Early/naive processing times raise `ValueError`. Store rollback, gap, and fork failures use exceptions. `AGREED` is not a credential-validity decision.

## Signed-list adapter

The issuer signs a canonical body containing issuer, epoch, times, predecessor, bit length, encoded list, and version. Deterministic gzip/base64url encodes at least 131,072 bits. SHA-256 of the body supplies the checkpoint root. Evidence contains that signed body, a public index, and SHA-256 of the complete canonical offer.

Verification checks receipt bounds, supported version/suite, signed metadata, Ed25519 signature, decoded length, offered identity, current expiry/age, public offer-digest equality, and the indexed bit. It returns status-only `VALID` or `REVOKED`, or an evidence/time/availability failure. The public digest can be recomputed; it does not supply holder authentication or cross-offer replay protection.

## Complete-wallet contract

A production presentation must authenticate the offer and holder, verify credential possession and index assignment, and cryptographically bind the selected checkpoint and complete offer to the same encounter. The paper's conditional relation uses a digest of the canonical offer plus selected issuer/epoch/root. This is stronger than the adapter's public offer digest. The separate experimental `presentation.py` profile implements signed credential/offer/holder binding, bounded list decoding, and serialized per-session replay rejection. The handset profile separately exercises TLS over paired USB and local Wi-Fi, orderly SQLite restart and a pre-offer check of retained verifier state. Private proofs, a normative wire parser, production transport and rollback-protected persistence remain open. See `FORMAL-PROTOCOL-AND-ANALYSIS.md` for the current full specification and scope.

## Normative review clarifications

Exact-root acceptance means the verifier accepts only an authenticated, locally authorized identity. Newest-shared selection is an honest-holder property; no verifier can infer a concealed holder window. The caller-supplied holder processing time is advisory. The reference kernel tests with a common zero-error clock; a skewed holder may reject unnecessarily or select evidence that fails at receipt. The final verifier alone controls acceptance. A nonzero-error wallet must apply the stated conservative receipt-time margin before calling the status profile; the measured adapter does not estimate clock error.

The signed-list identity is `(issuer, epoch, SHA256(canonical_body))`. That body binds times, predecessor, bit length, encoded list, and version. Future adapters must pin an equally precise metadata-binding identity, proof-suite version and encoding. They cannot silently reinterpret the root string as a different commitment.

Preparation operations (issuer authentication precedes `observe`):

| Operation | Transition | Validation |
|---|---|---|
| Initial authenticated insertion | Establish window and high-water mark | Caller must approve initial anchor |
| Current identical identity | No-op | Metadata must match its content-bound root |
| Next epoch | Require predecessor equal to high-water root; advance | Existing broken-link test |
| Forward gap | Reject unless external authenticated decision authorizes new anchor | Boolean is caller decision, not a checked consistency proof |
| Historical lookup | Read retained object; do not call insertion or lower mark | New historical-selection test |
| Backfill below mark | Reject even with gap authorization | Backfill unsupported; prepare initial history in increasing order |
| Eviction | Drop oldest retained object; preserve mark | Existing eviction test |
| Conflicting retained root | Reject before rollback classification | Local conflict only; preserve signed evidence externally |
| Rejected insertion | Preserve admitted window and mark | New atomic-gap test |

A fresh holder-carried checkpoint outside the authorized manifest is authentic but not authorized in the proposed operator-manifest profile. This is a stated governance requirement, not a claim of a deployed transit rule. Unknown outcomes can trigger a separate exception process, but never become cryptographic evidence of non-revocation.

## Evidence-ready selection

Root retention and evidence retention are distinct. Let E_H be the locally authenticated checkpoints for which compatible status evidence is available. The holder selects from W_H intersect E_H and the verifier's acceptable identities. Audit all known authenticated roots for conflict before filtering unavailable evidence. The reference kernel receives the full authenticated checkpoint window and an optional local `evidence_ready(checkpoint)` callback. It checks conflicts, exact overlap, freshness, then readiness, returning `MISSING_WITNESS` if fresh overlap exists but none is ready. The diagnostic is local and does not authenticate a claim about inventory. If the callback is omitted, the legacy contract asserts that every supplied checkpoint is evidence-ready. Exceptions propagate; no agreement is returned on callback failure. A wallet still manages witnesses and must handle loss after selection. The standalone history study models a consecutive newest-m evidence window within a newest-k root window, with m<=k. Missing evidence is not revocation and cannot produce a successful status result.

## Physical-age profile

The complete experimental profile treats Delta as the maximum physical age: receipt minus signed issuance plus verifier error epsilon plus issuer error rho must not exceed Delta. The earlier zero-error kernel and status-only benchmarks retain their original semantics. The Lean artifact proves both the older timestamp-age bound Delta+rho and the physical-budget bound Delta. Explicit byte limits yield RESOURCE_DEFERRED locally; this is not evidence of revocation or a private-inventory attestation.

## Checkpoint digest and conditional completion

The manuscript distinguishes status commitment R_e from checkpoint digest h_e = H(encode(B_e)). Body B_e contains R_e and authenticated metadata, but neither h_e itself nor its signature. The signed-list payload is R_e; the existing `root` field is h_e. This clarifies the notation without changing the wire representation. Selection requires holder-local time checks to pass; completion additionally requires the chosen checkpoint to remain acceptable at verifier receipt. Without a holder clock bound, shared fresh evidence alone cannot guarantee completion.
