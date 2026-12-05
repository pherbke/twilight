# Twilight: formal protocol, model, and extension boundary

## Scope and evidence classes

The main protocol is a specification with conditional safety arguments. `agreement.py` implements typed selection; `store.py` implements preparation state transitions. `presentation.py` implements a separate synthetic, non-private authenticated profile. Lean proves executable arbitrary-list selection and conditional receipt safety, alongside the consecutive-history integer model. It does not prove cryptographic soundness or Python refinement. Recovery below is a design, not an implemented or evaluated extension.

## Identity and trust

A checkpoint is (issuer, epoch, state commitment, issuance, expiry, metadata, signature). Metadata includes the predecessor, suite and encoding version where relevant. The signed-list profile hashes the complete canonical body (including all metadata) to form its checkpoint digest; the signature authenticates that body. The status commitment R_e and checkpoint digest h_e are distinct; a different adapter must bind R_e within its complete authenticated body. Never use epoch alone as identity. One issuer identifies one status registry in the experimental profile. Multi-registry deployments require explicit registry scoping.

Issuer authentication and verifier authorization differ. A trusted issuer key establishes the origin of a state; a verifier-approved manifest restricts which exact identities the relying party accepts. A proposed operator authenticates a manifest after its consistency review and installs the accepted set before disconnection. An issuer-signed branch outside that set remains unauthorized even if recent. This is a governance example, not a demonstrated security improvement or measured deployment. Independent approval may itself be portable: a profile permitting receipt-time admission could accept new identities with suitable approval evidence. Twilight explicitly freezes admission during the encounter; neither the kernel nor its proofs implement portable-approval imports.

The adversary controls delivery, suppression and malicious encounter messages. Authentication keys, protected verifier state, correct cryptographic verification, canonical serialization and clock-error bounds are assumptions. Malicious issuer forks are detectable only when conflicting signed evidence becomes locally available. A predecessor link cannot establish global consistency. A compromised device can destroy its high-water mark or nonce-consumption state.

## Directional coverage

Let H and V be sets of comparable, authenticated identities in one issuer/status scope. M = H intersection V.

- Verifier coverage = |M| / |V|, undefined when V is empty.
- Holder coverage = |M| / |H|, undefined when H is empty.
- Jaccard = |M| / |H union V|, undefined when both are empty.

`coverage.py` uses sets, returns `None` for zero denominators, and rejects mixed issuers. Upstream authentication and registry scoping are preconditions, not established by this function. H={8,9,10,11}, V={10,11} gives 1, 1/2, 1/2. Identical stale windows give all ratios 1 but cannot be accepted. Identical fresh roots without witnesses give ratios 1 but no evidence-ready candidate. A tampered presentation can have identical checkpoint sets and still fail authentication. No ratio is a trust score.

## Ready predicate and selection

Ready_H(C,credential,suite,resources) means an honest holder has the material and resources needed for that particular relation. An identity is not a list; a list is not an authenticated credential; a historical path is not a current-root path. A callback reports local readiness only. It neither attests inventory to the verifier nor guarantees later proof construction if resources or state change.

M = {C in W_H: id(C) in S_V}.
F = {C in M: holder advisory time checks pass}.
E = {C in F: Ready_H(C,credential,suite,resources)}.

Choose maximal (epoch, issuance) in E. Conflicting roots are errors, not tie-break candidates. An honest holder selects the newest eligible candidate; a malicious holder can conceal newer evidence. Verifier safety depends on membership in its offered set, not unverifiable holder maximality.

## Algorithm 1: preparation (implemented store, authentication external)

```
PREPARE(C, protected_state):
  authenticate complete C; validate issuer/status scope and encoding
  if an observed issuer/epoch has another root: reject FORK, preserve both externally
  if no high-water mark: admit C and initialize mark
  else if C.epoch < mark.epoch: reject ROLLBACK
  else if C.identity == mark.identity: return idempotent success
  else if C.epoch == mark.epoch+1: require C.previous_root == mark.root
  else: require external authenticated gap authorization
  atomically insert C and advance protected mark
  evict oldest cached entries to the retention limit; preserve mark
```

Historical lookup reads retained entries without reinsertion. The implemented store rejects newly received lower-epoch backfill even if a gap is authorized. Authenticated backfill would require a separate historical store policy; it must not be passed off as implemented. A failed insertion does not mutate admitted state.

## Algorithm 2: selection (implemented)

```
SELECT(authenticated_offer, authenticated_window, now_H, readiness):
  validate offer bounds and lifetime
  reject any same-issuer/epoch root conflict in the full inputs
  compute M; if empty return NO_COMMON_EPOCH
  apply advisory time filter F; if empty return UNKNOWN_STALE
  filter E with local readiness; if empty return MISSING_WITNESS
  return newest (epoch, issuance) in E
```

Holder-clock skew can cause premature rejection. Receipt-time verifier checks remain mandatory. Unknown and invalid evidence never establish revocation.

## Algorithm 3: receipt-time acceptance

```
ACCEPT(active_authenticated_offer, response, trusted_now):
  bound input size and decoding work; otherwise RESOURCE_DEFERRED
  reject consumed session or wrong challenge/context/suite
  authenticate exact checkpoint body and metadata under pinned authority key
  require exact identity in the active offer and no known local conflict
  enforce expiry, offer lifetime and conservative receipt-time age
  authenticate credential and its status assignment
  verify possession/presentation and status relation under selected root
  bind every security-relevant offer field and selected checkpoint to presentation
  consume encounter on authenticated positive or negative status decision
  return VALID or REVOKED only for that credential under that historical root
```

The experimental non-private profile uses Ed25519 issuer signatures on holder key/index/lifetime, a verifier signature on the offer, and a holder signature on a domain-separated SHA-256 digest over framed offer/checkpoint/credential data. It is one explicit composition, not a W3C credential serialization. Status results from the older adapter alone do not establish possession. The active offer and admitted window are trusted inputs. No wire parser, durable nonce database, or concurrent server is implemented. Callers serialize access to each session and create fresh unpredictable challenges. Fixture challenges and keys are public deterministic test material.

## Clock derivation

Let R be the observed verifier receipt time, R* physical receipt, t the signed issuance time, and t* physical issuance. Assume |R-R*| <= epsilon and |t-t*| <= rho.

R* - t* <= (R+epsilon) - (t-rho) = R-t+epsilon+rho.

Checking R-t+epsilon <= delta gives physical age <= delta+rho. The historical kernel experiments use epsilon=rho=0. If Delta denotes the maximum physical age, check R-t+epsilon+rho <= Delta instead. The new authenticated profile implements the latter. Both statements are proved in Lean; neither infers truthful time from a signature alone.

The new profile conservatively rejects future issuance and expiry boundary uncertainty. Credential validity, checkpoint validity, offer lifetime, refresh guidance (`ttl`), and evidence-age budget remain separate checks. A holder cannot override any receipt-time decision.

## Conditional safety and completion

1. **Exact-root acceptance.** Membership and evidence verification under that exact authenticated identity establish authorized historical status, assuming unforgeable signatures, collision resistance, correct assignment binding and sound adapter verification. An unverified response-provided root is insufficient.
2. **Physical age.** The inequality above bounds age under the stated clock assumptions. Clock rollback or untruthful issuer timestamps outside the bound invalidate the premise.
3. **Offer binding.** Domain-separated, framed complete-offer binding prevents reuse under changed policy, context, root or nonce unless authentication/hash/proof assumptions fail. A public digest alone is recomputable and supplies no possession proof. Duplicate responses within one offer require session consumption; fresh sessions require nonce freshness.
4. **Conditional completion.** If honest peers share an eligible root, retain valid bound evidence, support the same suite, and finish delivery/computation while receipt-time eligibility holds, selection returns a candidate and full verification reaches its status decision. This is conditional correctness, not unconditional liveness. Adversarial suppression defeats completion.
5. **Recency limit.** Two issuer histories identical through the available checkpoint but differing by a later revocation produce the same available evidence. Offline parties cannot distinguish them. Acceptance means bounded historical status, not current status.

### False-acceptance experiment

The challenger fixes honest verifier policy and pinned keys; supplies valid signatures for chosen admissible synthetic credentials and checkpoints; answers fresh-offer requests; and evaluates adversarial submissions. The adversary controls message delivery and response fields, but not the trusted keys, policy or clock bounds. Winning means `VALID` on an unoffered identity, outside the receipt-time age rule, or without an authentic credential-to-status binding/non-revocation relation. Exclude key corruption and out-of-bound clocks from this experiment; describe them separately as limits. The statements above are invariant arguments, not a tight cryptographic reduction or measured security probability. Do not equate adversarial unit-test coverage with a proof of security.

### Cross-root status

A proof authenticates one committed state. It does not transfer to a changed root. The historical fixture verifies all 24 paths at their own trusted roots and rejects all 23 old paths at the final root. For a trusted monotonic-revocation history, known revocation persists, but old non-revocation does not imply new non-revocation. Reversible suspension lacks even the former inference.

## Analytical availability

Assume periodic publication p, boundary-aligned encounters, integer d/p, independent exponential preparation lags of mean s, and consecutive histories. With q=exp(-p/s), X=ceil(L_H/p)-1 and Y=ceil(L_V/p)-1 are iid geometric on nonnegative integers with mass (1-q)q^x. Zero-lag equality has probability zero in this continuous model.

P(X-Y>=k) = sum_y (1-q)q^y q^(y+k) = q^k/(1+q).
The two directional tails are disjoint for k>=1, hence P(overlap)=1-2q^k/(1+q).

Freshness sets A=floor(Delta/p)-d/p-1 and requires max(X,Y)<=A. Holder evidence for the newest m roots additionally requires Y-X<=m-1. For 1<=m<=k and A>=0:

P(ready)=sum_(x=0)^A (1-q)q^x [q^max(0,x-k+1)-q^(min(A,x+m-1)+1)].

For A<0 the result is zero. An independent latest-witness expression is
sum_(y=0)^A (1-q)q^y [q^y-q^(min(A,y+k-1)+1)].
It equals the general expression at m=1. With k>=A+1, overlap is automatic conditional on freshness, so extra roots do not help at fixed m. The limit for m>=A+1 is (1-q^(A+1))^2. Increasing m beyond A+1 also has no benefit. Tests compare formulas with enumeration, and an independent Monte Carlo run validates nine configurations with 100,000 draws each. These derivations are not empirical findings about actual synchronization patterns. Non-integer phases, correlated lags, nonconsecutive eviction, checkpoint expiry and resource failures require other models.

## Cache/resource policies

| Policy | Retained data | Eviction / effect | Evidence |
|---|---|---|---|
| Latest only | One admitted root and its material | Replace on authorized advancement; mark persists | Existing k=1 simulations |
| Last k | Consecutive admitted roots | Evict oldest cached object; do not lower mark | Store tests and 324 scenarios |
| Witness coupled | k roots, material for newest m | Separate root/witness lifetimes; readiness filters gaps | Historical fixtures, model and completed encounters |
| Bounded bytes | Data-dependent admission under fixed bytes | Requires explicit object/accounting ownership | Proposed; no scheduler claim |

A resource objective can minimize bytes or local processing subject to exact authorization, acceptable age, credential binding and the profile's privacy contract. Those constraints are immutable; an optimizer cannot substitute a non-private adapter for a private one. The experimental profile enforces byte/decode budgets but does not measure CPU quotas, memory peaks, energy or battery use. No such measurements are inferred from desktop timing.

## Algorithm 4: adaptive recovery (design only)

```
RECOVER(offer, selected_identity, local_fragments, policy, resources):
  first attempt local evidence under the required privacy profile
  if missing, attempt reconstruction only from authenticated local material
  if still missing and connectivity exists and waiting is authorized:
    fetch credential-independent public material through an approved transport
  authenticate reconstructed exact version and reject mixed/invalid data
  recheck offer lifetime, physical age, credential binding, suite and budgets
  construct required proof; if impossible, deny/defer without disclosure downgrade
```

For authenticated public object D_e, bind a version-specific digest, byte length, encoding version and (n,t) code parameters in an authenticated manifest. Fragment identifiers bind version and index; untrusted fragments are not trusted merely because Reed-Solomon decoding succeeds. Decode t distinct compatible fragments and authenticate reconstructed bytes against the approved object digest/signature. Reject mixed versions and invalid reconstruction. Corruption can prevent decoding; no adversarial correction guarantee follows from t erasures alone.

Under iid availability p_f, P(reconstruct)=sum_(j=t)^n binom(n,j) p_f^j(1-p_f)^(n-j). Storage expansion is approximately n/t before padding, manifests and authentication. Downloading t complete fragments transfers approximately the original object size; retransmissions and metadata add overhead. No reconstruction latency is measured. Correlated outage and active suppression violate the binomial model. Complete disconnection permits only already-local or explicitly local-channel material. Recovery requests expose timing, source and version interest; erasure coding neither encrypts data nor hides those requests. This optional design is excluded from the measured contribution.

## Adapter scope

- Bitstring baseline: simplified signed canonical bodies; not W3C Data Integrity/JSON-LD interoperability. Indices are public.
- Sparse Merkle fixture: existing standalone SHA-256 historical fixture, non-private paths and trusted roots. No new tree implementation was added in this revision.
- ShadowPath: current Go composed relation is a feasibility candidate with prior isolated tests. Actual canonical-offer bridge, two authenticated historical snapshots, setup provenance and private-wallet integration remain unfinished. Legacy unconstrained bindings are not integration evidence.
- Verkle and Groth16/PLONK costs belong to ShadowPath unless remeasured for a specific Twilight experiment. No inherited timings are presented as Twilight results.
- Bloom revocation set: under correct construction, a negative lookup establishes nonmembership; a positive lookup remains inconclusive because of false positives. No Bloom adapter is implemented.

## Executable Lean verification update

See `formal/lean/README.md` for the exact assumptions and theorem map. The new list selector supports arbitrary witness gaps and exact issuer/epoch/root identities. Its 578 comparisons use the actual Python kernel, while the 588 earlier checks use the availability model. The external admission gate and conditional adapter-soundness premise must not be presented as verified authentication or cryptography.

## Correctness clarification: identity and completion

Use R_e for the status commitment, B_e for the canonical unsigned checkpoint body containing R_e and metadata, and h_e = H(encode(B_e)) for the checkpoint identity digest. Neither h_e itself nor the signature is included in B_e. Identity is (issuer, epoch, h_e). In the signed-list implementation R_e is the encoded list and the legacy `root`/`previous_root` fields hold checkpoint digests. In a Merkle adapter R_e is the Merkle root; it must be authenticated within B_e. Lean's opaque `root` token models h_e, not a cryptographic verification of R_e. No wire format or measured executable was changed by this notation correction.

Conditional completion requires an active offer according to the holder's local checks and a nonempty locally eligible set. It also requires the selected checkpoint to pass verifier checks at receipt, successful evidence construction/delivery, and compatible suites. An honest holder with unbounded clock error can otherwise reject a valid offer. The experiments assume a common clock; verifier safety remains independent of holder approval.

From the preserved paired draws, holder-carried acceptance exceeds preapproval by 4.596, 5.194 and 1.246 percentage points for exponential, lognormal and correlated models. This quantifies the availability cost of independent operator authorization; it does not establish a security benefit.
