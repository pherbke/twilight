# Contribution and evidence boundary

Twilight asks whether an offline verifier can readmit a credential whose revocation it already authenticated. It compares three service policies on a target and a valid control, then quantifies when offering older exact checkpoints makes more encounters ready and how old their evidence is. In the fixed-admission comparison the verifier authorises checkpoint identities before disconnection. This frozen set is an additional policy constraint: independent approval alone does not imply matching caches, because approval can itself be portable. The operator-manifest example is a proposed policy, not a documented deployment or security advantage. Importing authenticated state or portable admission evidence relaxes the fixed-set constraint.

## Research questions

1. How does the verifier enforce its age limit and a previously authenticated credential denial across encounters?
2. What readiness and exposure to evidence predating a revocation do historical checkpoints add?
3. What encoded-message and local processing costs arise in the evaluated non-private profile?

## Supported contribution

- An issuer-scoped authenticated-offer specification and newest eligible exact-identity selection, with separate holder-local filtering and verifier receipt-time acceptance.
- A distinction among retained checkpoint identities, corresponding evidence readiness and completed verification. Retention does not relax the age bound.
- Lean checks abstract selection, conditional receipt guards and denial after authenticated revocation for a stable assignment. The checkers compare the Python and Lean selectors on 578 cases, the Lean receipt predicate with an integer reference on 100 cases, and modeled service decisions with 42 desktop and 69 handset decisions. Restoring the same denial membership preserves subsequent decisions for the same observations.
- A Python selection/store kernel, status-only signed-list component and separate authenticated non-private presentation profile, covered by the 80-test core and analysis suite. The profile binds issuer-authorized holder/index assignment and the complete encounter, with controlled typed inputs and in-memory session consumption.
- A 324-scenario synthetic study with 32.4 million trials, paired admission-policy comparisons, a historical evidence fixture, analytical availability formulas and local benchmarks.
- A separate 9,000-attempt executed study with 6,434 authenticated non-private completions. The experiments do not measure private proofs, transport failures or mobile performance.

## Novelty and limits

Offline revocation, signed snapshots, non-revocation proofs, freshness metadata, content-addressed preparation and private retrieval are not new inventions here. AnonCreds already uses intervals for cached historical evidence; Abraham et al. and More et al. provide portable attestations. CoSi shows that independent witness approval can be verified offline. PRC (USENIX Security 2026) supplies timestamped non-revocation tokens, with an offline-client extension that still requires an online verifier. HRCred (Electronics 2026) already combines monotonic epochs with bounded stale acceptance. The manuscript cites these boundaries explicitly.

The elementary intersection rule is not a cryptographic contribution. The supported contribution is the joint characterization of checkpoint retention, evidence retention and receipt-time freshness under a fixed admission set, with a finite useful retention horizon in the specified analytical model. Conditional guards and the non-private profile support the composition; they do not establish a new revocation primitive or first-ever historical selection. The literature review does not establish that no prior work studies any overlapping trade-off.

Designated-to-Twilight measures selection within the same preapproval policy. Twilight-to-holder-carried measures the availability cost of the fixed-set restriction, not a security benefit. A separate optional portable-approval prototype now relaxes cache intersection: a bounded pre-offer advertisement carries exact-identity operator approval and feeds the unchanged authenticated offer/response path. Sixteen extension tests and 63 synthetic phase-swept cells exercise it; no performance numbers or Lean guarantees are transferred to this new admission step. With every checkpoint approved and approval available to the holder, it matches issuer-carried readiness. Missing approval and extra transport can remove this advantage. This is composition of established signed approval, not a new primitive. Neither study establishes deployed demand for preapproval, realistic availability, private interoperability, mobile performance or advantages of a preparation backend.

Two controlled iPhone presentation runs exercised an adapted reference wallet and a Mac verifier, including one orderly restart. Both policies checked the presented list. Consulting the newer signed list retained by the Mac gave the same decisions as per-credential denial in a retrospective check. Private status proofs, rollback-protected storage, production wallet conformance and field connectivity traces remain open. The three already-submitted predecessor manuscripts are not modified or evaluated as Twilight implementations.
