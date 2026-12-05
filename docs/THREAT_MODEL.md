# Trust assumptions and implementation limits

The specified protocol requires issuer-authenticated checkpoints, an authenticated verifier offer, sound credential/status evidence, unpredictable challenges, protected high-water marks and bounded issuer/verifier clock errors. It admits only verifier-preapproved checkpoint identities. Holder-local time filtering can abort a valid encounter; conditional completion additionally requires those checks to pass and the selected checkpoint to remain acceptable at receipt.

The fixed admission set is an external policy constraint, not a cryptographic consequence of independent approval. The separate portable-admission prototype checks an operator signature, purpose and expiry before adding a holder-carried identity to the offer. The simulated Carried policy admits fresh issuer-authenticated state. Reproducing that readiness with a separate operator requires available valid approvals for all eligible checkpoints.

The implementation field `root` holds checkpoint digest h_e. The status commitment or signed-list representation R_e is authenticated inside the canonical checkpoint body. These values are distinct.

| Threat | Executable behavior | Remaining requirement |
|---|---|---|
| Wrong checkpoint | Exact issuer/epoch/digest membership and signed-list authentication | Trusted issuer keys and externally authorized admission |
| Stale or mistimed evidence | Kernel applies holder-local time filtering; component rechecks receipt time; experimental profile includes issuer/verifier uncertainty in issuance, expiry and physical-age budgets | Actual clocks satisfy stated bounds; no inference of current status |
| Replay or changed policy | Public component digest is recomputable. Experimental holder signature binds complete offer, selected signed checkpoint and credential; serialized encounter rejects duplicate acceptance | Normative encoding, unpredictable challenges and durable/concurrent session handling |
| Wrong credential/index | Status-only component reads the supplied index. Experimental profile verifies issuer-signed holder/index assignment, holder key possession and credential-to-index equality | Standards-compliant credential/wallet integration and private evidence |
| Rollback | Per-issuer high-water mark detects regression during preparation and survives in-memory eviction | Integrity-protected persistent state across restarts |
| Fork | Observed same-epoch digests and adjacent predecessor conflicts are detected | Unseen split views require gossip, transparency or finality; caller authorizes gaps |
| Unsupported adapter | Version/suite and signed list metadata are checked | Normative interoperable profile and trust policy |
| Resource exhaustion | Experimental profile caps canonical body and encoded/decoded list sizes and bounds decompression output for typed inputs; status-only component alone does not supply these pre-decode caps | Arbitrary-wire parsing, offer tuple/suite limits, memory/CPU budgets and admission control |
| Privacy | Offered identities are visible. Non-private profile also reveals the status index and holder key | No private-proof or query-privacy result; never use the profile as a silent privacy fallback |
| Suppression or later revocation | Missing/stale outcomes preserve uncertainty | Offline devices cannot learn events after their evidence |

`StatusResult.VALID` from the component means a clear authenticated bit, not full credential validity. A complete experimental `VALID` result adds credential/index and encounter authentication under pinned keys; it remains a historical status result under the selected checkpoint. The fixture uses clear synthetic credentials and no transport loss.

Typed-object validation and bounded decoding do not establish arbitrary-wire security. Protected persistence, cryptographic security and complete protocol/Python refinement remain outside the Lean proofs. Tested rejection behavior and conditional mathematical results must not be promoted to unconditional production guarantees.
