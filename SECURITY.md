# Security boundary

This research artifact contains distinct components and is not a production wallet.

- The typed selection kernel checks exact identities, offer time, freshness, observed conflicts and local readiness. Authentication of its inputs and protected storage are caller obligations.
- The status-only Bitstring adapter authenticates the issuer-signed checkpoint and checks its status bit. It does not authenticate a credential, holder or credential-to-index assignment. Its public offer digest can be recomputed and is not holder authentication.
- The experimental non-private presentation profile verifies issuer-signed credential/index assignment, verifier-signed offers and holder signatures over the complete offer, checkpoint and credential. It checks conservative receipt-time bounds, caps body/decoded-list sizes for typed inputs and rejects repeated acceptance in a serialized in-memory encounter. The profile exposes the holder key and status index.

The experimental profile is not a W3C/OpenID interoperability demonstration, private proof, arbitrary-wire parser or persistent/concurrent replay service. Actual clock accuracy, pinned-key trust, canonical encoding and integrity-protected state remain assumptions. Neither a clear status bit nor an accepted historical presentation establishes current issuer status.

Lean verifies an executable abstract list selector and conditional receipt guards. It does not prove Python refinement, signature/hash security, cryptographic circuit soundness, protected persistence or network recovery. Runtime tests and differential examples have finite scope.

Historical demonstration keys in predecessor repository history are compromised and must never be reused. Legacy prototype files and history are excluded from review archives. Public release requires clarified licensing and contributor permissions.
