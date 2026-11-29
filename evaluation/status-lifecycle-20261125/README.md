# Revocation during disconnected verification

This experiment compares decisions under a scripted sequence. Two Twilight configurations run the repository's authenticated verifier. Two AnonCreds configurations issue revocable CL credentials, create accumulator witnesses, and call presentation creation and verification in the native implementation through its Python wrapper. The harness supplies preloaded definitions, cached status lists, witness availability, and trusted application time. No ledger, HTTP transfer, handset, persistent service denial, or private Twilight adapter is exercised.

The Twilight fixture decodes the public encoded list in Example 3 of the W3C Recommendation and uses the Appendix A example's status index 94567 for the target. A second synthetic index (94566) remains clear. The publication at hour 1 sets the target bit using the W3C leftmost-first convention. The importer enumerates semantic indices before Twilight constructs and signs each checkpoint in its own format. The W3C unsigned sample supplies the initial content. Generated keys, credentials and signatures belong to this experiment. A custom Twilight signed list cannot be substituted for an authenticated W3C status-list credential. The AnonCreds issuer uses its native 12-entry registry with target index 1 and control 2.

Source: [W3C Bitstring Status List v1.0](https://www.w3.org/TR/2025/REC-vc-bitstring-status-list-20250515/). Implementation: [AnonCreds RS](https://github.com/hyperledger/anoncreds-rs), [pinned Python distribution](https://pypi.org/project/anoncreds/0.2.3/).

| Hour | Cache and event |
| --- | --- |
| 0 | Both peers hold the clear publication. |
| 1 | Issuer revokes target and publishes. Only holder receives updated material, including a portable operator approval. |
| 1.5 | Verifier obtains the updated state. |
| 2 | Holder loses evidence for hour 1 while retaining its identity and the complete earlier evidence. Each encounter starts a fresh session. |
| 4 | All cached states exceed the two-hour age bound. |

Both native configurations use local trusted registry snapshots. The exact-time request asks for the newest verifier snapshot. The interval request specifies the two-hour interval ending at encounter time. The harness selects an eligible retained timestamp and witness before calling the library, or defers if freshness or witness availability fails. A failed native non-revocation proof is recorded as PROOF_FAILED and does not authenticate a negative status. No byte, latency or privacy ranking follows from the shared semantic workload.

Reproduce from the repository root in a Python environment with cryptography and anoncreds 0.2.3. Use a new directory on every run. Input keys and proof randomizers are fresh and the recorded decisions are deterministic.

    python evaluation/status-lifecycle-20261125/run.py --output /tmp/twilight-lifecycle-reproduction
    diff evaluation/status-lifecycle-20261125/recorded/decisions.csv /tmp/twilight-lifecycle-reproduction/decisions.csv

The driver checks each selected epoch and outcome against a schedule-specific oracle for all 40 rows. A successful run writes CSV and a manifest with library versions and hashes. CSV rows count scripted cases rather than independently sampled encounters.
