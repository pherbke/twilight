# Twilight: evidence and reproduction

This companion artifact supports *Twilight: Limits of Retained Status Information in Offline Credential Verification*. Its `MANIFEST.json` records SHA-256 checksums for every included file except the manifest itself. It contains synthetic credentials and public verification material; private deployment keys and repository history are excluded.

## What does retained information establish?

The [retention characterization](../evaluation/reader-status-20261203/retention-characterization-20261203/RetentionSufficiency.lean) proves that an exact status classifier exists precisely when histories with the same query view agree on the reference status. The result gives no efficiency or serialized-size bound. A complete authenticated status map is sufficient. The [expiry example](../evaluation/reader-status-20261203/retention-characterization-20261203/CacheExpiry.lean) separates permanent revocations from positive evidence that has expired.

These are decision-level results. The [protocol proofs](../formal/lean/README.md) separately cover selection, conditional receipt guards and retained denial membership. Cryptographic implementation, protected storage and Python refinement are outside the proofs.

## Which reader policies were compared?

The [three-credential restart experiment](../evaluation/three-credential-restart-20261130/README.md) uses identical signed presentations for four policies. A newer list revokes A and B; only A is presented before restart. Each later presentation supplies the same older admissible list. All six orders of A, B and valid C are tested.

| State consulted after restart | A, returning | B, first visit | C, valid |
| --- | --- | --- | --- |
| Presented evidence only | Allow | Allow | Allow |
| Registry-wide minimum epoch | Defer | Defer | Defer |
| Individual denial record | Deny | Allow | Allow |
| Complete newer list | Deny | Deny | Allow |

The [independent go-statuslist experiment](../evaluation/reader-status-20261203/go-statuslist-20261203/README.md) uses the unchanged v0.1.7 library and a signed upstream fixture. It compares offline status lookups with no cache and with a persistent signed-list cache. It does not evaluate a service's access decision. The [handset records](../evaluation/iphone-e2e/evidence/README.md) contain three USB sequences and 20 local Wi-Fi sequences on one adapted wallet and reader. They compare presented evidence with individual denial memory. The four-policy comparison is a separate desktop experiment.

## How do retention and freshness affect availability?

The [full heatmap](../paper/figures/fig_ifip_retention.pdf), also included in the manuscript, displays every one of the 324 scenarios in [availability-results.csv](../evaluation/availability-results.csv). Every cell contains 100,000 modeled encounters. The axes cover offline duration, mean synchronization lag, history depth and age limit under three lag models. Full witness availability is assumed.

The [analytical curves](../paper/figures/fig_ifip_analytical.pdf) and their [recorded inputs](../evaluation/analytical-split-20261015/README.md) vary policy and witness depth under independent exponential lags. The [exposure study](../evaluation/checkpoint-exposure-20261125/README.md) records newest and oldest eligible evidence across the same grid. Its revocation counterfactual assumes permanent revocation 12 hours before receipt and publication without additional delay. These are synthetic model results, not field availability or private-wallet performance.

## Reproduce the checks

From the unzipped artifact root, with Python 3.11+ and the declared dependencies:

```sh
python3 -m pip install -e . pytest
python3 -m pytest -q -p no:cacheprovider tests extensions/portable_admission/test_admission.py
python3 scripts/verify_evidence.py
python3 scripts/verify_finalization.py
```

The evidence check verifies frozen hashes and replays the signed restart experiment in a temporary directory. Add `--reproduce` to `verify_evidence.py` to regenerate the complete availability grid and compare its CSV byte for byte. Historical timings are not replaced. To regenerate the figures from recorded CSVs, install NumPy and Matplotlib and run `python3 scripts/render_ifip_figures.py`.

Use the pinned Lean 4.35.0 toolchain. Run `python3 check.py` and `python3 check_exact.py` from `formal/lean/`; then run the following from the artifact root:

```sh
lean +leanprover/lean4:v4.35.0 -DwarningAsError=true evaluation/reader-status-20261203/retention-characterization-20261203/RetentionSufficiency.lean
lean +leanprover/lean4:v4.35.0 -DwarningAsError=true evaluation/reader-status-20261203/retention-characterization-20261203/CacheExpiry.lean
```

The linked Go and handset READMEs give their separate checks and prerequisites. Go requires the recorded 1.27.4 toolchain and a one-time dependency download. Handset replay verifies existing signed records; repeating measurements requires the specified phone, wallet build and laboratory setup. Two Wi-Fi first-list observations retain the signed live-check record but lack the recoverable original list; this limit is preserved in the evidence and manuscript.
