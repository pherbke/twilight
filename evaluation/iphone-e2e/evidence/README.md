# Can the reader recover its denial after a restart?

Each of the three USB transcripts contains three presentations of synthetic credentials from an adapted EUDI iOS reference wallet on one iPhone 13 Pro running iOS 27.2.1. A Mac received the SD-JWT presentations over paired USB using a pinned TLS endpoint on loopback. All three trials used the same installed app, maximum evidence age, two admitted checkpoints and sequence of disclosures. Each trial enrolled a fresh target and control credential and used a fresh reader database. The 65-minute-old checkpoint remained admissible throughout the trace.

| Signed presentation | Stateless decision | Per-credential memory |
|---|---|---|
| Target at epoch 1, revoked | Deny | Deny and remember |
| Same target at epoch 0, valid at that checkpoint | Allow | Deny |
| Other credential at epoch 0, valid at that checkpoint | Allow | Allow |

Both policies read the status bit in the list presented at that step. In the first two runs the Mac stored the complete signed epoch-one list with its first receipt. A retrospective check of its digest, age and status bits at the later receipts also denied the target and allowed the control in these two runs. The two executed policies used the presented list, with the per-credential policy additionally querying its denial record.

The reader in `continuous.json` processed all three receipts in one process. In `reader-restart.json`, the first reader exited after recording the revocation. A second process opened the same SQLite database with one receipt already present and finished with three receipts and one remembered assignment. The process boundary is an observation by the Mac supervisor. The signatures authenticate the presentations. They do not attest to the supervisor, hardware model or radio settings. The app approved a run-specific synthetic disclosure automatically. These two runs measured decisions and restart behavior.

## What state did the verifier have before the second request?

In `minimal-log.json` the Mac authenticated the original issuer list in memory. Its first SQLite receipt stored the original holder-signed token and a SHA-256 commitment to the signed list. The controller transferred a fresh setup to the iPhone and removed its Mac copy before starting the reader. The status signing key was never saved. The first process exited after committing one receipt.

The second process opened the same database before sending another offer. It verified the first holder signature and read one denied registry/index, the target. It found no denial for the control, no pending challenge and no `state` field in the first receipt. It checked database integrity and scanned all eight files in the run directory, including the physical SQLite file, for markers from the exact list body, its issuer signature and the encrypted audit copy. All five marker controls matched their original inputs during provisioning and all five searches were empty at the boundary. The fresh process signed its observations. Both later signed offers carry the hash of that report, which the phone bound to its responses. This is a check of the verifier's run files and process boundary. Filesystem snapshots, forensic erasure and a malicious operating system were outside the experiment.

For public replay, the controller placed a separately encrypted AES-GCM copy of the issuer list on the iPhone before launch. The key remained in the provisioning controller's memory. The verifier held neither the ciphertext nor the key. After the final receipt the controller recovered the ciphertext from the iPhone. The recovered issuer envelope matched the original commitment. Public replay uses a separate database and leaves the live log unchanged.

## What did the local Wi-Fi study measure?

`wifi-series.json` contains 20 sequential fresh sequences on the same iPhone 13 Pro, each with new device keys, synthetic credentials, nonces and an empty initial reader database. All 60 presentations used local Wi-Fi with scripted consent. On the Mac the listening socket was bound to the Wi-Fi interface with Darwin IP_BOUND_IF; offer and receipt had the same non-loopback peer. USB carried provisioning, device control and post-run audit material. No USB presentation relay ran. The two policies were evaluated on the same receipt in a fixed order of presentations.

The Mac's monotonic clock started immediately before writing the signed offer body and stopped after authenticating the response and committing the SQLite transaction. The intervals exclude enrollment, server restart, pre-offer audit, and the wallet's later delivery-status poll. They include transport, wallet processing/signing, and receipt processing. The timing endpoint is the Mac's commit. No human approval, BLE/NFC link, perceived waiting time or single-component latency was measured. Quartiles use linear interpolation (inclusive sample quantiles), with one observation per step per sequence and no discarded timings. Three USB runs are outside this timing sample.

For sequences 4 and 20 all three responses were received and timed, but the first list's encrypted audit copy was not recovered. In sequence 4 the controller stopped on a delivery-status poll after the third commit; later sequences kept that endpoint available after commit. In sequence 20 the controller was stopped after all three commits. All 60 holder signatures can be checked. For 58 Wi-Fi receipts the original issuer status-list signature can be replayed, while those two first status observations rely on the authenticated live check and signed boundary. The full original list and all signatures can be replayed for the separate third USB run.

## Verify the recorded decisions

From the unzipped artifact root, use Python 3.12, `cryptography==43.0.3` and the Lean toolchain pinned in `formal/lean/lean-toolchain`.

```sh
python3 evaluation/iphone-e2e/reference-wallet/TwilightLab/evidence.py check \
  --lean formal/lean/DenialMemory.lean \
  evaluation/iphone-e2e/evidence/continuous.json \
  evaluation/iphone-e2e/evidence/reader-restart.json \
  evaluation/iphone-e2e/evidence/minimal-log.json

python3 evaluation/iphone-e2e/reference-wallet/TwilightLab/wifi_series.py check \
  evaluation/iphone-e2e/evidence/wifi-series.json
```

The checker uses the supplied public keys and recorded receipt times to verify each reader offer, issuer credential, status list, disclosure digest, holder signature and nonce binding. It recomputes both policy decisions and asks Lean to check the per-credential decision at each of the nine USB steps. The separate general theorem `restored_decisions` assumes that restoration preserves membership in the set of denied assignments. All handset sequences compare the stateless and per-credential policies. The [three-credential desktop study](../../three-credential-restart-20261130/README.md) separately executes a reader that retains and consults the newer full list after restart.

## Repeat the experiment with an iPhone

From a fresh checkout of the upstream EUDI iOS reference wallet at `b583f35f8b43bd628547654ff5010bbb9446edd3`, apply `evaluation/iphone-e2e/reference-wallet.patch` with `git apply`. Copy the artifact directory `evaluation/iphone-e2e/reference-wallet/TwilightLab` to the checkout root. Follow its README to build, sign with your development team and run on a paired iPhone. The reported app's signed main executable has SHA-256 `6293969b23df6c6aa93dfd48b382895e37c280674e761b79110f8e1480fd2e3d`. Its signed debug library containing the wallet code has SHA-256 `4fe104fdd3623c6546230aeab70d667cbb54f8f968370e13233f593d23aa37f4`. Signing another build produces different bytes.
