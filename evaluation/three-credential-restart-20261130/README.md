# What revocation information survives a reader restart?

This desktop experiment applies four reader policies to the same signed encounters using the non-private experimental bitstring presentation profile. Issuer and verifier keys are pinned. The issuer uses one registry with three stable assignments and three different holder keys. Revocations are permanent.

At hour zero, the signed list marks A, B and C valid. At hour one, a newer signed list marks A and B revoked and C valid. The first presentation supplies credential A with the complete newer list. The reader verifies the presentation, applies its policy, commits its state to a fresh SQLite database and exits. B has never been presented. At hour two, a new process checks each of A, B and C with the **same older list**. Each visit uses its own challenge and holder signature. Both exact checkpoint identities are preapproved and both lists meet the two-hour age limit. The older evidence is supplied by design.

Every policy runs in its own two processes and database. For each phase the child receives the relevant signed visits and the public keys over standard input. At return, only the older list appears in the supplied presentations. The database is the only persistent input available to the policy from its first process. The harness keeps the recorded public transcripts for independent replay.

| Policy | First visit to A | Return decision after the older positive presentation authenticates |
|---|---|---|
| Presented evidence only | Deny A. Store no status. | Apply the presented status. |
| Registry-wide minimum epoch | Deny A. Record epoch one for the registry. | Defer if the presented epoch is below the floor. The program applies the floor as a service rule after authentication so that all policies receive the same signed input. |
| Per-credential denial | Deny A. Store only its issuer and index. | Deny previously recorded assignments and admit the other positive presentations. |
| Latest complete list | Deny A. Retain the complete signed newer list. | Load the retained list, authenticate its signature, check its exact admissibility and age, and read the presented credential's bit. |

We execute all six return orders. Each order uses fresh issuer, verifier and holder keys, and all four policies see identical signed visits within that order. Each policy executes one initial decision and three return decisions in each order. The 96 decisions comprise 24 first visits and 72 returns across 24 reader restarts. These are prescribed functional checks. The experiment measures neither field frequency nor latency, and an orderly process restart does not test crash durability.

## Reproduce

Run these commands from the artifact root with Python 3.11 or later and the project's `cryptography` dependency installed. Use fresh output paths. The default destination for a new run is `evaluation/reruns/three-credential-restart`. The program refuses to overwrite an existing destination.

```sh
python3 evaluation/three-credential-restart-20261130/experiment.py \
  --replay evaluation/three-credential-restart-20261130/recorded/transcripts.json \
  --output /tmp/twilight-three-replay
python3 evaluation/three-credential-restart-20261130/experiment.py \
  --output /tmp/twilight-three-fresh
```

`transcripts.json` contains the public keys, four signed offers and presentations for each of the six orders, including the two issuer-signed lists. The replay verifies the recorded signatures and reconstructs the reader stores. Fresh runs generate new signatures and challenges. Both modes should reproduce `decisions.csv` and `retention_rows.tex` byte for byte. `table_rows.py` validates that every expected observation is present and derives the manuscript rows from agreement across the six orders. `manifest.json` records relative source-file hashes, output hashes, dependency versions and decision counts.

`decisions.csv` identifies the presented epoch and verified status before the service rule, together with the service outcome. For the full-list policy it reports the epoch and bit actually consulted. For the floor and per-credential policies it reports the floor or matching assignment immediately before each decision. Empty fields denote inapplicable observations.
