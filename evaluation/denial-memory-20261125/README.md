# Remembering a permanent revocation

Run from the project root with Python 3.12, cryptography and anoncreds 0.2.3 (the shared schedule driver imports its native library). Choose a new output directory.

    python evaluation/denial-memory-20261125/experiment.py --output /tmp/twilight-denial-rerun

The fixed-admission profile uses the five-stage status-lifecycle fixture. Each run creates fresh keys. Each policy gets the same two signed states, target, control and witness availability. Every offer has a fresh nonce. One issuer and registry use permanent, distinct index assignments under the same holder key. At each stage the target is presented first. A floor of -1 means unrestricted. The registry floor is enforced in the signed offer; credential-specific memory is consulted only after verification authenticates the credential. Records are local to the policy, retained across encounters in one process. Invalid, missing or stale evidence never creates a denial record. Decisions separate checkpoint status from service disposition. Thirty rows describe one schedule, not independent samples or measurements of storage or latency.

The validation checks all selected epochs, verifier outcomes and service dispositions against the earlier fixed-profile trace and the expected policy changes. Compare the CSV byte-for-byte with recorded/decisions.csv after running. The manifest hashes the driver, prior schedule, baseline and results.
