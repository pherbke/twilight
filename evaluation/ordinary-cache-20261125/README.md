# Default checkpoint retention

Run the following command from the artifact root with Python 3.12 and cryptography 43.0.3. Choose a new output directory.

    python evaluation/ordinary-cache-20261125/experiment.py --output /tmp/twilight-ordinary-replay

Compare decisions.csv byte for byte with recorded/decisions.csv. Each invocation creates fresh credentials, keys, nonces and two independent runs in opposite presentation orders. The decision file omits random identifiers. The manifest hashes the implementation and outputs.

The first five encounters per policy use the publication and encounter times, signed-list profile, target and control indices, and two-hour age bound of the denial-memory experiment. Events deliver whole authenticated lists. The holder inserts each signed list as the payload of its checkpoint entry. The verifier inserts authenticated metadata. Both use the unmodified CheckpointStore at its default capacity. The selector receives the actual retained entries. The holder constructs a presentation from the selected entry's own payload. The issuer's publication variable is never consulted to prepare a presentation. No callback supplies witness availability. Both credentials share the registry and holder key. Memory is updated or consulted only on authenticated status.

After the initial pause, the issuer publishes epochs 2 through 25 at hours 5 through 28. Both stores receive each publication. The final three encounters sample the last fill and the first two natural evictions. Expiry is extended to hour 48 for the synthetic credentials and checkpoints so that the capacity test can follow the five-stage run. The two-hour age limit still applies at every encounter. Ninety-six rows cross eight stages, three memory policies, two credentials and two orders. Repetitions check state transitions and order effects. The experiment measures the non-private list profile on prescribed update times. A holder whose usable witness can disappear separately from its checkpoint has a different storage model.
