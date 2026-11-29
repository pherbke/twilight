# Status-list retrieval with Statium 0.6.0

These two macOS runs use the EUDI iOS wallet kit's per-lookup session lifetime. DocumentStatusService in wallet-kit revision 60c46fc3 creates a fetcher for each check. Statium revision da66b714 supplies a fresh NetworkingService by default. The harness uses that service's public session, with its default cache configuration, to read from a loopback HTTP origin. It authenticates the synthetic Ed25519-signed token and sends the decompressed list to the upstream ReadStatus implementation. This covers session caching and bit extraction. Full wallet request routing, certificate trust, credential presentation, verifier policy and handset behavior are outside the measurement.

Run from this directory on macOS with Swift 6 and Command Line Tools, Python 3.12 and cryptography 43.0.3. Choose fresh output directories.

    python run.py --order target-first --output /tmp/status-order-ab
    python run.py --order control-first --output /tmp/status-order-ba
    python summarize.py /tmp/status-order-ab /tmp/status-order-ba

Each run uses a fresh key, one stable URL and two indices. The origin allows caching for one hour. Reads repeat before the update, after the update, while the listener is closed, and after restoration. A diagnostic then repeats four reads through one shared session. Compare aggregated outcomes and counted origin requests. Keys, local ports, token digests and issuance times vary between runs. The recorded directories contain signed inputs, per-read decisions and compiler environments. The vendored Swift files retain the upstream Apache 2.0 license. Recompute the recorded summary with the two recorded directories as arguments.

[Statium source](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-statium-swift/tree/da66b71423a5b8a27799d105449d3c0e154230dc) · [Wallet status service](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/blob/60c46fc3ae9851d1b9839df3ff9619827cccb4f0/Sources/EudiWalletKit/Services/DocumentStatusService.swift)
