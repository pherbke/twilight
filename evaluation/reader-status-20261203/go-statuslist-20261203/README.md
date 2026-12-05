# Offline status checks with go-statuslist v0.1.7

This component check uses the unmodified third-party EUDI status-list checker and its upstream signed interoperability fixture. It evaluates status lookup under the default fail-closed policy. The harness checks the same issuer, list, status indices and times for both storage policies.

The initial reader process looks up index 3 via a local fixture fetcher. A fresh process one simulated second later looks up the same index and the previously unqueried valid control at index 0. Its fetcher always reports offline. The first configuration supplies no cache, following the upstream quick start. The second injects a test-owned, TTL-respecting file cache through the documented cache interface. The library revalidates the signed list on a cache hit. Neither fetcher opens network connections.

The simulated clock is 2030-01-01 UTC, matching the upstream fixture's test convention. The issue and expiry times and one-hour cache TTL cover both checks. The test pins the fixture issuer's public key and verifies the fixture hash. The two configurations use four separate reader processes. These results concern the status component. They do not measure an operator's deployment, a complete EUDI presentation, throughput or field frequency.

## Result on 3 December 2026

| Retained list | Initial, index 3 | Offline return, index 3 | Offline first check, index 0 |
|---|---|---|---|
| None | Revoked | Unknown, unavailable | Unknown, unavailable |
| Signed list in test file cache | Revoked | Revoked | Valid |

Both unknown results returned an error under the default policy. Both cached results revalidated the same signed token without calling the offline fetcher. The observed outputs are in [results.txt](results.txt).

## Reproduce

Use Go 1.27.4 and run these commands from this directory. Dependency setup needs network access once.

```sh
go mod download all
GOPROXY=off go test -mod=readonly -count=1 -v -run '^TestOfflineStatus$' .
```

The module is pinned to commit `acf398938275ffddab3dc4e6c3150910fb26f59a`. The JWT fixture SHA-256 is `45b6026e7d96173bacc2c893fd2df198c9b86f08bbab6367a2cb0aada0034c32`. [Versioned library documentation](https://pkg.go.dev/github.com/gmb-eudi/go-statuslist@v0.1.7) and [upstream interoperability fixture](https://github.com/gmb-eudi/go-statuslist/blob/acf398938275ffddab3dc4e6c3150910fb26f59a/testdata/interop/SOURCE.md).
