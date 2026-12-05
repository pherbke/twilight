"""Authenticate recorded status tokens, validate observations and summarize aligned runs."""
import argparse
import base64
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import sys
import zlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from run import ROLES, decode


def read_trace(folder):
    inputs = json.loads((folder / "signed-inputs.json").read_text())
    issuer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(inputs["issuer_public_key_hex"]))
    known = {}
    for token in inputs["tokens"]:
        token = token.encode()
        header, body, sig = token.split(b".")
        issuer.verify(decode(sig), header + b"." + body)
        assert json.loads(decode(header)) == {"alg": "EdDSA", "typ": "statuslist+jwt"}
        claims = json.loads(decode(body))
        assert claims["status_list"]["bits"] == 1
        known[hashlib.sha256(token).hexdigest()] = (
            str(claims["epoch"]), zlib.decompress(decode(claims["status_list"]["lst"].encode())))
    assert sorted(known.values()) == [("0", b"\x00"), ("1", b"\x01")]
    with (folder / "reads.csv").open() as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        if row["transport_error"]:
            assert row["status"] == "unavailable" and not any(row[k] for k in ("sha256", "epoch", "http_status"))
        else:
            epoch, bits = known[row["sha256"]]
            idx = ROLES[row["role"]]
            decoded = "revoked" if bits[idx // 8] & (1 << (idx % 8)) else "valid"
            assert (epoch, decoded, "200") == (row["epoch"], row["status"], row["http_status"])
    return inputs["issuer_public_key_hex"], rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("traces", type=Path, nargs=2)
    args = parser.parse_args()
    keys, orders = set(), set()
    totals = defaultdict(Counter)
    for folder in args.traces:
        key, rows = read_trace(folder)
        keys.add(key)
        assert len(rows) == 20
        orders.add(rows[0]["role"])
        groups = Counter((r["stage"], r["role"], r["read"]) for r in rows)
        assert all(n == 1 for n in groups.values())
        for r in rows:
            counts = totals[(r["stage"], r["role"])]
            counts["reads"] += 1
            counts["origin_gets"] += int(r["origin_requests"])
            counts[r["status"]] += 1
    assert len(keys) == 2 and orders == set(ROLES)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    fields = ("reads", "origin_gets", "valid", "revoked", "unavailable")
    writer.writerow(("stage", "role", *fields))
    for (stage, role), counts in totals.items():
        writer.writerow((stage, role, *(counts[k] for k in fields)))


if __name__ == "__main__":
    main()
