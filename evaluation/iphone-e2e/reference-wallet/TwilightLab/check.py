"""One host-only wire check using the wallet branch's Swift selector and a test holder key."""
import argparse
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlparse

import reader as lab
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--selector", type=Path, required=True)
    selector = p.parse_args().selector.resolve()
    with tempfile.TemporaryDirectory(prefix="twilight-reader-check-") as tmp:
        run = Path(tmp) / "run"
        lab.initialize(run, "https://twilight.invalid:18443")
        reader = lab.Reader(run)
        phone = lab.json.loads((run / "holder.json").read_text())
        (run / "holder.json").unlink()  # Live reader must work without holder evidence.
        keys = {r: ec.generate_private_key(ec.SECP256R1()) for r in lab.INDEX}
        docs = reader.enroll(
            {r: lab.jwk(k) for r, k in keys.items()},
            {"runtime": "host-only", "os": "macOS", "bundle": "test"},
        )
        for step, (role, epoch) in enumerate(lab.SEQUENCE):
            if step == 1:
                phone["checkpoints"] = phone["checkpoints"][:1]
                reader.db.close()
                reader = lab.Reader(run)  # The remembered denial survives reader restart.
            packet = reader.offer()
            config_path, offer_path = Path(tmp) / "phone.json", Path(tmp) / "offer.json"
            config_path.write_bytes(lab.packed(phone))
            offer_path.write_bytes(lab.packed(packet))

            def make_url():
                return subprocess.check_output([selector, config_path, offer_path], text=True).strip()

            args = {k: v[0] for k, v in parse_qs(urlparse(make_url()).query).items()}
            assert lab.json.loads(args["dcql_query"])["credentials"][0]["meta"]["vct_values"] == [
                "urn:twilight:" + role
            ]
            state = lab.json.loads(lab.raw(args["state"]))
            cp = lab.unpack_list(state, reader.status)
            assert cp.epoch == epoch and args["nonce"] == lab.nonce(packet, cp.root)
            claims = dict(
                nonce=args["nonce"],
                aud=args["client_id"],
                iat=int(time.time()),
                sd_hash=lab.b64(lab.digest(docs[role].encode())),
            )

            def answer(k, claims):
                return dict(
                    state=args["state"],
                    vp_token=lab.json.dumps({"credential": [docs[role] + lab.jwt(k, "kb+jwt", claims)]}),
                )

            def rejected(form):
                try:
                    reader.accept(form)
                except (ValueError, InvalidSignature):
                    return
                raise AssertionError("Invalid reply accepted")

            rejected(answer(keys["control" if role == "target" else "target"], claims))
            rejected(answer(keys[role], {**claims, "nonce": secrets.token_urlsafe(32)}))
            reply = answer(keys[role], claims)
            reader.accept(reply)
            rejected(reply)
        rows = reader.report()
        for row in rows:
            print(row["role"], row["epoch"], row["status"], row["stateless"], row["memory"])
        print(
            "Host-only Swift/Python check passed. No wallet presentation or phone timing was measured."
        )


if __name__ == "__main__":
    main()
