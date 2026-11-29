"""Measure the default transport session instantiated by the EUDI status component."""
import argparse
import base64
import csv
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time
import zlib

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent
ROLES = {"target": 0, "control": 1}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def decode(data):
    return base64.urlsafe_b64decode(data + b"=" * (-len(data) % 4))


def compact(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()


def sign(key, uri, epoch):
    now = int(time.time())
    claims = {"sub": uri, "iat": now, "exp": now + 3600, "epoch": epoch,
              "status_list": {"bits": 1, "lst": b64(zlib.compress(bytes([epoch]))).decode()}}
    header = {"alg": "EdDSA", "typ": "statuslist+jwt"}
    message = b64(compact(header)) + b"." + b64(compact(claims))
    return message + b"." + b64(key.sign(message))


def verify_token(token, uri, issuer):
    header, body, sig = token.split(b".")
    issuer.verify(decode(sig), header + b"." + body)
    assert json.loads(decode(header)) == {"alg": "EdDSA", "typ": "statuslist+jwt"}
    claims = json.loads(decode(body))
    assert claims["sub"] == uri and claims["iat"] <= time.time() < claims["exp"]
    assert claims["status_list"]["bits"] == 1
    bits = zlib.decompress(decode(claims["status_list"]["lst"].encode()))
    return claims["epoch"], bits


class Registry(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/status.jwt":
            self.send_error(404)
            return
        self.server.requests += 1
        self.send_response(200)
        self.send_header("Cache-Control", "public, max-age=3600")
        self.send_header("Content-Type", "application/statuslist+jwt")
        self.send_header("Content-Length", str(len(self.server.token)))
        self.end_headers()
        self.wfile.write(self.server.token)

    def log_message(self, *_):
        pass


def start(port, token):
    server = ThreadingHTTPServer(("127.0.0.1", port), Registry)
    server.requests = 0
    server.token = token
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    return server


def stop(server):
    server.shutdown()
    server.server_close()


def measure(binary, output, order):
    key = Ed25519PrivateKey.generate()
    issuer = key.public_key()
    server = start(0, b"")
    port = server.server_port
    uri = f"http://127.0.0.1:{port}/status.jwt"
    tokens = [sign(key, uri, epoch) for epoch in (0, 1)]
    evidence = {"issuer_public_key_hex": issuer.public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
                "tokens": [token.decode() for token in tokens]}
    rows = []
    client = subprocess.Popen([binary, uri], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        roles = list(ROLES) if order == "target-first" else list(reversed(ROLES))
        for stage, epoch in [("initial", 0), ("updated", 1), ("unreachable", 1), ("restored", 1),
                             ("shared-session-control", 1)]:
            if stage == "unreachable":
                stop(server)
                server = None
            elif stage == "restored":
                server = start(port, tokens[epoch])
            if server is not None:
                server.token = tokens[epoch]
            shared = stage == "shared-session-control"
            for read in (1, 2):
                for role in roles:
                    before = server.requests if server else 0
                    client.stdin.write("shared-control\n" if shared else "wallet\n")
                    client.stdin.flush()
                    result = client.stdout.readline().strip().split()
                    if not result:
                        raise RuntimeError(f"reader terminated at {stage}/{role}")
                    requests = server.requests - before if server else 0
                    row = dict(stage=stage, read=read, role=role, origin_requests=requests,
                               http_status="", transport_error="", epoch="", sha256="", status="")
                    if result[0] == "transport-error":
                        assert stage == "unreachable", (stage, result)
                        row.update(transport_error=int(result[1]), status="unavailable")
                    else:
                        assert result[:2] == ["response", "200"], (stage, result)
                        token = base64.b64decode(result[2], validate=True)
                        seen, bits = verify_token(token, uri, issuer)
                        index = ROLES[role]
                        client.stdin.write(f"decode {index} {base64.b64encode(bits).decode()}\n")
                        client.stdin.flush()
                        label, value = client.stdout.readline().split()
                        assert label == "bit" and int(value) == (bits[index // 8] >> (index % 8)) & 1
                        status = "revoked" if int(value) else "valid"
                        row.update(http_status=200, epoch=seen, sha256=hashlib.sha256(token).hexdigest(),
                                   status=status)
                    rows.append(row)
    finally:
        if server is not None:
            stop(server)
        client.stdin.close()
        if client.wait(timeout=10):
            raise RuntimeError("reader failed")
    with (output / "reads.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (output / "signed-inputs.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--order", choices=("target-first", "control-first"), required=True)
    parser.add_argument("--toolchain", type=Path, default=Path("/Library/Developer/CommandLineTools"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    swiftc = args.toolchain / "usr/bin/swiftc"
    with TemporaryDirectory(prefix="twilight-session-") as temp:
        binary = Path(temp) / "reader"
        sources = sorted((ROOT / "vendor").rglob("*.swift")) + [ROOT / "SessionReader.swift"]
        subprocess.run([swiftc, "-sdk", args.toolchain / "SDKs/MacOSX.sdk", "-module-cache-path",
                        Path(temp) / "modules", "-package-name", "StatiumSwift", "-tools-directory",
                        args.toolchain / "usr/bin", *sources, "-o", binary], check=True)
        rows = measure(binary, args.output, args.order)
    env = {"macOS": platform.mac_ver()[0], "machine": platform.machine(), "python": platform.python_version(),
           "cryptography": cryptography.__version__, "order": args.order, "reads": len(rows),
           "swift": subprocess.check_output([swiftc, "--version"], text=True).splitlines()[0],
           "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in [*sources, Path(__file__).resolve()]}}
    (args.output / "environment.json").write_text(json.dumps(env, indent=2) + "\n")


if __name__ == "__main__":
    main()
