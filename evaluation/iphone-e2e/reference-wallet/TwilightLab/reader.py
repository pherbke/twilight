"""Local reader for one three-presentation Twilight experiment. Only 'serve' opens a socket."""
import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import sys
import ssl
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from twilight.bitstring import (
    SignedBitstringCheckpoint,
    authenticate_checkpoint,
    decode_status,
    issue_bitstring_checkpoint,
)

ISSUER = "https://issuer.twilight.invalid"
REGISTRY = "urn:twilight:registry:1"
INDEX = {"target": 94567, "control": 94566}
SEQUENCE = [("target", 1), ("target", 0), ("control", 0)]
EXPECTED = [("REVOKED", "DENY", "DENY"), ("VALID", "ALLOW", "DENY"), ("VALID", "ALLOW", "ALLOW")]
URLPATH = "/present"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def raw(s):
    return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).digest()


def pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def jwk(key):
    n = key.public_key().public_numbers()
    return dict(kty="EC", crv="P-256", x=b64(n.x.to_bytes(32, "big")), y=b64(n.y.to_bytes(32, "big")))


def load_jwk(j):
    require(
        set(j) >= {"kty", "crv", "x", "y"} and j["kty"] == "EC" and j["crv"] == "P-256" and "d" not in j,
        "Expected a public P-256 key",
    )
    x, y = raw(j["x"]), raw(j["y"])
    require(len(x) == len(y) == 32, "Bad public key size")
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
    ).public_key()


def jwt(key, typ, claims):
    body = b64(packed({"alg": "ES256", "typ": typ})) + "." + b64(packed(claims))
    r, s = utils.decode_dss_signature(key.sign(body.encode(), ec.ECDSA(hashes.SHA256())))
    return body + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def verify_jwt(token, key, typ):
    header, claims, signature = token.split(".")
    h = json.loads(raw(header))
    require(
        h.get("typ") == typ and h.get("alg") == "ES256" and not h.get("crit"), "Unexpected JWT header"
    )
    sig = raw(signature)
    require(len(sig) == 64, "ES256 signature size")
    key.verify(
        utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
        (header + "." + claims).encode(),
        ec.ECDSA(hashes.SHA256()),
    )
    return json.loads(raw(claims))


def envelope(key, body):
    return {"body": b64(body), "signature": b64(key.sign(body))}


def unpack_list(signed, key):
    body = raw(signed["body"])
    require(len(body) < 4096, "List envelope too large")
    signature = raw(signed["signature"])
    key.verify(signature, body)
    fields = json.loads(body)
    require(
        fields.pop("type") == "BitstringStatusListCheckpoint" and fields["bit_length"] == 131072,
        "List format",
    )
    for f in ("issued_at", "expires_at"):
        fields[f] = datetime.fromisoformat(fields[f])
    cp = SignedBitstringCheckpoint(**fields, signature=signature)
    require(
        cp.canonical_body() == body and authenticate_checkpoint(cp, key),
        "Non-canonical or invalid checkpoint",
    )
    return cp


def nonce(offer, root):
    return b64(digest(("Twilight-SDJWT-v1|" + b64(digest(raw(offer["body"]))) + "|" + root).encode()))


def tls_files(out, host):
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=2)
    ca, leaf = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    name = lambda text: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    def builder(subject, issuer, key):
        return (
            x509.CertificateBuilder()
            .subject_name(name(subject))
            .issuer_name(name(issuer))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(expires)
        )

    ca_name = "Twilight disposable lab " + secrets.token_hex(3)
    cert = (
        builder(ca_name, ca_name, ca)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        .sign(ca, hashes.SHA256())
    )
    try:
        san = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        san = x509.DNSName(host)
    server = (
        builder(host, ca_name, leaf)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.SubjectAlternativeName([san]), False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(ca, hashes.SHA256())
    )
    (out / "lab-ca.cer").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    (out / "tls.pem").write_bytes(server.public_bytes(serialization.Encoding.PEM))
    (out / "tls.key").write_bytes(pem(leaf))


def initialize(out, origin):
    u = urlsplit(origin)
    require(
        u.scheme == "https"
        and u.hostname
        and not (u.username or u.password or u.path or u.query or u.fragment),
        "Use an HTTPS origin, without a path",
    )
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    tls_files(out, u.hostname)
    keys = {
        "credential": ec.generate_private_key(ec.SECP256R1()),
        "reader": ed25519.Ed25519PrivateKey.generate(),
        "status": ed25519.Ed25519PrivateKey.generate(),
    }
    for k in ("credential", "reader"):
        (out / (k + ".key")).write_bytes(pem(keys[k]))
    now = datetime.now(timezone.utc)
    cps = []
    for epoch, mins in [(0, 65), (1, 5)]:
        cp = issue_bitstring_checkpoint(
            keys["status"],
            issuer=REGISTRY,
            epoch=epoch,
            issued_at=now - timedelta(minutes=mins),
            expires_at=now + timedelta(hours=2),
            revoked_indices={INDEX["target"]} if epoch else set(),
            previous_root=cps[-1]["root"] if cps else None,
        )
        cps.append(dict(body=b64(cp.canonical_body()), signature=b64(cp.signature), root=cp.root))
    config = dict(
        origin=origin,
        token=secrets.token_urlsafe(32),
        run=secrets.token_hex(12),
        readerKey=b64(keys["reader"].public_key().public_bytes_raw()),
        statusKey=b64(keys["status"].public_key().public_bytes_raw()),
        checkpoints=cps,
        caDER=base64.b64encode((out / "lab-ca.cer").read_bytes()).decode(),
    )
    (out / "holder.json").write_bytes(packed(config))
    reader_config = {k: config[k] for k in ("run", "origin", "token", "statusKey")}
    reader_config["roots"] = [cp["root"] for cp in cps]
    (out / "reader-config.json").write_bytes(packed(reader_config))
    with sqlite3.connect(out / "reader.sqlite") as db:
        db.executescript(
            """
          CREATE TABLE environment (id INTEGER PRIMARY KEY CHECK(id=1), holder TEXT NOT NULL);
          CREATE TABLE enrollment (role TEXT PRIMARY KEY, document TEXT NOT NULL, public_key TEXT NOT NULL);
          CREATE TABLE pending (id INTEGER PRIMARY KEY CHECK(id=1), packet TEXT NOT NULL);
          CREATE TABLE accepted (step INTEGER PRIMARY KEY, offer TEXT NOT NULL, received TEXT NOT NULL, row TEXT NOT NULL);
          CREATE TABLE denials (registry TEXT, idx INTEGER, PRIMARY KEY(registry,idx));
        """
        )


class ReceiptAudit:
    def verify_response(self, form, packet, now):
        body = raw(packet["body"])
        self.reader_public.verify(raw(packet["signature"]), body)
        offer = json.loads(body)
        require(offer["run"] == self.cfg["run"] and offer["aud"] == self.aud, "Wrong signed reader offer")
        require(offer["issued"] <= now <= offer["expires"], "Offer expired")
        signed = json.loads(raw(form["state"]))
        cp = unpack_list(signed, self.status)
        require(cp.root in offer["roots"] and cp.issuer == REGISTRY, "Checkpoint outside offer")
        receipt = datetime.fromtimestamp(now, timezone.utc)
        require(
            cp.issued_at <= receipt <= cp.expires_at
            and (receipt - cp.issued_at).total_seconds() <= offer["maxAge"],
            "Stale list",
        )
        binding, assignment = self.verify_holder(form, packet, offer, cp.root, now)
        revoked = decode_status(cp.encoded_list, cp.bit_length, assignment[1])
        return offer, cp, binding, revoked, assignment

    def verify_holder(self, form, packet, offer, root, now):
        vp = json.loads(form["vp_token"])
        require(
            set(vp) == {"credential"}
            and isinstance(vp["credential"], list)
            and len(vp["credential"]) == 1,
            "Expected one DCQL presentation",
        )
        issuer_jwt, disclosure, kb = vp["credential"][0].split("~")
        c = verify_jwt(issuer_jwt, self.issuer_public, "dc+sd-jwt")
        role = offer["role"]
        require(
            c["iss"] == ISSUER
            and c["vct"] == "urn:twilight:" + role
            and c["registry"] == REGISTRY
            and c["idx"] == INDEX[role]
            and c["nbf"] <= now < c["exp"],
            "Credential scope, assignment or validity",
        )
        stored = self.db.execute("SELECT document FROM enrollment WHERE role=?", (role,)).fetchone()
        presented = issuer_jwt + "~" + disclosure + "~"
        require(
            stored
            and presented == stored[0]
            and c["_sd"] == [b64(digest(disclosure.encode()))]
            and json.loads(raw(disclosure))[1:] == ["lab_label", role],
            "Credential or disclosure differs from enrollment",
        )
        binding = verify_jwt(kb, load_jwk(c["cnf"]["jwk"]), "kb+jwt")
        require(
            binding["nonce"] == nonce(packet, root)
            and binding["aud"] == self.aud
            and abs(now - binding["iat"]) < 180
            and binding["sd_hash"] == b64(digest(presented.encode())),
            "Key binding does not match this presentation",
        )
        return binding, (c["registry"], c["idx"])

    def report(self):
        records = self.db.execute("SELECT step, offer, received, row FROM accepted ORDER BY step").fetchall()
        require(len(records) == len(SEQUENCE), "Incomplete run")
        rows, challenges, denied = [], set(), set()
        for index, (stored_step, packet, form, metadata) in enumerate(records):
            row = json.loads(metadata)
            now = datetime.fromisoformat(row["received"]).timestamp()
            offer, cp, binding, revoked, assignment = self.verify_response(json.loads(form), json.loads(packet), now)
            role, epoch = SEQUENCE[index]
            require(stored_step == offer["step"] == row["step"] == index and
                    offer["role"] == row["role"] == role and cp.epoch == row["epoch"] == epoch,
                    "Unexpected presentation order or checkpoint")
            require(offer["challenge"] not in challenges and binding["nonce"] == row["nonce"], "Repeated or mismatched challenge")
            challenges.add(offer["challenge"])
            if revoked:
                denied.add(assignment)
            decisions = ("REVOKED" if revoked else "VALID", "DENY" if revoked else "ALLOW",
                         "DENY" if assignment in denied else "ALLOW")
            require(decisions == EXPECTED[index] and decisions == tuple(row[k] for k in ("status", "stateless", "memory")),
                    "Observed decisions differ from authenticated receipts")
            rows.append(row)
        return rows



class Reader(ReceiptAudit):
    def __init__(self, folder):
        self.folder = folder
        self.cfg = json.loads((folder / "reader-config.json").read_text())
        self.db = sqlite3.connect(folder / "reader.sqlite")
        self.issuer, self.reader = [
            serialization.load_pem_private_key((folder / (name + ".key")).read_bytes(), None)
            for name in ("credential", "reader")
        ]
        self.reader_public = self.reader.public_key()
        self.issuer_public = self.issuer.public_key()
        self.status = ed25519.Ed25519PublicKey.from_public_bytes(raw(self.cfg["statusKey"]))
        self.aud = "redirect_uri:" + self.cfg["origin"] + URLPATH

    def enroll(self, keys, environment):
        require(set(keys) == set(INDEX), "Need two wallet public keys")
        require(keys["target"] != keys["control"], "Use distinct wallet keys")
        now = int(time.time())
        docs = {}
        require(
            isinstance(environment, dict) and set(environment) == {"runtime", "os", "bundle"},
            "Expected holder environment",
        )
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO environment VALUES (1,?)", (json.dumps(environment),)
            )
            for role, key in keys.items():
                load_jwk(key)
                encoded_key = packed(key).decode()
                previous = self.db.execute(
                    "SELECT public_key,document FROM enrollment WHERE role=?", (role,)
                ).fetchone()
                if previous:
                    require(previous[0] == encoded_key, "This run is enrolled to another key")
                    docs[role] = previous[1]
                    continue
                disclosure = b64(packed([secrets.token_urlsafe(16), "lab_label", role]))
                claim = dict(
                    iss=ISSUER,
                    vct="urn:twilight:" + role,
                    iat=now,
                    nbf=now - 30,
                    exp=now + 7200,
                    cnf={"jwk": key},
                    registry=REGISTRY,
                    idx=INDEX[role],
                    _sd_alg="sha-256",
                    _sd=[b64(digest(disclosure.encode()))],
                )
                doc = jwt(self.issuer, "dc+sd-jwt", claim) + "~" + disclosure + "~"
                self.db.execute("INSERT INTO enrollment VALUES (?,?,?)", (role, doc, encoded_key))
                docs[role] = doc
        return docs

    def offer(self, *, state_check=None):
        require(
            self.db.execute("SELECT COUNT(*) FROM enrollment").fetchone()[0] == 2,
            "Enroll the holder first",
        )
        step = self.db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0]
        require(step < len(SEQUENCE), "Three presentations already recorded")
        moment = int(time.time())
        roots = self.cfg["roots"]
        offer = dict(
            run=self.cfg["run"],
            step=step,
            role=SEQUENCE[step][0],
            issued=moment,
            expires=moment + 180,
            maxAge=7200,
            roots=roots,
            aud=self.aud,
            challenge=secrets.token_urlsafe(32),
        )
        if state_check is not None:
            offer["state_check"] = state_check
        packet = envelope(self.reader, packed(offer))
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO pending VALUES (1,?)", (json.dumps(packet),))
        return packet

    def receipt_for_log(self, form, checkpoint):
        return form

    def accept(self, form):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            pending = self.db.execute("SELECT packet FROM pending WHERE id=1").fetchone()
            require(pending, "No live encounter")
            packet = json.loads(pending[0])
            now = time.time()
            offer, cp, binding, revoked, assignment = self.verify_response(form, packet, now)
            receipt = datetime.fromtimestamp(now, timezone.utc)
            role = offer["role"]
            if revoked:
                self.db.execute("INSERT OR IGNORE INTO denials VALUES (?,?)", assignment)
            remembered = self.db.execute(
                "SELECT 1 FROM denials WHERE registry=? AND idx=?", assignment
            ).fetchone()
            status = "REVOKED" if revoked else "VALID"
            row = dict(
                step=offer["step"],
                role=role,
                epoch=cp.epoch,
                status=status,
                stateless="DENY" if revoked else "ALLOW",
                memory="DENY" if remembered else "ALLOW",
                received=receipt.isoformat(),
                nonce=binding["nonce"],
            )
            self.db.execute(
                "INSERT INTO accepted VALUES (?,?,?,?)",
                (offer["step"], pending[0], json.dumps(self.receipt_for_log(form, cp)), json.dumps(row)),
            )
            self.db.execute("DELETE FROM pending")
        return row



def serve(reader, address, stop_after=None, listener_fd=None, timed_wifi=False):
    sent = None
    final_progress = False
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Request bodies and bootstrap tokens stay out of the console.

        def do_POST(self):
            nonlocal sent, final_progress
            try:
                length = int(self.headers.get("Content-Length", 0))
                require(0 < length <= 65536, "Body size")
                body = self.rfile.read(length)
                if self.path == URLPATH:
                    fields = parse_qs(body.decode(), strict_parsing=True, max_num_fields=8)
                    require(all(len(v) == 1 for v in fields.values()), "Repeated form fields")
                    row = reader.accept({k: v[0] for k, v in fields.items()})
                    if timed_wifi:
                        finish = time.perf_counter_ns()
                        require(sent is not None, "No timed offer")
                        packet, peer, start = sent
                        committed_root = reader.cfg["roots"][row["epoch"]]
                        require(row["nonce"] == nonce(packet, committed_root) and
                                peer == self.client_address[0] and not ipaddress.ip_address(peer).is_loopback,
                                "Timed response did not match the WLAN offer")
                        print(json.dumps(dict(timing=True, step=row["step"], nonce=row["nonce"],
                                              start_ns=start, finish_ns=finish, peer_matched=True)), flush=True)
                        sent = None
                    print(json.dumps(row), flush=True)
                    result = {}
                else:
                    require(
                        hmac.compare_digest(
                            self.headers.get("Authorization", ""), "Bearer " + reader.cfg["token"]
                        ),
                        "Bootstrap token",
                    )
                    if self.path == "/enroll":
                        enrollment = json.loads(body)
                        result = reader.enroll(enrollment["keys"], enrollment["environment"])
                    elif self.path == "/progress":
                        result = {"accepted": reader.db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0]}
                        final_progress = result["accepted"] == 3
                    elif self.path == "/offer":
                        result = reader.offer()
                    else:
                        raise ValueError("Unknown route")
                code = 200
            except Exception as e:
                code, result = 400, {"error": str(e) or type(e).__name__}
            data = packed(result)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if timed_wifi and self.path == "/offer" and code == 200:
                sent = (result, self.client_address[0], time.perf_counter_ns())
            self.wfile.write(data)

    origin = urlsplit(reader.cfg["origin"])
    with HTTPServer((address, origin.port or 443), Handler, bind_and_activate=listener_fd is None) as server:
        if listener_fd is not None:
            server.socket.close()
            server.socket = socket.socket(fileno=listener_fd)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(reader.folder / "tls.pem", reader.folder / "tls.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        if stop_after is None:
            server.serve_forever()
        else:
            while reader.db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0] < stop_after:
                server.handle_request()
            if timed_wifi and stop_after == 3:
                deadline = time.monotonic() + 4
                while not final_progress and time.monotonic() < deadline:
                    server.timeout = max(0.05, deadline-time.monotonic())
                    server.handle_request()


def restart_trial(folder, address):
    """Start two reader processes. Queue connections on the same local socket during handover."""
    config = json.loads((folder / "reader-config.json").read_text())
    port = urlsplit(config["origin"]).port
    boundary = []
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(8)
        for stop in (1, 3):
            with sqlite3.connect(folder / "reader.sqlite") as db:
                before = db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0]
                require(before == (0 if stop == 1 else 1), "Unexpected restart boundary")
            command = [sys.executable, __file__, "serve", str(folder), "--bind", address,
                       "--listen-fd", str(listener.fileno()), "--stop-after", str(stop)]
            with subprocess.Popen(command, pass_fds=(listener.fileno(),)) as child:
                require(child.wait() == 0, "Reader process failed")
                pid = child.pid
            with sqlite3.connect(folder / "reader.sqlite") as db:
                accepted = db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0]
                denials = db.execute("SELECT COUNT(*) FROM denials").fetchone()[0]
                require(accepted == stop and denials == 1, "Incorrect committed state at process exit")
                boundary.append(dict(process=pid, accepted_before=before, accepted_after=accepted,
                                     remembered_assignments=denials))
            (folder / "restart-boundary.json").write_text(json.dumps(boundary, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd in ("init", "serve", "report"):
        p = sub.add_parser(cmd)
        p.add_argument("folder", type=Path)
        if cmd == "init":
            p.add_argument("--origin", required=True)
        if cmd == "serve":
            p.add_argument("--bind", required=True, help="Dedicated lab interface IP")
            p.add_argument("--listen-fd", type=int, help=argparse.SUPPRESS)
            p.add_argument("--restart-after-first", action="store_true",
                           help="Run two fresh reader processes with a clean restart after the first reply")
            p.add_argument("--stop-after", type=int, choices=(1, 2, 3),
                           help="Exit cleanly after this many committed responses, for a reader restart trial")
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "init":
        initialize(args.folder, args.origin)
    elif args.command == "serve":
        if args.restart_after_first:
            restart_trial(args.folder, args.bind)
        else:
            serve(Reader(args.folder), args.bind, args.stop_after, args.listen_fd)
    else:
        reader = Reader(args.folder)
        rows = reader.report()
        holder = json.loads(reader.db.execute("SELECT holder FROM environment WHERE id=1").fetchone()[0])
        print(
            json.dumps(
                {"run": reader.cfg["run"], "holder_self_report": holder, "decisions": rows}, indent=2
            )
        )
