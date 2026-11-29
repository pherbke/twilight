"""Export or verify synthetic presentation transcripts using only public verification material."""
import argparse
from datetime import datetime
import hashlib
from types import SimpleNamespace
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric import ed25519
from reader import INDEX, REGISTRY, ReceiptAudit, Reader, URLPATH, b64, jwk, load_jwk, packed, raw, require


def export(folder):
    reader = Reader(folder)
    reader.report()
    return export_rows(reader, folder)


def export_rows(reader, folder):
    rows = reader.db.execute("SELECT step, offer, received, row FROM accepted ORDER BY step")
    records = [dict(step=step, offer=json.loads(offer), form=json.loads(form), decision=json.loads(row))
               for step, offer, form, row in rows]
    enrollment = {role: dict(key=json.loads(key), document=doc) for role, key, doc in
                  reader.db.execute("SELECT role,public_key,document FROM enrollment")}
    report = dict(format="twilight-synthetic-receipts-v1", run=reader.cfg["run"], origin=reader.cfg["origin"],
                  holder=json.loads(reader.db.execute("SELECT holder FROM environment").fetchone()[0]),
                  issuer_public=jwk(reader.issuer), reader_public=b64(reader.reader_public.public_bytes_raw()),
                  status_public=b64(reader.status.public_bytes_raw()), enrollment=enrollment, records=records)
    boundary = folder / "restart-boundary.json"
    if boundary.exists():
        processes = json.loads(boundary.read_text())
        require(len(processes) == 2 and processes[0]["process"] != processes[1]["process"], "Expected a new process")
        report["reader_processes"] = [
            {k: process[k] for k in ("accepted_before", "accepted_after", "remembered_assignments")}
            for process in processes
        ]
    return report


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def check_boundary(data, verifier_key):
    envelope = data["pre_second_check"]
    body = raw(envelope["body"])
    verifier_key.verify(raw(envelope["signature"]), body)
    state = json.loads(body)
    first, second, last = data["records"]
    f = first["form"]
    kept = {"vp_token": f["vp_token"]}
    if "state" in f:
        obj = json.loads(raw(f["state"]))
        exact = {k: obj[k] for k in ("body", "signature")}
        kept["list_commitment"] = fingerprint(packed(exact))
        require(fingerprint(raw(exact["body"])) == state["newer_root"], "Boundary has a different list")
    else:
        kept["list_commitment"] = f["list_commitment"]
    require(state["run"] == data["run"] and state["target_denied"] is True and
            state["control_denied"] is False and state["assignment"] == [REGISTRY,INDEX["target"]] and
            state["receipts"] == 1 and state["pending"] == 0 and state["state_field_present"] is False and
            state["receipt_fields"] == ["list_commitment","vp_token"], "Wrong pre-second verifier state")
    labels = {"body","body_b64","signature","signature_b64","sealed_audit_copy"}
    require(set(state["marker_hits"]) == set(state["marker_controls"]) == labels and
            all(v == [] for v in state["marker_hits"].values()) and
            set(state["files"]) == {"reader-config.json","reader.sqlite","credential.key","reader.key",
                                    "tls.key","tls.pem","lab-ca.cer","markers.json"}, "Unexpected reader inventory")
    if "state" in f:
        for label, value in {"body":raw(exact["body"]), "body_b64":exact["body"].encode(),
                            "signature":raw(exact["signature"]), "signature_b64":exact["signature"].encode()}.items():
            start = len(value)//2 - 16
            require(state["marker_controls"][label] == {"length":32,"sha256":fingerprint(value[start:start+32])},
                    "Stored marker does not match recovered original")
    require(state["first_receipt_sha256"] == fingerprint(packed([first["offer"],kept,first["decision"]])),
            "First receipt differs from signed boundary")
    offers = [json.loads(raw(r["offer"]["body"])) for r in (first,second,last)]
    require("state_check" not in offers[0] and offers[0]["roots"][1] == state["newer_root"] and
            all(o["state_check"] == fingerprint(packed(envelope)) for o in offers[1:]),
            "Offers do not commit to the signed pre-second check")
    seconds = [datetime.fromisoformat(r["decision"]["received"]).timestamp() for r in (first,second,last)]
    require(seconds[0] <= state["observed_ns"]/1e9 <= seconds[1], "Boundary crossed at the wrong time")
    if "audit_recovery_ns" in data:
        require(data["audit_recovery_ns"]/1e9 >= seconds[2], "Audit copy retrieved too early")
    return state


class LiveObservationAudit(ReceiptAudit):
    """Replay holder and offer signatures if a first-list archive was lost after a live check."""
    def verify_response(self, form, packet, now):
        if "state" in form:
            return super().verify_response(form, packet, now)
        offer = json.loads(raw(packet["body"]))
        self.reader_public.verify(raw(packet["signature"]),raw(packet["body"]))
        require(offer["run"] == self.cfg["run"] and offer["aud"] == self.aud and
                offer["issued"] <= now <= offer["expires"] and offer["step"] == 0 and
                offer["role"] == "target" and self.boundary["target_denied"],
                "First live observation unconfirmed")
        binding, assignment = self.verify_holder(form,packet,offer,self.boundary["newer_root"],now)
        require(list(assignment) == self.boundary["assignment"], "Wrong signed assignment")
        # The first status comes from the signed live observation, not a replayed issuer list.
        return offer, SimpleNamespace(epoch=1), binding, True, assignment


def check(data):
    require(data["format"] == "twilight-synthetic-receipts-v1", "Unknown transcript format")
    partial = data.get("first_list_replay") == "live-observation-only"
    audit = LiveObservationAudit() if partial else ReceiptAudit()
    audit.cfg = {"run": data["run"]}
    audit.aud = "redirect_uri:" + data["origin"] + URLPATH
    audit.issuer_public = load_jwk(data["issuer_public"])
    audit.reader_public = ed25519.Ed25519PublicKey.from_public_bytes(raw(data["reader_public"]))
    bound = any("state_check" in json.loads(raw(r["offer"]["body"])) for r in data["records"])
    if bound or "pre_second_check" in data or partial:
        audit.boundary = check_boundary(data, audit.reader_public)
        require(partial == ("state" not in data["records"][0]["form"]), "Incorrect first-list replay label")
        require(partial or "audit_recovery_ns" in data, "Missing post-trial recovery time")
    audit.status = ed25519.Ed25519PublicKey.from_public_bytes(raw(data["status_public"]))
    audit.db = sqlite3.connect(":memory:")
    try:
        audit.db.executescript("CREATE TABLE enrollment(role TEXT PRIMARY KEY, document TEXT);"
                               "CREATE TABLE accepted(step INTEGER PRIMARY KEY, offer TEXT, received TEXT, row TEXT);")
        require(set(data["enrollment"]) == {"target", "control"}, "Wrong participants")
        for role, enrolled in data["enrollment"].items():
            claims = json.loads(raw(enrolled["document"].split(".")[1]))
            require(claims["cnf"]["jwk"] == enrolled["key"], "Enrolled key differs from credential")
            audit.db.execute("INSERT INTO enrollment VALUES(?,?)", (role, enrolled["document"]))
        require(data["enrollment"]["target"]["key"] != data["enrollment"]["control"]["key"], "Keys must be distinct")
        for rec in data["records"]:
            audit.db.execute("INSERT INTO accepted VALUES(?,?,?,?)", (rec["step"], json.dumps(rec["offer"]),
                             json.dumps(rec["form"]), json.dumps(rec["decision"])))
        rows = audit.report()
        if "reader_processes" in data:
            require([(x["accepted_before"],x["accepted_after"],x["remembered_assignments"])
                     for x in data["reader_processes"]] == [(0,1,1),(1,3,1)], "Unexpected restart record")
        return rows
    finally:
        audit.db.close()


def lean_check(source, data, rows):
    # The single synthetic registry is represented by 1. Indices come from credentials
    # whose signatures the public audit has already verified.
    history, examples = [], []
    for row in rows:
        token = data["enrollment"][row["role"]]["document"]
        idx = json.loads(raw(token.split(".")[1]))["idx"]
        observation = f"(.{row['status'].lower()} ⟨1,{idx}⟩ {row['epoch']})"
        decision = "allow" if row["memory"] == "ALLOW" else ("denyRevoked" if row["status"] == "REVOKED" else "denyRemembered")
        examples.append(f"example : decideAccess (after [] [{','.join(history)}]) {observation} = .{decision} := by decide")
        history.append(observation)
    with tempfile.TemporaryDirectory() as tmp:
        module = Path(tmp)/"Evidence.lean"
        module.write_text(source.read_text()+"\nopen TwilightDenial\n"+"\n".join(examples)+"\n")
        subprocess.run(["lean", "-DwarningAsError=true", str(module)], cwd=source.resolve().parent,
                       check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    ex = commands.add_parser("export")
    ex.add_argument("folder", type=Path)
    ex.add_argument("output", type=Path)
    verify = commands.add_parser("check")
    verify.add_argument("transcripts", type=Path, nargs="+")
    verify.add_argument("--lean", type=Path, help="Check recorded decisions against DenialMemory.lean")
    args = cli.parse_args()
    if args.command == "export":
        result = export(args.folder)
        check(result)
        args.output.write_bytes(packed(result) + b"\n")
    else:
        for path in args.transcripts:
            data = json.loads(path.read_text())
            rows = check(data)
            if args.lean:
                lean_check(args.lean, data, rows)
            print(path.name, [(r["role"], r["epoch"], r["stateless"], r["memory"]) for r in rows])
