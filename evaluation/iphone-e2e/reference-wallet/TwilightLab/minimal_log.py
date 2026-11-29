"""Run a fresh verifier after recording only the first presentation and its list commitment."""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time
from urllib.parse import urlsplit

from reader import INDEX, REGISTRY, Reader, envelope, packed, raw, require, serve


def sha(data):
    return hashlib.sha256(data).hexdigest()


def signed_state(form):
    obj = json.loads(raw(form["state"]))
    return {name: obj[name] for name in ("body", "signature")}


class MinimalReader(Reader):
    boundary = None

    def receipt_for_log(self, form, checkpoint):
        if checkpoint.epoch == 1:
            # The authenticated list is never handed to SQLite, including its journal.
            return {"vp_token": form["vp_token"], "list_commitment": sha(packed(signed_state(form)))}
        return form

    def offer(self):
        return super().offer(state_check=sha(packed(self.boundary)) if self.boundary else None)


def has_marker(data, marker):
    length = marker["length"]
    return any(hashlib.sha256(data[i:i + length]).hexdigest() == marker["sha256"]
               for i in range(len(data) - length + 1))


def attest(reader):
    folder = reader.folder
    allowed = {"reader-config.json", "reader.sqlite", "credential.key", "reader.key",
               "tls.key", "tls.pem", "lab-ca.cer", "markers.json"}
    require({p.name for p in folder.iterdir()} == allowed, "Unexpected verifier files or sidecars")
    with sqlite3.connect((folder/"reader.sqlite").resolve().as_uri()+"?mode=ro", uri=True) as audit:
        require(audit.execute("PRAGMA integrity_check").fetchone() == ("ok",), "Invalid database")
        logs = audit.execute("SELECT step,offer,received,row FROM accepted").fetchall()
        require(len(logs) == 1 and logs[0][0] == 0, "Expected only the first receipt")
        require(audit.execute("SELECT count(*) FROM pending").fetchone() == (0,), "Offer already pending")
        denied = audit.execute("SELECT registry,idx FROM denials").fetchall()
        require(denied == [(REGISTRY, INDEX["target"])], "Expected only the target denial")
        require(audit.execute("SELECT json_extract(received,'$.state') FROM accepted").fetchall()
                == [(None,)], "Newer signed list is retrievable from the receipt")
    packet, kept, row = map(json.loads, logs[0][1:])
    require(set(kept) == {"vp_token", "list_commitment"}, "Unexpected first receipt fields")
    offer = json.loads(raw(packet["body"]))
    reader.reader_public.verify(raw(packet["signature"]), raw(packet["body"]))
    newer = reader.cfg["roots"][1]
    require(offer["roots"] == reader.cfg["roots"] and offer["run"] == reader.cfg["run"]
            and offer["step"] == 0 and offer["role"] == "target", "First offer does not match setup")
    binding, ident = reader.verify_holder(kept, packet, offer, newer, datetime.fromisoformat(row["received"]).timestamp())
    require(ident == denied[0] and binding["nonce"] == row["nonce"] and row["epoch"] == 1
            and (row["status"],row["stateless"],row["memory"]) == ("REVOKED","DENY","DENY"),
            "First receipt does not authenticate the remembered assignment")
    markers = json.loads((folder/"markers.json").read_text())
    # Check the physical database pages as well as logical fields and other reader files.
    hits = {label: [] for label in markers}
    for path in sorted(folder.iterdir()):
        data = path.read_bytes()
        for label, marker in markers.items():
            if has_marker(data, marker):
                hits[label].append(path.name)
    require(not any(hits.values()), "Newer list or audit capsule in reader files")
    report = dict(run=reader.cfg["run"], observed_ns=time.time_ns(), receipts=1, pending=0,
                  target_denied=True, control_denied=False, assignment=list(ident), newer_root=newer,
                  first_receipt_sha256=sha(packed([packet, kept, row])), state_field_present=False,
                  receipt_fields=sorted(kept), files=sorted(allowed), marker_hits=hits,
                  marker_controls=markers, sqlite_sha256=sha((folder/"reader.sqlite").read_bytes()))
    return envelope(reader.reader, packed(report))


def supervise(folder, interface):
    cfg = json.loads((folder/"reader-config.json").read_text())
    require(not (folder/"holder.json").exists(), "Remove the run-specific provisioning copy first")
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        origin = urlsplit(cfg["origin"])
        if interface:
            # Darwin IP_BOUND_IF restricts receipt to the verified Wi-Fi interface.
            index = socket.if_nametoindex(interface)
            option = getattr(socket, "IP_BOUND_IF", 25)
            listener.setsockopt(socket.IPPROTO_IP, option, index)
            require(listener.getsockopt(socket.IPPROTO_IP, option) == index, "Wi-Fi socket binding failed")
        else:
            require(origin.hostname == "127.0.0.1", "USB run needs loopback")
        listener.bind((origin.hostname, origin.port))
        listener.listen(8)
        for stop in (1, 3):
            subprocess.run([sys.executable, __file__, "worker", str(folder),
                            str(stop), str(listener.fileno()), *(["--wifi",interface] if interface else [])], pass_fds=(listener.fileno(),), check=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=["supervise","worker"])
    cli.add_argument("folder",type=Path)
    cli.add_argument("stop",type=int,nargs="?")
    cli.add_argument("fd",type=int,nargs="?")
    cli.add_argument("--wifi",metavar="INTERFACE")
    args = cli.parse_args()
    os.umask(0o077)
    if args.action == "supervise":
        supervise(args.folder, args.wifi)
    else:
        reader = MinimalReader(args.folder)
        if args.stop == 3:
            reader.boundary = attest(reader)
            with (args.folder/"pre-second.json").open("x") as f:
                json.dump(reader.boundary, f)
            print("Verified first denial and absence of the newer list before issuing offer two.", flush=True)
        serve(reader, urlsplit(reader.cfg["origin"]).hostname, args.stop, args.fd, timed_wifi=bool(args.wifi))
