"""Run the minimal-log condition on a paired iPhone and recover its audit copy only after receipt three."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from evidence import check, export
from minimal_log import has_marker, sha
from reader import b64, initialize, packed, raw, require
from run_usb import BUNDLE, device_command

HERE = Path(__file__).resolve().parent
CONTAINER = ["--domain-type", "appDataContainer", "--domain-identifier", BUNDLE]


def copy(device, direction, source, dest):
    result = device_command(device, "copy", direction, *CONTAINER, "--source", str(source),
                            "--destination", str(dest), capture=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "Device copy failed")


def provision(device, folder, origin):
    # A separate short-lived process handles plaintext, then exits before verification begins.
    initialize(folder, origin)
    setup = folder/"holder.json"
    cfg = json.loads(setup.read_bytes())
    newer = {k: cfg["checkpoints"][1][k] for k in ("body", "signature")}
    key = AESGCM.generate_key(256)
    iv = secrets.token_bytes(12)
    sealed = iv + AESGCM(key).encrypt(iv, packed(newer), cfg["run"].encode())
    markers = {}
    sources = {"body": raw(newer["body"]), "body_b64": newer["body"].encode(),
               "signature": raw(newer["signature"]), "signature_b64": newer["signature"].encode(),
               "sealed_audit_copy": sealed}
    for name, data in sources.items():
        start = len(data)//2 - 16
        marker = data[start:start+32]
        markers[name] = {"length": len(marker), "sha256": sha(marker)}
        require(has_marker(data,markers[name]), "Positive marker control failed")
    (folder/"markers.json").write_bytes(packed(markers))
    with tempfile.TemporaryDirectory() as tmp:
        capsule = Path(tmp)/"checkpoint.aes"
        capsule.write_bytes(sealed)
        copy(device,"to",capsule,"Documents/twilight-audit-"+cfg["run"]+".aes")
        copy(device,"to",setup,"Documents/twilight-holder.json")
    setup.unlink()
    # The parent keeps only the decryption key, never the ciphertext. Do not print to a terminal.
    return dict(run=cfg["run"], key=b64(key))


def run(device, folder, output, timeout, interface=None):
    require(not folder.exists() and not output.exists(), "Choose fresh local run and evidence paths")
    # A different running experiment retains its ports.
    import socket
    host = "127.0.0.1"
    if interface:
        ports = subprocess.check_output(["networksetup","-listallhardwareports"],text=True)
        require(f"Hardware Port: Wi-Fi\nDevice: {interface}\n" in ports,"Choose the Mac Wi-Fi interface")
        host = subprocess.check_output(["ipconfig","getifaddr",interface],text=True).strip()
    port = 18443 if interface else 18446
    for check_port in ((port,) if interface else (port,18448)):
        with socket.socket() as s:
            s.bind((host,check_port))
    proc = subprocess.run([sys.executable, __file__, "provision", device, str(folder),f"https://{host}:{port}"],
                          capture_output=True, text=True)
    if proc.returncode:
        raise RuntimeError(proc.stderr)
    seal = json.loads(proc.stdout)
    policy = "(version 1)(allow default)(deny network-outbound)"
    reader = subprocess.Popen(["/usr/bin/sandbox-exec","-p",policy,sys.executable,
                               str(HERE/"minimal_log.py"),"supervise",str(folder),
                               *(["--wifi",interface] if interface else [])],
                              start_new_session=True)
    relay = None
    try:
        if not interface:
            relay = subprocess.Popen([sys.executable, str(HERE/"usb_relay.py"),"--device",device])
        device_command(device,"process","launch","--terminate-existing",BUNDLE,
                       "--","--twilight-usb-run",seal["run"])
        deadline = time.monotonic() + timeout
        with tempfile.TemporaryDirectory() as tmp:
            previous = None
            while reader.poll() is None and time.monotonic() < deadline:
                require(relay is None or relay.poll() is None,"USB relay stopped")
                progress = Path(tmp)/"progress.txt"
                result = device_command(device,"copy","from",*CONTAINER,"--source",
                    "Documents/twilight-progress.txt","--destination",str(progress),capture=True)
                if result.returncode == 0:
                    note = progress.read_text().strip()
                    if note.startswith(seal["run"]+" ") and note != previous:
                        print(note[25:],flush=True)
                        if " failed: " in note:
                            with sqlite3.connect((folder/"reader.sqlite").resolve().as_uri()+"?mode=ro",uri=True) as db:
                                require(db.execute("SELECT COUNT(*) FROM accepted").fetchone() == (3,),
                                        "Holder stopped before the third committed receipt")
                        previous = note
                time.sleep(0.4)
            require(reader.poll() == 0,"Reader did not complete all three receipts")
            with sqlite3.connect((folder/"reader.sqlite").resolve().as_uri()+"?mode=ro",uri=True) as db:
                require(db.execute("SELECT count(*) FROM accepted").fetchone() == (3,), "Missing handset receipts")
            # The live verifier has exited. Only now bring the ciphertext back from the phone.
            recovery_ns = time.time_ns()
            capsule = Path(tmp)/"audit.aes"
            copy(device,"from","Documents/twilight-audit-"+seal["run"]+".aes",capsule)
            sealed = capsule.read_bytes()
            restored = json.loads(AESGCM(raw(seal["key"])).decrypt(sealed[:12],sealed[12:],seal["run"].encode()))
            evidence = public_transcript(folder, restored, recovery_ns)
            with output.open("xb") as f:
                f.write(packed(evidence)+b"\n")
    finally:
        for proc in (relay,reader):
            if proc is not None and proc.poll() is None:
                if proc is reader:
                    import signal
                    os.killpg(proc.pid,signal.SIGTERM)
                else:
                    proc.terminate()
                proc.wait()


def public_transcript(folder, restored, recovered_ns):
    # Reconstruct only a separate post-run audit database. Preserve the original verifier log.
    import shutil
    with tempfile.TemporaryDirectory() as tmp:
        replay = Path(tmp)
        for name in ("reader-config.json","reader.sqlite","credential.key","reader.key"):
            shutil.copyfile(folder/name,replay/name)
        with sqlite3.connect(replay/"reader.sqlite") as db:
            form = json.loads(db.execute("SELECT received FROM accepted WHERE step=0").fetchone()[0])
            require(form.pop("list_commitment") == sha(packed(restored)), "Recovered list differs from live receipt")
            form["state"] = b64(packed(restored))
            db.execute("UPDATE accepted SET received=? WHERE step=0",(json.dumps(form),))
        data = export(replay)
    data["pre_second_check"] = json.loads((folder/"pre-second.json").read_bytes())
    data["audit_recovery_ns"] = recovered_ns
    check(data)
    return data


if __name__ == "__main__":
    if len(sys.argv)>1 and sys.argv[1]=="provision":
        require(not sys.stdout.isatty(),"Provision only from the run controller")
        os.umask(0o077)
        print(json.dumps(provision(sys.argv[2],Path(sys.argv[3]),sys.argv[4])))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--device",required=True)
        parser.add_argument("--wifi",metavar="INTERFACE")
        parser.add_argument("--timeout",type=int,default=160)
        parser.add_argument("folder",type=Path)
        parser.add_argument("output",type=Path)
        args = parser.parse_args()
        os.umask(0o077)
        run(args.device,args.folder.resolve(),args.output.resolve(),args.timeout,args.wifi)
