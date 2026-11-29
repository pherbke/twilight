"""Provision the installed development wallet over USB, launch the run and check its receipts."""
import argparse
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

BUNDLE = "org.twilightlab.wallet"


def device_command(device, *args, capture=False):
    return subprocess.run(
        ["xcrun", "devicectl", "device", *args[:2], "--device", device,
         "--timeout", "20", *args[2:]], check=not capture, capture_output=capture, text=True
    )


def run(device, folder, timeout):
    setup = json.loads((folder / "holder.json").read_text())
    container = ["--domain-type", "appDataContainer", "--domain-identifier", BUNDLE]
    device_command(device, "copy", "to", *container, "--source", str(folder / "holder.json"),
                   "--destination", "Documents/twilight-holder.json")
    with tempfile.TemporaryDirectory() as stage:
        marker = Path(stage) / "twilight-progress.txt"
        marker.write_text(setup["run"] + " Waiting for holder startup")
        device_command(device, "copy", "to", *container, "--source", str(marker),
                       "--destination", "Documents/twilight-progress.txt")
    device_command(device, "process", "launch", "--terminate-existing", BUNDLE,
                   "--", "--twilight-usb-run", setup["run"])
    deadline = time.monotonic() + timeout
    state = None
    with tempfile.TemporaryDirectory() as tmp, sqlite3.connect(
        (folder / "reader.sqlite").resolve().as_uri() + "?mode=ro", uri=True
    ) as db:
        while time.monotonic() < deadline:
            count = db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0]
            if count == 3:
                subprocess.run([sys.executable, str(Path(__file__).with_name("reader.py")),
                                "report", str(folder)], check=True)
                return
            progress = Path(tmp) / "progress.txt"
            r = device_command(device, "copy", "from", *container, "--source",
                               "Documents/twilight-progress.txt", "--destination", str(progress), capture=True)
            if r.returncode == 0:
                note = progress.read_text().strip()
                if note.startswith(setup["run"] + " "):
                    if note != state:
                        print(note[len(setup["run"]) + 1:], flush=True)
                        state = note
                    if " failed: " in note:
                        raise SystemExit(f"Holder stopped; {count}/3 signed responses on the Mac.")
            time.sleep(2)
    raise SystemExit("Timed out waiting for three verified receipts.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    run(args.device, args.folder.resolve(), args.timeout)
