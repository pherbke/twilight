"""Measure three distinct receipt paths in twenty fresh matched WLAN sequences on one iPhone."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import subprocess
import sys
from urllib.parse import urlsplit

from evidence import check, export_rows
from reader import Reader, require

HERE = Path(__file__).resolve().parent
STEPS = ["revoked target", "older target", "older valid control"]


def summarize(series):
    require(len(series)==20,"Expected twenty completed sequences")
    unique_runs, keys, nonces = set(), set(), set()
    samples = [[] for _ in STEPS]
    for trial in series:
        transcript = trial["transcript"]
        require(urlsplit(transcript["origin"]).hostname != "127.0.0.1" and "pre_second_check" in transcript,
                "Expected WLAN and the pre-second state check")
        require(transcript["run"] not in unique_runs, "Run reused")
        unique_runs.add(transcript["run"])
        for enrolled in transcript["enrollment"].values():
            public = json.dumps(enrolled["key"], sort_keys=True)
            require(public not in keys, "Holder key reused")
            keys.add(public)
        rows = check(transcript)
        require(len(trial["times"])==3, "Missing timing")
        previous = 0
        for step,(r,t) in enumerate(zip(rows,trial["times"])):
            require(t["step"]==step and t["nonce"]==r["nonce"] and t["peer_matched"] and
                    t["nonce"] not in nonces and previous < t["start_ns"] < t["finish_ns"],
                    "Bad timing boundary, duplicated nonce or mispaired receipt")
            nonces.add(t["nonce"])
            previous = t["finish_ns"]
            samples[step].append((t["finish_ns"]-t["start_ns"])/1_000_000)
    result = {}
    for label, xs in zip(STEPS,samples):
        q1, _, q3 = statistics.quantiles(xs,n=4,method="inclusive")
        result[label] = dict(n=len(xs), median_ms=statistics.median(xs), q1_ms=q1, q3_ms=q3)
    return result


def campaign(device, interface, root, output):
    root.mkdir(parents=True,exist_ok=True)
    require(not output.exists(),"Choose a new data file")
    for number in range(1,21):
        done = root/f"sequence-{number:02d}.json"
        if done.exists():
            continue
        previous = sorted(root.glob(f"sequence-{number:02d}-attempt-*.log"))
        prefix = root/f"sequence-{number:02d}-attempt-{len(previous)+1:02d}"
        with prefix.with_suffix(".log").open("x") as log:
            proc = subprocess.run([sys.executable,str(HERE/"run_minimal_usb.py"),"--device",device,
                                   "--wifi",interface,str(prefix),str(prefix.with_suffix(".json"))],
                                  stdout=log,stderr=subprocess.STDOUT,text=True)
        lines = prefix.with_suffix(".log").read_text().splitlines()
        if proc.returncode:
            print(f"Sequence {number} paused. "+"\n".join(lines[-10:]),flush=True)
            raise SystemExit(proc.returncode)
        timings = [json.loads(line) for line in lines if line.startswith('{"timing":')]
        require(len(timings)==3,"Expected three timings")
        record = dict(transcript=json.loads(prefix.with_suffix(".json").read_text()),times=timings)
        with done.open("x") as out:
            json.dump(record,out,separators=(",",":"))
        print(f"{number}/20 completed: three signed WLAN receipts and three timings.",flush=True)
    assemble(root, output)


def assemble(root, output):
    """Complete the public data from existing records, without launching the wallet."""
    for number in range(1,21):
        done = root/f"sequence-{number:02d}.json"
        if done.exists():
            continue
        logs = sorted(root.glob(f"sequence-{number:02d}-attempt-*.log"))
        require(len(logs)==1,"Inspect missing or retried sequences before recovery")
        prefix = logs[0].with_suffix("")
        record = export_rows(Reader(prefix),prefix)
        record["pre_second_check"] = json.loads((prefix/"pre-second.json").read_bytes())
        record["first_list_replay"] = "live-observation-only"
        check(record)
        timings = [json.loads(l) for l in logs[0].read_text().splitlines() if l.startswith('{"timing":')]
        require(len(timings)==3,"Incomplete recorded timing series")
        with done.open("x") as out:
            json.dump(dict(transcript=record,times=timings),out,separators=(",",":"))
    trials = [json.loads((root/f"sequence-{n:02d}.json").read_text()) for n in range(1,21)]
    results = summarize(trials)
    with output.open("x") as out:
        json.dump(dict(method="Mac monotonic clock, offer body write to verified and committed receipt",
                       transport="Darwin IP_BOUND_IF on Wi-Fi; matched non-loopback peer for offer and receipt",
                       completed_utc=datetime.now(timezone.utc).isoformat(),attempts=len(list(root.glob("*.log"))),
                       sequences=trials,results=results),out,separators=(",",":"))
    print(json.dumps(results,indent=2),flush=True)


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cmd=cli.add_subparsers(dest="action",required=True)
    run=cmd.add_parser("run")
    run.add_argument("--device",required=True)
    run.add_argument("--wifi",required=True)
    run.add_argument("folder",type=Path)
    run.add_argument("output",type=Path)
    rebuild=cmd.add_parser("assemble")
    rebuild.add_argument("folder",type=Path)
    rebuild.add_argument("output",type=Path)
    check_cmd=cmd.add_parser("check")
    check_cmd.add_argument("output",type=Path)
    check_cmd.add_argument("--tex",type=Path,help="Write the three median and quartile macros for the paper")
    args=cli.parse_args()
    if args.action=="run":
        campaign(args.device,args.wifi,args.folder.resolve(),args.output.resolve())
    elif args.action=="assemble":
        assemble(args.folder,args.output)
    else:
        data=json.loads(args.output.read_bytes())
        results=summarize(data["sequences"])
        require(results==data["results"],"Published summary differs from signed cases and measured times")
        if args.tex:
            with args.tex.open("w") as tex:
                for name, stat in zip(("Revoked","Older","Control"),results.values()):
                    numbers = f"{stat['median_ms']:.0f} ({stat['q1_ms']:.0f}--{stat['q3_ms']:.0f})"
                    print(r"\newcommand{\wifi"+name+"}{"+numbers+"}",file=tex)
        print(json.dumps(results,indent=2))
