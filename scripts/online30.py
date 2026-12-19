"""Repeat only the pinned public corpus. No target visits, submissions or raw responses."""

import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import providers as pv
from src.engine import allrows, begin, connect, plan, step
from src.export import export_csv, export_json, report
from src.inputs import ROOT, SAMPLES, digest, parse, unique, utc

PIN = "a35c1feead69cdbae3595c9675f64c03d8e44d07f2e7fd5f967699c707da8176"
OUT = ROOT / "local" / "online30"


def corpus():
    raw = (SAMPLES / "online30.txt").read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != PIN:
        raise ValueError("Public data changed")
    return raw


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf8")


def run(db, allow_network):
    start = time.perf_counter()
    doc = parse(corpus(), True)
    p = plan(db, doc, "live")
    eligible = [x for x in p["items"] if not x["reason"]]
    if len(unique(doc)) != 30 or Counter(x["provider"] for x in eligible) != {
        pv.VT: 30,
        pv.AB: 6,
        pv.TF: 24,
    }:
        raise ValueError("Unexpected plan")
    hits = sum(bool(x["cache"]) for x in eligible)
    if not allow_network and hits != 60:
        raise ValueError("Cache incomplete")
    rid = begin(db, doc, "live", approval=digest(p))
    print(utc(), rid, "cached", hits, flush=True)
    samples = []
    original = pv.decode

    def capture(s, k, v, data):
        entry = {"provider": s, "n": list(unique(doc)).index((k, v)) + 1}
        samples.append(entry)
        if s == pv.VT:
            a = data["data"]["attributes"]
            stats = a["last_analysis_stats"]
            entry.update(
                m=stats.get("malicious"),
                s=stats.get("suspicious"),
                ts=a.get("last_analysis_date"),
            )
        elif s == pv.AB:
            a = data["data"]
            entry.update(
                abuse=a.get("abuseConfidenceScore"), ts=a.get("lastReportedAt")
            )
        elif s == pv.TF:
            rows = data.get("data")
            entry.update(
                status=data.get("query_status"),
                count=len(rows) if isinstance(rows, list) else 0,
            )
            if isinstance(rows, list):
                entry["times"] = [
                    r.get("last_seen") or r.get("first_seen")
                    for r in rows
                    if r.get("ioc")
                    and (
                        k in ("md5", "sha256")
                        or (r.get("ioc") == v and r.get("ioc_type") == k)
                    )
                ]
        return original(s, k, v, data)

    slept = 0
    count = 0
    with patch.object(pv, "decode", capture):
        while True:
            action = step(db, rid, pace=True)
            if not action:
                break
            if isinstance(action, float):
                t = time.perf_counter()
                time.sleep(min(action + 0.25, 2.0))
                slept += time.perf_counter() - t
            else:
                count += 1
                if count % 10 == 0:
                    print(utc(), "processed", count, flush=True)
    result = report(db, rid)
    as_json = export_json(result)
    as_csv = export_csv(result)
    elapsed = time.perf_counter() - start
    attempts = [
        dict(r)
        for r in allrows(
            db,
            """SELECT c.provider,c.indicator_id,a.started,a.finished,a.http,a.outcome,a.elapsed_ms FROM attempts a JOIN checks c ON c.id=a.check_id WHERE c.run_id=? ORDER BY a.id""",
            rid,
        )
    ]
    summary = {
        "rid": rid,
        "hits": hits,
        "elapsed": elapsed,
        "slept": slept,
        "status": result["run_status"],
        "calls": len(attempts),
    }
    print(summary, Counter(x["outcome"] for x in attempts), flush=True)
    (OUT / (rid + ".json")).write_bytes(as_json)
    (OUT / (rid + ".csv")).write_bytes(as_csv)
    save(
        OUT / (rid + ".meta.json"), dict(**summary, samples=samples, attempts=attempts)
    )
    return summary


if __name__ == "__main__":
    load_dotenv(ROOT / ".env")
    if not all(os.getenv(key) for key in pv.KEYS.values()):
        raise SystemExit("Missing local configuration")
    db = connect()
    OUT.mkdir(exist_ok=True)
    cold = run(db, sys.argv[1:] == ["--online"])
    if cold["status"] == "complete":
        for _ in range(3):
            run(db, False)
