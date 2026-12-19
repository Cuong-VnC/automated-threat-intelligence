"""Run the frozen corpus with API fallback. Only data from the public reference collection."""

import hashlib
import json
import os
import sys
import time
from collections import Counter

from dotenv import load_dotenv
from eval300 import (
    DEST,
    PIN,
    RAW,
    ROOT,
    digest,
    engine,
    feeds,
    parse,
    report,
    unique,
    utc,
)

from src.providers import AB, KEYS, TF, VT


def main():
    retry = sys.argv[1:] == ["--retry"]
    if not retry and sys.argv[1:] != ["--online"]:
        raise SystemExit("Specify --online for the pinned public corpus")
    load_dotenv(ROOT / ".env")
    if not all(os.getenv(k) for k in KEYS.values()):
        raise ValueError("Missing configuration")
    data = (RAW / "frozen.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN:
        raise ValueError("Unexpected corpus")
    refs = json.loads(data)
    expected = json.loads((DEST / "results.json").read_text(encoding="utf8"))
    if feeds.current()[2] != expected["version"]:
        raise ValueError("Index changed")
    out = ROOT / "local" / "hybrid12"
    out.mkdir(exist_ok=True)
    db = engine.connect()
    # Public IOC only. Quota for TF is limited, so use it for the complete domain stratum.
    for kind in ["ipv4", "domain", "md5", "sha256", "url"]:
        opts = [feeds.LOCAL, VT] + (
            [AB] if kind == "ipv4" else [TF] if kind == "domain" else []
        )
        values = [r["value"] for r in refs if r["kind"] == kind]
        doc = parse("\n".join(values).encode(), True)
        if len(unique(doc)) != 60 or any(k != kind for k, v in unique(doc)):
            raise ValueError("Unexpected type")
        plan = engine.plan(db, doc, "live", opts)
        if any(
            x["profile"] != expected["version"]
            for x in plan["items"]
            if x["provider"] == feeds.LOCAL
        ):
            raise ValueError("Index changed")
        path = out / (kind + ".json")
        if retry:
            if not path.is_file():
                raise ValueError("Missing original batch")
            first = json.loads(path.read_text(encoding="utf8"))
            if first["run_status"] == "complete":
                continue
            missing = {
                (ref, r["provider"])
                for ref, a in zip(values, first["alerts"], strict=True)
                for r in a["iocs"][0]["providers"]
                if r.get("error")
                in ("timeout", "network", "server", "rate_limit", "invalid_response")
            }
            outbound = {
                (x["value"], x["provider"])
                for x in plan["items"]
                if x["provider"] != feeds.LOCAL and not x["reason"] and not x["cache"]
            }
            if not outbound or not outbound <= missing:
                raise ValueError("Plan includes unexpected cache misses")
            path = out / (kind + ".retry.json")
        if path.exists():
            continue
        rid = engine.begin(db, doc, mode="live", providers=opts, approval=digest(plan))
        print(
            utc(),
            kind,
            rid,
            Counter(
                x["provider"]
                for x in plan["items"]
                if not x["reason"] and not x["cache"]
            ),
            flush=True,
        )
        processed = 0
        while True:
            action = engine.step(db, rid, pace=True)
            if not action:
                break
            if isinstance(action, float):
                time.sleep(min(3, action + 0.45))
            else:
                processed += 1
                if processed % 20 == 0:
                    print(utc(), kind, processed, flush=True)
        doc = report(db, rid)
        path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf8")
        print(
            kind,
            doc["run_status"],
            Counter(
                r.get("error", r["status"])
                for a in doc["alerts"]
                for r in a["iocs"][0]["providers"]
            ),
            flush=True,
        )
    db.close()


if __name__ == "__main__":
    main()
