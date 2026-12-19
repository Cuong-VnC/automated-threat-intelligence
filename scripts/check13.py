"""End-to-end check of the same public indicators used in the 1.1 and 1.2 evaluations."""

import json
import sys
import time
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import engine, feeds
from src import providers as pv
from src.export import export_json, report
from src.inputs import ROOT, digest, parse, unique

SAMPLE = """python.org
7c245595bc97373754cc5b453b3fed2b
1.1.1.1
https://www.ietf.org/
41a995491ef98e4b8a794cde3ad3cdaa269df16e7b7bfa1bdc898a2239db6465
4ed9b13ac7a4b0d937dbd3fbfa62c604
61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1"""


def run():
    load_dotenv(ROOT / ".env")
    doc = parse(SAMPLE.encode(), True)
    opts = [feeds.LOCAL, pv.VT, pv.AB, pv.TF]
    db = engine.connect()
    plan = engine.plan(db, doc, "live", opts)
    outbound = Counter(
        r["provider"]
        for r in plan["items"]
        if not r["cache"] and not r["reason"] and r["provider"] != feeds.LOCAL
    )
    if len(unique(doc)) != 7 or (outbound and sys.argv[1:] != ["--online"]):
        raise ValueError("Use --online for the public set")
    print(outbound, flush=True)
    verified = []
    original = pv.decode

    def check(s, k, v, payload):
        result = original(s, k, v, payload)
        if s == pv.VT and result["status"] == "matched":
            a = payload["data"]["attributes"]
            flags = [
                x
                for x in a.get("last_analysis_results", {}).values()
                if x.get("category") in ("malicious", "suspicious")
            ]
            d = result["details"]
            seen = d.get("detections", [])
            verified.append(
                {
                    "item": SAMPLE.splitlines().index(v) + 1,
                    "raw_flags": len(flags),
                    "stored": len(seen),
                    "engines": sorted(x["engine_name"] for x in flags)
                    == sorted(x["engine"] for x in seen),
                    "file_type": d.get("file_type") == a.get("type_description")
                    if a.get("type_description")
                    else None,
                    "threat": d.get("threat_label")
                    == a.get("popular_threat_classification", {}).get(
                        "suggested_threat_label"
                    ),
                }
            )
        return result

    rid = engine.begin(db, doc, "live", opts, digest(plan))
    print(rid, flush=True)
    with patch.object(pv, "decode", check):
        while True:
            action = engine.step(db, rid, pace=True)
            if not action:
                break
            if isinstance(action, float):
                time.sleep(min(action + 0.45, 3))
    data = report(db, rid)
    assert (
        data == json.loads(export_json(data))
        or data["alerts"] == json.loads(export_json(data))["alerts"]
    )
    checks = [
        p
        for a in data["alerts"]
        for p in a["iocs"][0]["providers"]
        if p["status"] != "not_applicable"
    ]
    calls = db.execute(
        "SELECT count(*) FROM attempts a join checks c on c.id=a.check_id where c.run_id=?",
        (rid,),
    ).fetchone()[0]
    next_plan = engine.plan(db, doc, "live", opts)
    hits = sum(bool(r["cache"]) for r in next_plan["items"])
    row = data["alerts"][1]
    d = next(p for p in row["iocs"][0]["providers"] if p["provider"] == pv.VT)[
        "details"
    ]
    summary = {
        "id": rid,
        "run_status": data["run_status"],
        "calls": calls,
        "hits": hits,
        "verified": verified,
        "status": Counter(p.get("error", p["status"]) for p in checks),
        "example": {
            "score": row["assessment"]["score"],
            "detections": len(d.get("detections", [])),
            "stats": d["stats"],
            "label": d.get("threat_label"),
            "type": d.get("file_type"),
        },
    }
    print(summary, flush=True)
    (ROOT / "local" / "check13.json").write_text(
        json.dumps(summary, indent=2), encoding="utf8"
    )
    assert all(
        c["raw_flags"] == c["stored"]
        and c["engines"]
        and c["threat"]
        and c["file_type"] is not False
        for c in verified
    )
    assert data["run_status"] == "complete" and hits == len(
        [p for p in checks if p["provider"] != feeds.LOCAL]
    )
    assert d.get("detections") and d.get("file_type")
    with patch.object(pv, "lookup", side_effect=AssertionError("Unexpected call")):
        warm = engine.execute(
            db, doc, mode="live", providers=opts, approval=digest(next_plan)
        )
    again = report(db, warm)
    for x, y in zip(data["alerts"], again["alerts"], strict=True):
        assert x["assessment"] == y["assessment"]
        for p, q in zip(
            x["iocs"][0]["providers"], y["iocs"][0]["providers"], strict=True
        ):
            assert p.get("details") == q.get("details")
            if p["provider"] != feeds.LOCAL and p["status"] != "not_applicable":
                assert q["cache"] and q["evidence_ref"] == p["evidence_ref"]
    db.close()
    print("Cache replay passed", warm)


if __name__ == "__main__":
    run()
