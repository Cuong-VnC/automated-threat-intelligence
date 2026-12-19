"""Independent replay of the public lookup results. No provider requests."""

import csv
import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from statistics import median

from dotenv import load_dotenv
from online30 import OUT, ROOT, corpus, parse, plan, pv, save

from src.metrics import metrics

DEST = ROOT / "reports/online30"


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def points(sample, kind):
    if "m" in sample:
        n = sample["m"]
        value = (
            20 * (n >= 1)
            + 25 * (n >= 3)
            + 15 * (n >= 10)
            + 10 * (n == 0 and sample["s"] > 0)
        )
    elif "abuse" in sample:
        n = sample["abuse"]
        value = 10 * (n >= 1) + 20 * (n >= 25) + 20 * (n >= 75)
    else:
        if sample["status"] == "no_result" or not sample.get("times"):
            return None, None
        value = 20 if kind in ("sha256", "md5") else 55
    date = sample.get("ts") if "ts" in sample else sample["times"][0]
    if type(date) is int:
        date = datetime.fromtimestamp(date, UTC)
    elif date:
        date = datetime.fromisoformat(date.replace(" UTC", "+00:00"))
    return value, date


def reference(ioc, idx, raw, when):
    contributions = []
    direct = 0
    old = False
    for r in ioc["providers"]:
        if r["status"] == "not_applicable":
            continue
        assert r["status"] in ("matched", "no_match")
        name = r["provider"]
        if r.get("http") == 404:
            assert name == pv.VT and r["status"] == "no_match"
            continue
        q = raw[idx, name]
        value, date = points(q, ioc["kind"])
        if value is None:
            assert r["status"] == "no_match"
            continue
        assert value == r["points"] and r["status"] == "matched"
        if date and (when - date) > timedelta(days=30):
            old = True
            continue
        contributions.append(value)
        if value and not (name == pv.TF and ioc["kind"] in ("md5", "sha256")):
            direct += 1
    expected = min(100, sum(contributions)) if contributions else None
    level = None
    if expected is not None:
        if expected >= 25:
            level = "medium"
        if expected >= 50:
            level = "high"
        if expected >= 75 and direct >= 2:
            level = "critical"
    return expected, level, old


def refs(doc):
    return [
        (r["provider"], r["evidence_ref"], r["fetched"], r["expires"], r["status"])
        for a in doc["alerts"]
        for r in a["iocs"][0]["providers"]
        if r["status"] != "not_applicable"
    ]


def audit(first):
    load_dotenv(ROOT / ".env")
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    source = sqlite3.connect(
        (ROOT / "local/soc.sqlite").as_uri() + "?mode=ro", uri=True
    )
    source.backup(db)
    source.close()
    series = sorted(OUT.glob("*.meta.json"), key=lambda p: p.stat().st_mtime_ns)
    pos = next(i for i, p in enumerate(series) if p.name.startswith(first))
    runs = [read(p) for p in series[pos : pos + 4]]
    cold = runs[0]
    assert len(runs) == 4 and cold["hits"] == 0 and cold["status"] == "complete"
    docs = [read(OUT / (m["rid"] + ".json")) for m in runs]
    doc = docs[0]
    assert doc["count"] == 30 and doc["mode"] == "live"
    anchor = refs(doc)
    assert len(set(anchor)) == 60
    for m, d in zip(runs[1:], docs[1:]):
        assert m["hits"] == 60 and not m["calls"] and refs(d) == anchor
        assert [(a["assessment"], a["suggested_priority"]) for a in d["alerts"]] == [
            (a["assessment"], a["suggested_priority"]) for a in doc["alerts"]
        ]
    for _, _, f, e, status in anchor:
        ttl = (datetime.fromisoformat(e) - datetime.fromisoformat(f)).total_seconds()
        assert any(
            abs(ttl - s) < 0.1
            for s in ([3600] if status == "no_match" else [21600, 86400])
        )
    raw = {(q["n"], q["provider"]): q for q in cold["samples"]}
    when = datetime.fromisoformat(doc["generated_at"])
    rows = []
    for i, a in enumerate(doc["alerts"], 1):
        x = a["iocs"][0]
        score, level, old = reference(x, i, raw, when)
        assert (
            a["alert_id"] == f"M-{i:03}"
            and score == a["assessment"]["score"] == x["assessment"]["score"]
            and level == a["suggested_priority"]
        ), i
        scores = {r["provider"]: r.get("signal", r["status"]) for r in x["providers"]}
        rows.append(
            dict(
                id=a["alert_id"],
                kind=x["kind"],
                ioc=x["display"],
                group="Bitdefender" if i > 18 else "Đối chiếu",
                score=a["assessment"]["score"],
                reference=score,
                priority=level,
                stale=old,
                **scores,
            )
        )
    inp = parse(corpus(), True)

    def misses():
        return {
            (r["provider"], r["value"])
            for r in plan(db, inp, "live")["items"]
            if not r["cache"] and not r["reason"]
        }

    assert not misses()
    targets = [anchor[i][1] for i in (0, 1, 13)]
    db.executemany(
        "update observations set expires='2000-01-01' where id=?",
        [(k,) for k in targets],
    )
    expired = misses()
    assert expired == {(pv.VT, "1.1.1.1"), (pv.AB, "1.1.1.1"), (pv.TF, "python.org")}
    rates = [metrics(db, m["rid"]) for m in runs]
    db.close()
    hi = lambda r: r["priority"] in ("high", "critical")
    summary = {
        "flagged": sum(map(hi, rows[18:])),
        "controls": sum(map(hi, rows[:18])),
        "unknown": sum(r["score"] is None for r in rows),
        "low_controls": sum(bool(r["score"]) and not hi(r) for r in rows[:18]),
        "warm_ms": 1000 * median(m["elapsed"] for m in runs[1:]),
        "expired": len(expired),
        "elapsed": cold["elapsed"],
        "wait": cold["slept"],
        "network": sum(x["elapsed_ms"] for x in cold["attempts"]) / 1000,
    }
    print(summary, rates[0])
    DEST.mkdir(parents=True, exist_ok=True)
    save(
        DEST / "audit.json",
        {"summary": summary, "runs": runs, "metrics": rates, "rows": rows},
    )
    save(DEST / "enriched.json", doc)
    with (DEST / "scores.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    audit(sys.argv[1])
