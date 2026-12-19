"""Offline verification of each IOC, each request, the persisted fields and the rendered detail page."""

import csv
import json
import sys
from collections import Counter
from datetime import datetime, timedelta
from statistics import median

from online_v13 import (
    OUT,
    PIN,
    RAW,
    ROOT,
    audits,
    batches,
    digest,
    feeds,
    rechecks,
    report,
    unique,
    utc,
)
from screen300 import readonly

from src.eval12 import classify, measures
from src.history13 import benchmark_target
from src.inputs import KINDS, defang
from src.providers import AB, TF, VT

DEST = ROOT / "reports/v13"
META = {"provider", "cache", "evidence_ref", "check_id", "fetched", "expires", "http"}


def score_check(r, kind, when):
    if r["status"] != "matched":
        return None
    d = r["details"]
    if r["provider"] == VT:
        n = d["stats"]["malicious"]
        p = (
            20 * (n >= 1)
            + 25 * (n >= 3)
            + 15 * (n >= 10)
            + 10 * (n == 0 and d["stats"]["suspicious"] > 0)
        )
    elif r["provider"] == AB:
        n = d["abuse_score"]
        p = 10 * (n > 0) + 20 * (n >= 25) + 20 * (n >= 75)
        assert r["observed"] == d.get("last_report")
    else:
        indirect = kind in ("md5", "sha256")
        assert r["indirect"] == indirect
        p = 20 if indirect else 55
        assert r["observed"] == (d.get("last_seen") or d.get("first_seen"))
    assert r["points"] == p
    if r.get("observed") and when - datetime.fromisoformat(r["observed"]) > timedelta(
        days=30
    ):
        return None
    return p


def verify(partial=False):
    db = readonly()
    audit = audits()
    refs = json.loads((RAW / "frozen.json").read_text(encoding="utf8"))
    base = {
        feeds.fingerprint(r["kind"], r["value"]): {
            "id": f"D{i:03}",
            "label": r["label"],
            "source": r["source"],
            "kind": r["kind"],
        }
        for i, r in enumerate(refs, 1)
    }
    actual = {}
    runs = []
    calls = Counter()
    times = {k: [] for k in (VT, AB, TF)}
    http = Counter()
    older = []
    for name, doc in batches() + rechecks():
        path = OUT / (name + ".screens")
        if partial and not path.exists():
            continue
        screens = json.loads(path.read_text(encoding="utf8"))
        rid = (OUT / (name + ".id")).read_text().strip()
        saved = report(db, rid)
        assert saved["mode"] == "live" and saved["count"] == len(unique(doc)) == len(
            screens
        )
        created, finished = db.execute(
            "select created,finished from runs where id=?", (rid,)
        ).fetchone()
        runs.append(
            {
                "id": rid[:6],
                "kind": next(iter(unique(doc)))[0],
                "created": created,
                "finished": finished,
                "status": saved["run_status"],
                "size": saved["count"],
                "recheck": "-fix" in name,
            }
        )
        for (kind, value), a in zip(unique(doc), saved["alerts"], strict=True):
            ref = feeds.fingerprint(kind, value)
            x = a["iocs"][0]
            screen = screens[ref]
            assert x["display"] == defang(value) and x["kind"] == kind
            results = [r for r in x["providers"] if r["status"] != "not_applicable"]
            assert len(results) == 2 and {r["provider"] for r in results} == {
                VT,
                AB if kind == "ipv4" else TF,
            }
            points = []
            direct = 0
            diffs = list(screen["diff"])
            info = {}
            for r in results:
                s = r["provider"]
                state = r["status"]
                assert not r["cache"] and r["evidence_ref"]
                attempts = db.execute(
                    "select http,elapsed_ms from attempts where check_id=? order by sequence",
                    (r["check_id"],),
                ).fetchall()
                assert attempts and attempts[-1][0] == r.get("http")
                for code, ms in attempts:
                    calls[s] += 1
                    http[str(code)] += 1
                    if ms is not None:
                        times[s].append(ms)
                n = 0
                if state == "unavailable":
                    diffs.append(s + "-" + r["error"])
                elif r["http"] == 404:
                    assert s == VT and state == "no_match" and "details" not in r
                else:
                    assert r["http"] == 200
                    wire = audit[rid, ref, s]
                    assert (
                        digest({k: v for k, v in r.items() if k not in META})
                        == wire["hash"]
                    )
                    n = wire["n"]
                    diffs.extend(s + "-" + v for v in wire["diff"])
                p = score_check(r, kind, datetime.fromisoformat(finished))
                if p is not None:
                    points.append(p)
                    direct += int(p > 0 and not r.get("indirect"))
                info[s] = {
                    "status": state,
                    "http": r.get("http"),
                    "checks": n,
                    "points": p,
                    "stale": state == "matched" and p is None,
                }
            expected = min(100, sum(points)) if points else None
            assert expected == a["assessment"]["score"] == x["assessment"]["score"]
            level = (
                "critical"
                if (expected or 0) >= 75 and direct >= 2
                else "high"
                if (expected or 0) >= 50
                else "medium"
                if (expected or 0) >= 25
                else None
            )
            assert level == a["suggested_priority"]
            fields = next(r for r in results if r["provider"] == VT).get("details", {})
            assert screen["flags"] == len(fields.get("detections", []))
            if ref in actual:
                assert "-fix" in name and actual[ref]["diff"]
                older.append({k: actual[ref][k] for k in ("id", "batch", "diff")})
            row = dict(
                base[ref],
                batch=rid[:6],
                fingerprint=ref,
                score=expected,
                priority=level,
                result=classify(base[ref]["label"], expected),
                providers=info,
                ui=screen["tests"],
                flags=screen["flags"],
                file_type=bool(fields.get("file_type")),
                threat_label=bool(fields.get("threat_label")),
                diff=diffs,
            )
            assert benchmark_target(db, runs, row) == (rid, a["score_id"])
            actual[ref] = row
    db.close()
    rows = sorted(actual.values(), key=lambda r: r["id"])
    providers = {}
    for s in (VT, AB, TF):
        parts = [r["providers"][s] for r in rows if s in r["providers"]]
        providers[s] = {
            "total": len(parts),
            "attempts": calls[s],
            "reports": sum(p["status"] == "matched" for p in parts),
            "no_match": sum(p["status"] == "no_match" for p in parts),
            "errors": sum(p["status"] == "unavailable" for p in parts),
            "stale": sum(p["stale"] for p in parts),
            "checks": sum(p["checks"] for p in parts),
            "median_ms": median(times[s]) if times[s] else None,
        }
    stats = measures(rows)
    summary = {
        "checked": len(rows),
        "bad": sum(bool(r["diff"]) for r in rows),
        "ui": sum(r["ui"] for r in rows),
        "flags": sum(r["flags"] for r in rows),
        "files": sum(r["file_type"] for r in rows),
        "labels": sum(r["threat_label"] for r in rows),
    }
    print("Summary", summary, stats)
    print("Providers", providers)
    print(
        "Mismatches",
        Counter(e for r in rows for e in r["diff"]),
        "Rechecked",
        len(older),
    )
    if not partial:
        assert len(actual) == len(base) == 300 and set(actual) == set(base)
        assert not summary["bad"] and all(
            p["reports"] + p["no_match"] == p["total"] for p in providers.values()
        )
        assert [providers[s]["total"] for s in (VT, AB, TF)] == [300, 60, 240]
    data = {
        "corpus": PIN,
        "created": utc(),
        "stats": stats,
        "summary": summary,
        "threshold": 50,
        "providers": providers,
        "calls": sum(calls.values()),
        "http": http,
        "batches": runs,
        "by_kind": {k: measures([r for r in rows if r["kind"] == k]) for k in KINDS},
        "rechecks": older,
        "rows": rows,
    }
    if partial:
        (OUT / "progress.json").write_text(
            json.dumps(data, ensure_ascii=False), encoding="utf8"
        )
        if "--snapshot" not in sys.argv:
            return
        assert len(actual) == 150 and summary["bad"] == 0
        assert [providers[s]["total"] for s in (VT, AB, TF)] == [150, 30, 120]
        assert all(
            v["n"] == 30 and v["TP"] + v["FN"] == 15 for v in data["by_kind"].values()
        )
    name = "online150" if partial else "online300"
    with (DEST / (name + ".csv")).open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        keys = [
            "id",
            "kind",
            "label",
            "source",
            "score",
            "priority",
            "result",
            "flags",
            "ui",
            "batch",
            "fingerprint",
        ]
        w.writerow(
            keys
            + [
                s + "_" + k
                for s in (VT, AB, TF)
                for k in ("status", "http", "points", "stale", "checks")
            ]
        )
        for r in rows:
            w.writerow(
                [r[k] for k in keys]
                + [
                    r["providers"].get(s, {}).get(k, "")
                    for s in (VT, AB, TF)
                    for k in ("status", "http", "points", "stale", "checks")
                ]
            )
    tmp = DEST / (name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf8")
    tmp.replace(DEST / (name + ".json"))


if __name__ == "__main__":
    verify("--partial" in sys.argv)
