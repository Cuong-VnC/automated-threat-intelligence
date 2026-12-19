"""Verify the frozen inputs, observation lineage and score arithmetic. Does not call APIs."""

import csv
import hashlib
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from eval300 import DEST, KINDS, PIN, RAW, ROOT, feeds, utc

from src.eval12 import classify, measures
from src.inputs import defang
from src.providers import AB, TF, VT


def check_signal(r, kind, when):
    if r["status"] != "matched":
        assert r["status"] in ("not_applicable", "no_match", "unavailable")
        return None
    s = r["provider"]
    if s == feeds.LOCAL:
        p = {"domain": 50, "url": 55, "ipv4": 55, "md5": 60, "sha256": 60}[kind]
    elif s == VT:
        n, susp = map(int, re.findall(r"\d+", r["signal"]))
        p = 20 * (n >= 1) + 25 * (n >= 3) + 15 * (n >= 10) + 10 * (n == 0 and susp > 0)
    elif s == AB:
        n = int(re.search(r"\d+", r["signal"])[0])
        p = 10 * (n > 0) + 20 * (n >= 25) + 20 * (n >= 75)
    else:
        assert s == TF and kind == "domain"
        p = 55
    assert p == r["points"]
    if r.get("observed") and when - datetime.fromisoformat(r["observed"]) > timedelta(
        days=30
    ):
        return None
    return p


def review(preview=False):
    local = json.loads((DEST / "results.json").read_text(encoding="utf8"))
    raw = (RAW / "frozen.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN == local["corpus"]
    refs = json.loads(raw)
    base = {r["fingerprint"]: r for r in local["rows"]}
    db = sqlite3.connect((ROOT / "local/soc.sqlite").as_uri() + "?mode=ro", uri=True)
    rows = []
    summary = defaultdict(Counter)
    calls = Counter()
    start = []
    end = []
    batches = []
    retried = []
    for kind in KINDS:
        path = ROOT / "local/hybrid12" / (kind + ".json")
        if not path.exists() and preview:
            continue
        doc = json.loads(path.read_text(encoding="utf8"))
        rid = doc["enrichment_run_id"]
        created, finished = db.execute(
            "SELECT created,finished FROM runs WHERE id=?", (rid,)
        ).fetchone()
        start.append(created)
        end.append(finished)
        batches.append(
            {
                "id": rid[:6],
                "kind": kind,
                "status": doc["run_status"],
                "created": created,
                "finished": finished,
            }
        )
        calls.update(
            dict(
                db.execute(
                    "SELECT c.provider,count(*) FROM checks c JOIN attempts a ON a.check_id=c.id WHERE run_id=? GROUP BY c.provider",
                    (rid,),
                )
            )
        )
        retry = path.with_suffix(".retry.json")
        if retry.exists():
            revised = json.loads(retry.read_text(encoding="utf8"))
            second = revised["enrichment_run_id"]
            for orig, again in zip(doc["alerts"], revised["alerts"], strict=True):
                for r, t in zip(
                    orig["iocs"][0]["providers"],
                    again["iocs"][0]["providers"],
                    strict=True,
                ):
                    if r["provider"] == feeds.LOCAL or r["status"] == "not_applicable":
                        continue
                    if r["status"] == "unavailable":
                        retried.append(
                            {
                                "kind": kind,
                                "provider": r["provider"],
                                "cause": r.get("error"),
                                "status": t["status"],
                            }
                        )
                    else:
                        assert t["cache"] and t["evidence_ref"] == r["evidence_ref"]
            calls.update(
                dict(
                    db.execute(
                        "SELECT c.provider,count(*) FROM checks c JOIN attempts a ON a.check_id=c.id WHERE run_id=? GROUP BY c.provider",
                        (second,),
                    )
                )
            )
            finished = db.execute(
                "SELECT finished FROM runs WHERE id=?", (second,)
            ).fetchone()[0]
            end.append(finished)
            batches[-1].update(
                retry_id=second[:6],
                retry_status=revised["run_status"],
                retry_finished=finished,
            )
            doc = revised
        assert doc["mode"] == "live" and doc["count"] == 60
        for a, ref in zip(
            doc["alerts"], [r for r in refs if r["kind"] == kind], strict=True
        ):
            x = a["iocs"][0]
            assert x["kind"] == kind and x["display"] == defang(ref["value"])
            r0 = base[feeds.fingerprint(kind, ref["value"])]
            assert r0["label"] == ref["label"] and r0["source"] == ref["source"]
            results = [r for r in x["providers"] if r["status"] != "not_applicable"]
            assert (
                results[0]["provider"] == feeds.LOCAL
                and results[0]["snapshot"] == local["version"]
            )
            assert results[0].get("points") == r0["score"]
            expect = {feeds.LOCAL}
            if r0["score"] is None:
                expect.add(VT)
                if kind == "ipv4":
                    expect.add(AB)
                if kind == "domain":
                    expect.add(TF)
            assert {r["provider"] for r in results} == expect
            points = []
            brief = {}
            for r in results:
                value = check_signal(r, kind, datetime.fromisoformat(finished))
                if value is not None:
                    points.append(value)
                if r["provider"] != feeds.LOCAL:
                    summary[r["provider"]][r["status"]] += 1
                    brief[r["provider"]] = r.get("error") or r["status"]
            expected = min(100, sum(points)) if points else None
            assert x["assessment"]["score"] == a["assessment"]["score"] == expected
            level = (
                "critical"
                if (expected or 0) >= 75 and sum(v > 0 for v in points) >= 2
                else "high"
                if (expected or 0) >= 50
                else "medium"
                if (expected or 0) >= 25
                else None
            )
            assert a["suggested_priority"] == level
            rows.append(
                dict(
                    r0,
                    score=expected,
                    local_score=r0["score"],
                    priority=level,
                    result=classify(ref["label"], expected),
                    **{s: brief.get(s, "") for s in (VT, AB, TF)},
                )
            )
    db.close()
    print("Rows", len(rows), "calls", calls, "status", dict(summary))
    print(measures(rows))
    if preview:
        return
    assert len({r["fingerprint"] for r in rows}) == len(rows) == 300
    rows.sort(key=lambda r: r["id"])
    breakdown = {k: measures([r for r in rows if r["kind"] == k]) for k in KINDS}
    elapsed = (
        datetime.fromisoformat(max(end)) - datetime.fromisoformat(min(start))
    ).total_seconds()
    report = dict(
        local,
        created=utc(),
        batches=batches,
        calls=sum(calls.values()),
        api_calls=calls,
        retried=retried,
        status=summary,
        stats=measures(rows),
        by_kind=breakdown,
        elapsed=elapsed,
        rows=rows,
    )
    (DEST / "hybrid.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf8"
    )
    with (DEST / "hybrid.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    review("--preview" in sys.argv)
