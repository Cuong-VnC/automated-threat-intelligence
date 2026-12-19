"""Score public reference indicators via the production pipeline, no network."""

import csv
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import engine, feeds
from src.eval12 import classify, measures
from src.export import report
from src.inputs import KINDS, ROOT, digest, parse, unique, utc

RAW = ROOT / "local/labels12"
DEST = ROOT / "reports/v12"
PIN = "37cc9736c4ecdeedc28a1df146c5834123b7043c6122adf289de3fc84fa717e9"


def assess():
    raw = (RAW / "frozen.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    refs = json.loads(raw)
    assert Counter((r["kind"], r["label"]) for r in refs) == {
        (k, y): 30 for k in KINDS for y in (0, 1)
    }
    snapshot = feeds.current()
    if not snapshot:
        raise ValueError("Refresh required")
    meta, index, version = snapshot
    output = []
    db = engine.connect(":memory:")
    start = time.perf_counter()
    # Input to the scoring pipeline contains only canonical values.
    for off in range(0, 300, 100):
        batch = refs[off : off + 100]
        doc = parse("\n".join(r["value"] for r in batch).encode(), True)
        assert len(unique(doc)) == 100
        opts = [feeds.LOCAL]
        plan = engine.plan(db, doc, "live", opts)
        rid = engine.execute(
            db, doc, mode="live", providers=opts, approval=digest(plan)
        )
        result = report(db, rid)
        assert result["mode"] == "local" and result["run_status"] == "complete"
        for item, (kind, value) in zip(result["alerts"], unique(doc), strict=True):
            r = item["iocs"][0]["providers"][0]
            assert r["snapshot"] == version
            output.append(
                (
                    kind,
                    value,
                    r["list_source"],
                    item["assessment"]["score"],
                    item["suggested_priority"],
                )
            )
    elapsed = time.perf_counter() - start
    assert db.execute("select count(*) from attempts").fetchone()[0] == 0
    db.close()
    rows = []
    for i, ((kind, value, provider, score, priority), ref) in enumerate(
        zip(output, refs, strict=True), 1
    ):
        assert kind == ref["kind"] and value == ref["value"]
        key = feeds.fingerprint(kind, value)
        expected = (
            {"domain": 50, "ipv4": 55, "url": 55, "md5": 60, "sha256": 60}[kind]
            if key in index[kind]
            else None
        )
        assert expected == score and priority == ("high" if score else None)
        rows.append(
            {
                "id": f"D{i:03}",
                "kind": kind,
                "fingerprint": key,
                "source": ref["source"],
                "label": ref["label"],
                "provider": provider,
                "score": score,
                "result": classify(ref["label"], score),
            }
        )
    assert len({r["fingerprint"] for r in rows}) == 300
    stats = measures(rows)
    breakdown = {k: measures([r for r in rows if r["kind"] == k]) for k in KINDS}
    print(stats, elapsed)
    print({k: (v["TP"], v["FP"], v["FN"], v["TN"]) for k, v in breakdown.items()})
    DEST.mkdir(parents=True, exist_ok=True)
    data = {
        "created": utc(),
        "version": version,
        "corpus": PIN,
        "threshold": 50,
        "elapsed": elapsed,
        "meta": meta,
        "stats": stats,
        "by_kind": breakdown,
        "rows": rows,
        "reference_inputs": {
            p.name[:-5]: json.loads(p.read_text(encoding="utf8"))
            for p in sorted(RAW.glob("*.meta"))
        },
    }
    (DEST / "results.json").write_text(
        json.dumps(data, indent=2, ensure_ascii=False), encoding="utf8"
    )
    with (DEST / "results.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    assess()
