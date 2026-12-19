import csv
import json
from collections import Counter
from pathlib import Path

from src.eval12 import classify, measures
from src.inputs import KINDS
from src.providers import AB, TF, VT

ROOT = Path(__file__).resolve().parents[1]


def test_online_snapshot_consistency():
    folder = ROOT / "reports/v13"
    data = json.loads((folder / "online150.json").read_text(encoding="utf8"))
    rows = data["rows"]
    assert len(rows) == len({r["fingerprint"] for r in rows}) == 150
    assert Counter((r["kind"], r["label"]) for r in rows) == {
        (k, b): 15 for k in KINDS for b in (0, 1)
    }
    assert data["stats"] == measures(rows)
    assert data["by_kind"] == {
        k: measures([r for r in rows if r["kind"] == k]) for k in KINDS
    }
    assert sum(r["ui"] for r in rows) == data["summary"]["ui"]
    assert sum(r["flags"] for r in rows) == data["summary"]["flags"]
    assert data["summary"]["bad"] == 0
    for row in rows:
        assert not row["diff"]
        assert set(row["providers"]) == {VT, AB if row["kind"] == "ipv4" else TF}
        points = [
            p["points"] for p in row["providers"].values() if p["points"] is not None
        ]
        assert row["score"] == (min(100, sum(points)) if points else None)
        assert row["result"] == classify(row["label"], row["score"])
        assert not {"value", "raw", "display", "api_key"} & row.keys()
    for provider, item in data["providers"].items():
        group = [r["providers"][provider] for r in rows if provider in r["providers"]]
        assert len(group) == item["total"]
        assert sum(p["status"] == "matched" for p in group) == item["reports"]
        assert sum(p["status"] == "no_match" for p in group) == item["no_match"]
        assert sum(p["stale"] for p in group) == item["stale"]
    with (folder / "online150.csv").open(encoding="utf-8-sig", newline="") as f:
        for flat, row in zip(csv.DictReader(f), rows, strict=True):
            assert flat["id"] == row["id"] and flat["fingerprint"] == row["fingerprint"]
            assert flat["score"] == ("" if row["score"] is None else str(row["score"]))
    html = (folder / "online150.html").read_text(encoding="utf8")
    assert all(f"<td>{r['id']}</td>" in html for r in rows)
    assert "150 IOC" in html
    assert "Xcitium" in (folder / "M-002.html").read_text(encoding="utf8")


def test_public_configuration():
    for line in (ROOT / ".env.example").read_text(encoding="utf8").splitlines():
        key, _, value = line.partition("=")
        if key.endswith("KEY"):
            assert not value.strip()
    assert all(
        (ROOT / path).is_file()
        for path in (
            "data/samples/alerts.json",
            "data/samples/ioc30.txt",
            "config/schema.sql",
            "docs/Project1-LICENSE.txt",
        )
    )
