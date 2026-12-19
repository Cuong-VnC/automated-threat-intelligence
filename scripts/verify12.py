"""Offline recheck of both published tables. No database, labels file, keys or dependencies."""

import csv
import json
from collections import Counter
from pathlib import Path


def check(folder):
    predictions = {}
    for variant in ("results", "hybrid"):
        data = json.loads((folder / (variant + ".json")).read_text(encoding="utf8"))
        assert data["threshold"] == 50
        rows = data["rows"]
        assert len(rows) == 300
        with (folder / (variant + ".csv")).open(encoding="utf-8-sig", newline="") as f:
            exported = list(csv.DictReader(f))
        for row, r in zip(rows, exported, strict=True):
            assert r == {k: ("" if v is None else str(v)) for k, v in row.items()}
            triggered = (row["score"] or 0) >= 50
            assert (
                row["result"]
                == {
                    (True, 1): "TP",
                    (False, 1): "FN",
                    (True, 0): "FP",
                    (False, 0): "TN",
                }[triggered, row["label"]]
            )
            key = row["fingerprint"]
            if variant == "results":
                assert key not in predictions
                predictions[key] = row
            else:
                prev = predictions.pop(key)
                assert (prev["id"], prev["kind"], prev["label"], prev["score"]) == (
                    row["id"],
                    row["kind"],
                    row["label"],
                    row["local_score"],
                )
                if prev["score"] is not None:
                    assert row["score"] == prev["score"] and not any(
                        row.get(k) for k in ("VirusTotal", "AbuseIPDB", "ThreatFox")
                    )
        assert len(data["by_kind"]) == 5
        for k, summary in [("all", data["stats"]), *data["by_kind"].items()]:
            sub = [r for r in rows if r["kind"] == k or k == "all"]
            pos = sum(r["label"] for r in sub)
            assert len(sub) == 2 * pos == (300 if k == "all" else 60)
            counts = Counter(r["result"] for r in sub)
            assert all(
                counts[name] == summary[name] for name in ["TP", "FP", "FN", "TN"]
            )
            tp = counts["TP"]
            predicted = tp + counts["FP"]
            assert summary["precision"] == (tp / predicted if predicted else None)
            assert summary["recall"] == tp / pos
            assert summary["f1"] == 2 * tp / (pos + predicted)
            assert summary["unknown"] == sum(r["score"] is None for r in sub)
        print(variant, data["stats"])
    assert not predictions


if __name__ == "__main__":
    check(Path(__file__).resolve().parents[1] / "reports/v12")
