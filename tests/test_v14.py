import csv
import io
from itertools import combinations

import pytest

from src import engine
from src.analysis14 import (
    AB,
    PUB,
    TF,
    VT,
    classify_rows,
    curve,
    dataset,
    evaluate,
    interpret,
    queue_input,
    result_csv,
    source_table,
)
from src.investigate14 import SELECTED, duration, guidance, logs, markdown
from src.notes14 import history, store_note


def test_all_profiles_and_scoring_independent_of_labels():
    data = dataset()
    rows = data["rows"]
    assert len(rows) == 150 and evaluate(rows, 50) == data["stats"]
    for r in rows:
        assert set(r["providers"]) == set(r["facts"])
        p = interpret(r)
        assert p == interpret(
            {k: r[k] for k in ("kind", "score", "providers", "facts")}
        )
        assert p["next"] and p["title"]
        if r["score"] is None:
            assert p["confidence"] == "Chưa xác định"
        details = r["facts"][VT]
        s = details.get("stats", {})
        assert s.get("malicious", 0) + s.get("suspicious", 0) == r["flags"]


def test_investigation_boundaries():
    rows = {r["id"]: r for r in dataset()["rows"]}
    assert rows["D035"]["facts"][VT]["stats"]["malicious"] == 43
    assert rows["D120"]["facts"][AB]["reports"] == 29
    assert "CDN" in str(interpret(rows["D120"])["against"])
    assert len(interpret(rows["D120"])["support"]) == 2
    assert "30 ngày" in str(interpret(rows["D009"])["gaps"])
    assert all(rows[k]["score"] == 45 for k in ("D060", "D076", "D084"))
    p = queue_input(
        {
            "kind": "md5",
            "assessment": {"score": 20, "reasons": [[VT, 0, "outdated"]]},
            "providers": [
                {"status": "matched", "provider": TF, "points": 20, "indirect": True},
                {"status": "matched", "provider": VT, "points": 60},
                {"status": "excluded", "provider": AB},
            ],
        }
    )
    assert interpret(p)["direct"] == 0 and len(interpret(p)["support"]) == 1
    assert "gián tiếp" in str(interpret(p)["support"])
    assert "30 ngày" in str(interpret(p)["gaps"])


@pytest.mark.parametrize(
    "level,counts",
    [
        (30, (53, 3, 22, 72)),
        (45, (50, 1, 25, 74)),
        (50, (46, 1, 29, 74)),
        (60, (45, 1, 30, 74)),
    ],
)
def test_thresholds(level, counts):
    rows = dataset()["rows"]
    m = evaluate(rows, level)
    assert tuple(m[k] for k in ("TP", "FP", "FN", "TN")) == counts
    assert m["unknown"] == 49
    records = list(
        csv.DictReader(io.StringIO(result_csv(rows, level).decode("utf-8-sig")))
    )
    assert len(records) == 150
    changed = {r["id"] for r in records if r["result"] != r["reference_result"]}
    if level == 45:
        assert changed == {"D009", "D060", "D076", "D084"}
    assert evaluate(rows, 50)["TP"] == 46


def test_curve_and_sources():
    rows = dataset()["rows"]
    seq = curve(rows, 45)
    assert [v["recall"] for v in seq] == sorted(
        (v["recall"] for v in seq), reverse=True
    )
    assert any(v["threshold"] == 45 for v in seq)
    assert all(evaluate(rows, k)["unknown"] == 49 for k in range(1, 101))
    v, a, t = source_table(rows, 50)
    assert (v["TP"], a["TP"], t["TP"]) == (41, 6, 0)
    assert (v["lost_tp"], a["lost_tp"], t["lost_tp"]) == (40, 5, 0)
    assert t["precision"] is None and t["reports"] == 0
    assert evaluate(rows, 1)["TP"] == 57
    for invalid in (0, 101, None):
        with pytest.raises(ValueError):
            classify_rows(rows, invalid)


def test_cases_match_saved_reports():
    text = (PUB / "Nghien-cuu-IOC.md").read_text(encoding="utf8")
    assert len(text.split("\n## ")) == 6
    rows = dataset()["rows"]
    hashes = [r for r in rows if r["result"] == "FN" and r["score"] is None]
    assert len(hashes) == 18
    for row in hashes:
        assert row["id"] in text and all(
            p["status"] == "no_match" for p in row["providers"].values()
        )
    for n in (30, 45, 50, 60):
        m = evaluate(rows, n)
        line = (
            "| "
            + " | ".join(
                map(
                    str,
                    [n, m["TP"] + m["FP"], m["TP"], m["FP"], m["FN"]]
                    + [
                        f"{m[k]:.1%}".replace(".", ",")
                        for k in ("precision", "recall", "f1")
                    ],
                )
            )
            + " |"
        )
        assert line in text


def test_only_selected_events_and_material():
    rows = logs()
    assert len(rows) == 3 and duration(rows) == 4
    assert markdown() == (PUB / "Dieu-tra-3-log.md").read_text(encoding="utf8")
    for a in rows:
        assert a["evidence_ids"][0] in markdown()
        assert a["attack_techniques"][0] in markdown()
        assert guidance(a)[1] in markdown()
        assert guidance(dict(a, synthetic=False))[1] != guidance(a)[1]
    for pair in combinations(SELECTED, 2):
        text = markdown(pair)
        for r in rows:
            assert (r["evidence_ids"][0] in text) == (r["event_id"] in pair)
    for invalid in [[], [1102], [1102, 1102], [1102, 99]]:
        with pytest.raises(ValueError):
            markdown(invalid)


def test_snapshot_decision_isolation(tmp_path):
    path = tmp_path / "review.sqlite"
    db = engine.connect(path)
    a, b, _ = logs()
    ioc = dataset()["rows"][0]
    for unsafe in ("", "<img>", "password=abc", "x" * 181):
        with pytest.raises(ValueError):
            store_note(db, a, "review", unsafe)
    store_note(db, a, "review", "Xác minh tài khoản")
    store_note(db, ioc, "escalate", "Cần kiểm tra thêm")
    db.close()
    db = engine.connect(path)
    assert not history(db, b)
    note = history(db, a)[0]
    assert note["decision"] == "review"
    assert history(db, ioc)[0]["decision"] == "escalate"
    assert note["rationale"] not in markdown()
    assert note["rationale"] in markdown(notes={1102: note})
    assert note["rationale"] not in markdown([4698, 4104], {1102: note})
    db.close()
