import pytest

from src import engine
from src import providers as pv
from src.details import detection_label, text
from src.export import report
from src.feeds import fingerprint
from src.history13 import benchmark_target
from src.inputs import digest, parse


def test_vendor_signature():
    assert text("Malware@#ABC321") is None
    assert detection_label("Malware@#ABC321") == "Malware@#ABC321"
    for value in [
        "someone@example.org",
        "<svg>@#ABC123",
        "https://bad.invalid@#ABC321",
        "password=A@#AB12",
        "a@#abc.test",
        "token=X",
    ]:
        assert detection_label(value) is None


def test_fresh_is_explicit_and_keeps_history(monkeypatch):
    db = engine.connect(":memory:")
    fixed = engine.utc()
    monkeypatch.setattr(engine, "utc", lambda: fixed)
    monkeypatch.setenv("VT_API_KEY", "test")
    monkeypatch.setattr(pv, "lookup", lambda *_: pv.match(20, "old"))
    doc = parse(("a" * 32).encode(), True)
    with pytest.raises(ValueError):
        engine.plan(db, doc, fresh=True)

    def plan(fresh=False):
        return engine.plan(db, doc, "live", [pv.VT], fresh=fresh)

    def run(p, fresh=False):
        return engine.execute(
            db, doc, mode="live", providers=[pv.VT], approval=digest(p), fresh=fresh
        )

    p = plan()
    assert digest(p) != digest(plan(True))
    first = run(p)
    previous = report(db, first)["alerts"][0]
    assert plan()["items"][0]["cache"]
    with pytest.raises(ValueError):
        run(plan(), True)
    assert not plan(True)["items"][0]["cache"]
    monkeypatch.setattr(
        pv,
        "lookup",
        lambda *_: dict(pv.match(60, "new"), details={"schema": "source-detail-1"}),
    )
    second = run(plan(True), True)
    current = report(db, second)["alerts"][0]
    assert (
        current["assessment"]["score"] == 60 and previous["assessment"]["score"] == 20
    )
    assert report(db, first)["alerts"][0] == previous
    from src.history13 import latest_detail

    assert latest_detail(db, previous["iocs"][0], first)[0] == second
    assert latest_detail(db, current["iocs"][0], second) is None
    current_cached = report(db, run(plan()))["alerts"][0]["iocs"][0]["providers"][0]
    assert current_cached["cache"] and current_cached["points"] == 60
    assert db.execute("select count(*) from attempts").fetchone()[0] == 2
    batches = [{"kind": "md5", "id": rid[:6]} for rid in (first, second)]
    row = {
        "kind": "md5",
        "fingerprint": fingerprint("md5", "a" * 32),
        "batch": second[:6],
    }
    assert benchmark_target(db, batches, row) == (second, current["score_id"])
    assert benchmark_target(db, batches, dict(row, batch="bad")) is None
    db.close()


@pytest.mark.parametrize("indirect", [True, False])
def test_threatfox_hit_panel(indirect):
    from streamlit.testing.v1 import AppTest

    def render(indirect):
        from src import providers as pv
        from src.engine import evaluate
        from src.inputs import utc
        from src.source_view import panel

        row = {
            "ioc": "test.invalid",
            "ioc_type": "domain",
            "malware_printable": "SampleFamily",
            "threat_type_desc": "Sample threat",
            "confidence_level": 95,
            "first_seen": utc(),
            "last_seen": utc(),
        }
        k, value = ("md5", "a" * 32) if indirect else ("domain", row["ioc"])
        r = dict(
            pv.decode(pv.TF, k, value, {"query_status": "ok", "data": [row]}),
            provider=pv.TF,
        )
        panel({"kind": k, "assessment": evaluate([r])}, r, "tf")

    app = AppTest.from_function(render, args=(indirect,)).run()
    assert not app.exception
    content = " ".join(m.value for m in app.markdown)
    assert ("Liên quan qua mã băm" if indirect else "Khớp trực tiếp") in content
    assert ("+20 điểm" if indirect else "+55 điểm") in content
    assert all(
        v in content
        for v in (
            "SampleFamily",
            "Sample threat",
            "95%",
            "domain",
            "Ghi nhận đầu",
            "Ghi nhận cuối",
        )
    )
