import json
from collections import Counter

import pytest

from src import engine as e
from src import feeds
from src import providers as pv
from src.eval12 import classify, measures
from src.export import report
from src.inputs import ROOT, SAMPLES, digest, parse


@pytest.fixture
def snap(monkeypatch):
    idx = {k: set() for k in feeds.SOURCE}
    idx["domain"].add(feeds.fingerprint("domain", "one.org"))
    data = ({"fetched": e.utc(), "expires": e.offset(3600)}, idx, "version")
    monkeypatch.setattr(feeds, "current", lambda: data)
    return data


@pytest.fixture
def db(monkeypatch):
    def no_call(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr(pv, "lookup", no_call)
    monkeypatch.setattr(feeds.requests.Session, "get", no_call)
    conn = e.connect(":memory:")
    yield conn
    assert not conn.execute("pragma foreign_key_check").fetchall()
    conn.close()


def test_no_request_on_match_and_type_separation(db, snap):
    doc = parse(b"one.org\nONE.ORG.\nhttps://one.org/", True)
    opt = [feeds.LOCAL]
    p = e.plan(db, doc, "live", opt)
    rid = e.execute(db, doc, mode="live", providers=opt, approval=digest(p))
    d = report(db, rid)
    assert d["mode"] == "local" and d["policy_version"] == "1.2"
    assert [a["assessment"]["score"] for a in d["alerts"]] == [50, 50, None]
    assert not e.allrows(db, "select * from attempts")
    assert e.one(db, "select count(*) from observations")[0] == 2


def test_only_unmatched_calls_and_cache_on_repeat(db, snap, monkeypatch):
    doc = parse(b"one.org\ntwo.org\n10.0.0.1", True)
    called = []
    monkeypatch.setenv("VT_API_KEY", "unit-test")

    def api(s, k, v):
        called.append(v)
        return pv.match(60, "test", e.utc())

    monkeypatch.setattr(pv, "lookup", api)
    opts = [feeds.LOCAL, pv.VT]
    for i in range(2):
        plan = e.plan(db, doc, "live", opts)
        assert [x["value"] for x in plan["items"] if x["provider"] == pv.VT] == [
            "two.org"
        ]
        rid = e.execute(db, doc, mode="live", providers=opts, approval=digest(plan))
        d = report(db, rid)
        assert [a["assessment"]["score"] for a in d["alerts"]] == [50, 60, None]
        assert sum(x["cache"] is not None for x in plan["items"]) == i
    assert called == ["two.org"]


def test_approval_tied_to_snapshot(db, snap, monkeypatch):
    doc = parse(b"one.org", True)
    opts = [feeds.LOCAL, pv.VT]
    p = e.plan(db, doc, "live", opts)
    monkeypatch.setattr(feeds, "current", lambda: (snap[0], snap[1], "new"))
    with pytest.raises(ValueError):
        e.begin(db, doc, "live", opts, digest(p))
    monkeypatch.setattr(feeds, "current", lambda: None)
    with pytest.raises(ValueError):
        e.plan(db, doc, "live", opts)
    with pytest.raises(ValueError):
        e.plan(db, doc, "fixture", opts)
    with pytest.raises(ValueError):
        e.plan(
            db, parse((SAMPLES / "ioc30.txt").read_bytes(), True, True), "live", opts
        )


def test_metadata_and_expiry(tmp_path):
    idx = {k: [feeds.fingerprint(k, "x")] for k in feeds.SOURCE}
    p = tmp_path / "list.json"
    p.write_text("{}", encoding="utf8")
    assert not feeds.current(p)
    for hours, active in ((1, True), (-1, False)):
        data = {
            "index": idx,
            "meta": {
                "counts": {k: 1 for k in idx},
                "expires": e.offset(hours * 3600),
                "fetched": e.offset(-7200),
            },
        }
        p.write_text(json.dumps(data), encoding="utf8")
        feeds._load.cache_clear()
        assert bool(feeds.current(p)) == active


def test_invalid_update_preserves_previous_index(db, tmp_path, monkeypatch):
    p = tmp_path / "intel.json"
    p.write_bytes(b"previous")
    monkeypatch.setattr(feeds, "fetch", lambda *args: b"bad")
    with pytest.raises(ValueError):
        feeds.refresh(p)
    assert p.read_bytes() == b"previous"


def test_parser_rejects_non_verified_sensitive_and_private():
    csv = b"url,online,verified\nhttps://one.org,yes,yes\nhttps://two.org/p,yes,yes\nhttps://three.org/,no,yes\nhttps://four.org/,yes,no\nhttps://10.0.0.1,yes,yes\nhttps://one.org/?q=private,yes,yes\n"
    assert list(feeds.extract("PhishTank", csv)) == [
        ("url", "https://one.org/"),
        ("domain", "one.org"),
        ("url", "https://two.org/p"),
    ]
    assert list(feeds.extract("IPsum", b"127.0.0.1\n10.0.0.1\n1.1.1.1\nabc")) == [
        ("ipv4", "1.1.1.1")
    ]
    assert not list(feeds.extract("Marcoux MD5", b"bad\n" + b"f" * 64))
    with pytest.raises(ValueError):
        feeds.fetch(None, "https://untrusted.invalid")


@pytest.mark.parametrize(
    "y,score,label",
    [
        (1, None, "FN"),
        (1, 49, "FN"),
        (1, 50, "TP"),
        (0, None, "TN"),
        (0, 50, "FP"),
        (0, 0, "TN"),
    ],
)
def test_threshold(y, score, label):
    assert classify(y, score) == label


def test_metrics():
    assert measures([])["precision"] is None
    d = measures(
        [
            {"score": score, "result": classify(y, score)}
            for (y, score) in [(1, 52), (1, None), (1, 0), (0, 60), (0, None)]
        ]
    )
    assert (
        d["precision"] == 0.5
        and d["recall"] == 1 / 3
        and d["f1"] == 0.4
        and d["unknown"] == 2
    )


@pytest.mark.parametrize("success", [True, False])
def test_paced_retry_waits_at_minute_boundary(db, monkeypatch, success):
    doc = parse(b"one.org", True)
    opts = [pv.VT]
    monkeypatch.setenv("VT_API_KEY", "test")
    count = []
    waiting = []

    def lookup(*_):
        count.append(1)
        waiting.append(True)
        return (
            pv.result("no_match")
            if success and len(count) == 2
            else pv.error("timeout")
        )

    monkeypatch.setattr(pv, "lookup", lookup)
    monkeypatch.setattr(e, "quota", lambda *_: e.offset(55) if waiting else None)
    rid = e.begin(db, doc, "live", opts, digest(e.plan(db, doc, "live", opts)))
    assert e.step(db, rid, pace=True) is True
    assert 54 < e.step(db, rid, pace=True) <= 55
    assert len(count) == 1
    waiting.clear()
    assert e.step(db, rid, pace=True) is True
    assert not e.step(db, rid, pace=True)
    assert len(count) == 2
    assert report(db, rid)["run_status"] == ("complete" if success else "partial")
    assert len(e.allrows(db, "select id from observations")) == 1


def test_utc_text_timestamp():
    assert pv.parse_time("2026-05-12 16:00:00 UTC") == "2026-05-12T16:00:00+00:00"


def test_benchmark():
    for p in (ROOT / "reports/v12").glob("*.json"):
        data = json.loads(p.read_text(encoding="utf8"))
        assert data["stats"] == measures(data["rows"])
        assert len({r["fingerprint"] for r in data["rows"]}) == 300
        assert set(Counter((r["kind"], r["label"]) for r in data["rows"]).values()) == {
            30
        }
        assert all(
            "value" not in r and classify(r["label"], r["score"]) == r["result"]
            for r in data["rows"]
        )
