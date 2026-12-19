import json
import csv
import io
import socket
import pytest
from src import engine as eng, providers as pv
from src.inputs import parse, unique, candidate, SAMPLES, digest, utc
from src.export import report, export_csv, export_json, csv_text


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbid(*args, **kwargs):
        pytest.fail("network forbidden")

    monkeypatch.setattr(socket.socket, "connect", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    for k in pv.KEYS.values():
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def db():
    d = eng.connect(":memory:")
    yield d
    assert not eng.allrows(d, "pragma foreign_key_check")
    d.close()


@pytest.fixture
def sample():
    return parse((SAMPLES / "ioc30.txt").read_bytes(), True, True)


@pytest.fixture
def env():
    return json.loads((SAMPLES / "alerts.json").read_text(encoding="utf8"))


@pytest.mark.parametrize(
    "val,kind,out",
    [
        ("1" * 32, "md5", "1" * 32),
        ("A" * 64, "sha256", "a" * 64),
        ("Mail.Google.Com.", "domain", "mail.google.com"),
        ("HTTPS://GOOGLE.com:443/Path", "url", "https://google.com/Path"),
        ("8.8.8.8", "ipv4", "8.8.8.8"),
    ],
)
def test_format(val, kind, out):
    x = candidate(val)
    assert (x["kind"], x["value"]) == (kind, out)


@pytest.mark.parametrize(
    "s",
    [
        "0.0.0.0",
        "224.1.2.3",
        "192.0.2.13",
        "192.168.0.4",
        "127.0.0.1",
        "10.0.0.1",
        "169.254.1.2",
        "localhost",
        "intranet.lan",
        "https://u:p@test.org/",
        "https://site.org?token=MARKER",
        "https://user.org/a#MARKER",
        "https://site.org/path/session/MARKER",
        "john@site.com",
        "https://127.0.0.1/",
        "file:///data",
        "http://[::1]/",
        "https://site.org:99999/",
        "site..org",
        "1.2.3.999",
        "https://site.org/%2F",
    ],
)
def test_restricted(s):
    assert candidate(s)["value"] is None


def test_redaction(db):
    doc = parse(
        b"https://publicsite.org/a?token=HIDDEN888\npublicsite.org\n10.20.30.40", True
    )
    assert not unique(doc)
    data = report(db, eng.execute(db, doc))
    for text in ["HIDDEN888", "publicsite.org", "10.20.30.40"]:
        assert text not in json.dumps(data) + export_csv(data).decode() + "".join(
            db.iterdump()
        )
    assert eng.one(db, "select count(*) from attempts")[0] == 0


@pytest.mark.parametrize("change", ["invalid", "duplicate", "missing", "date"])
def test_schema(env, change):
    if change == "invalid":
        env["schema_version"] = "2.0"
    if change == "duplicate":
        env["alerts"] *= 2
    if change == "missing":
        del env["alerts"][0]["level"]
    if change == "date":
        env["generated_at"] = "bad"
    with pytest.raises(ValueError):
        parse(json.dumps(env).encode())


def test_project1(db, env):
    doc = parse(json.dumps(env).encode())
    r = report(db, eng.execute(db, doc))
    assert r["count"] == 5 and not unique(doc)
    assert [a["level"] for a in env["alerts"]] == [
        a["suggested_priority"] for a in r["alerts"]
    ]
    assert all(a["assessment"]["score"] is None for a in r["alerts"])
    assert len(list(csv.reader(io.StringIO(export_csv(r).decode("utf-8-sig"))))) == 7
    assert json.loads(export_json(r, []))["count"] == 0
    env["alerts"][0]["level"] = "critical"
    again = parse(json.dumps(env).encode())
    with pytest.raises(ValueError):
        eng.execute(db, again)
    eng.execute(db, again, new_version=True)
    assert eng.one(db, "select count(*) from imports")[0] == 2


def test_30(db, sample):
    assert len(unique(sample)) == 20
    items = [a["items"][0] for a in sample["alerts"]]
    assert [
        sum(x["handling"] == k for x in items)
        for k in ("eligible", "restricted", "invalid")
    ] == [24, 3, 3]
    doc = report(db, eng.execute(db, sample))
    assert [x["assessment"]["score"] for x in doc["alerts"]] == [
        95,
        50,
        0,
        None,
        100,
        75,
        0,
        None,
        100,
        20,
        0,
        None,
        65,
        20,
        0,
        None,
        80,
        20,
        0,
        None,
        95,
        100,
        0,
        20,
    ] + [None] * 6
    assert doc["alerts"][16]["suggested_priority"] == "high"
    assert (
        eng.one(db, "select count(*) from checks where reason='not_applicable'")[0]
        == 20
    )
    assert eng.one(db, "select count(*) from attempts")[0] == 40
    with pytest.raises(ValueError):
        eng.plan(db, sample, "live")


def test_cache_history(db, sample):
    rid = eng.execute(db, sample)
    r2 = eng.execute(db, sample)
    assert eng.one(db, "select sum(cache_hit) from checks where run_id=?", r2)[0] == 40
    assert eng.one(db, "select count(*) from alerts")[0] == 30
    db.execute("update observations set expires='2000-01-01'")
    r3 = eng.execute(db, sample)
    assert eng.one(db, "select sum(cache_hit) from checks where run_id=?", r3)[0] == 0
    eng.remove(db, rid)
    assert report(db, r2)["count"] == 30
    eng.remove(db, r2)
    eng.remove(db, r3)
    for table in [
        "observations",
        "indicators",
        "imports",
        "attempts",
        "reviews",
        "checks",
    ]:
        assert eng.one(db, "select count(*) from " + table)[0] == 0


@pytest.mark.parametrize(
    "n,d,expected",
    [
        (None, 0, None),
        (0, 0, None),
        (24, 1, None),
        (25, 1, "medium"),
        (49, 2, "medium"),
        (50, 1, "high"),
        (74, 2, "high"),
        (75, 1, "high"),
        (75, 2, "critical"),
        (100, 2, "critical"),
    ],
)
def test_priority(n, d, expected):
    assert eng.priority(None, n, d) == expected
    assert eng.priority("critical", n, d) == "critical"


def test_scoring():
    a = dict(provider="one", **pv.match(60, "signal", utc()))
    b = dict(provider="two", **pv.match(55, "signal", utc()))
    assert eng.evaluate([a, b])["score"] == 100
    assert eng.evaluate([a, dict(b, points=0)])["uncertain"]
    assert eng.evaluate([dict(a, observed=eng.offset(-31 * 86400))])["score"] is None
    assert eng.evaluate([a, dict(provider="two", **pv.error("timeout"))])[
        "coverage"
    ] == [1, 2]
    assert eng.evaluate([dict(a, points=0)])["score"] == 0


def test_resume(db, sample):
    rid = eng.begin(db, sample)
    eng.step(db, rid)
    eng.pause(db, rid)
    assert not eng.step(db, rid)
    db.execute(
        "update checks set state='running' where id=(select min(id) from checks where state='pending')"
    )
    with pytest.raises(ValueError):
        eng.resume(db, rid)
    eng.resume(db, rid, True)
    while eng.step(db, rid):
        pass
    assert eng.one(db, "select count(*) from attempts")[0] == 40
    doc = report(db, rid)
    sid = doc["alerts"][0]["score_id"]
    with pytest.raises(ValueError):
        eng.review(db, sid, "benign", "")
    eng.review(db, sid, "review", "manual")
    eng.review(db, sid, "escalate", "second")
    assert len(report(db, rid)["alerts"][0]["reviews"]) == 2


@pytest.mark.parametrize("s", ["=1+1", "  +2", "@CMD", "-3", "\t=2"])
def test_csv(s):
    assert csv_text(s).startswith("'")


def approve(db, doc, sources):
    p = eng.plan(db, doc, "live", sources)
    return eng.execute(db, doc, mode="live", providers=sources, approval=digest(p))


def test_approval(db, monkeypatch):
    doc = parse(b"8.8.8.8", True)
    with pytest.raises(ValueError):
        eng.begin(db, doc, "live")
    token = digest(eng.plan(db, doc, "live"))
    with pytest.raises(ValueError):
        eng.begin(db, doc, "live", [pv.AB], token)
    eng.execute(db, doc)
    rid = approve(db, doc, [pv.AB])
    assert report(db, rid)["run_status"] == "partial"
    assert eng.one(db, "select sum(cache_hit) from checks where run_id=?", rid)[0] == 0


@pytest.mark.parametrize(
    "code,attempts",
    [
        ("timeout", 2),
        ("server", 2),
        ("network", 2),
        ("rate_limit", 1),
        ("key_denied", 1),
    ],
)
def test_failures(db, monkeypatch, code, attempts):
    doc = parse(b"8.8.8.8", True)
    for k in pv.KEYS.values():
        monkeypatch.setenv(k, "dummy")
    monkeypatch.setattr(
        pv,
        "lookup",
        lambda s, k, v: (
            pv.error(code, delay=60) if s == pv.VT else pv.match(50, "test", utc())
        ),
    )
    monkeypatch.setattr(eng.time, "sleep", lambda _: None)
    rid = approve(db, doc, [pv.VT, pv.AB])
    r = report(db, rid)
    assert r["run_status"] == "partial"
    assert r["alerts"][0]["assessment"]["score"] == 50
    assert eng.one(db, "select count(*) from attempts")[0] == attempts + 1
    if code in ("rate_limit", "key_denied"):
        assert eng.quota(db, pv.VT)


def test_ready_source_runs_while_other_source_waits(db, monkeypatch):
    from src.metrics import metrics

    doc = parse(b"8.8.8.8", True)
    for k in pv.KEYS.values():
        monkeypatch.setenv(k, "dummy")
    called = []

    def fake(s, *args):
        called.append(s)
        return pv.result("no_match", http=200)

    monkeypatch.setattr(pv, "lookup", fake)
    delays = {pv.VT: 40, pv.AB: 1}
    monkeypatch.setattr(
        eng, "quota", lambda db, s: eng.offset(delays[s]) if delays.get(s) else None
    )
    rid = eng.begin(db, doc, "live", approval=digest(eng.plan(db, doc, "live")))
    assert 0 < eng.step(db, rid, pace=True) <= 1
    assert not called
    delays.pop(pv.AB)
    assert eng.step(db, rid, pace=True) is True
    assert called == [pv.AB]
    assert 39 <= eng.step(db, rid, pace=True) <= 40
    delays.clear()
    assert eng.step(db, rid, pace=True) is True
    assert not eng.step(db, rid, pace=True)
    assert called == [pv.AB, pv.VT]
    assert metrics(db, rid)["calls"] == 2
    warm = approve(db, doc, None)
    data = metrics(db, warm)
    assert data["calls"] == 0
    assert len(data["providers"]) == 2
    assert all(
        s["hits"] == s["absent"] == 1 and s["p50"] is None for s in data["providers"]
    )


def test_replay_online30_paced(db, monkeypatch):
    """Replay normalized evidence under a virtual clock, never contact a provider."""
    from datetime import datetime, timedelta
    from src.inputs import ROOT

    evidence = json.loads(
        (ROOT / "reports/online30/enriched.json").read_text(encoding="utf8")
    )
    doc = parse((SAMPLES / "online30.txt").read_bytes(), True)
    clock = datetime.fromisoformat(evidence["generated_at"]) - timedelta(minutes=7)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.astimezone(tz)

    monkeypatch.setattr(eng, "datetime", Clock)
    monkeypatch.setattr(eng, "utc", lambda: clock.isoformat(timespec="microseconds"))
    responses = {}
    for (kind, value), a in zip(unique(doc), evidence["alerts"], strict=True):
        assert a["iocs"][0]["display"] == unique(doc)[kind, value]["display"]
        for r in a["iocs"][0]["providers"]:
            if r["status"] != "not_applicable":
                responses[r["provider"], kind, value] = {
                    k: r[k]
                    for k in (
                        "status",
                        "points",
                        "signal",
                        "observed",
                        "indirect",
                        "http",
                    )
                    if k in r
                }
    called = {p: [] for p in pv.KEYS}

    def replay(s, k, v):
        called[s].append(clock)
        return responses.pop((s, k, v))

    monkeypatch.setattr(pv, "lookup", replay)
    for key in pv.KEYS.values():
        monkeypatch.setenv(key, "test-only")
    rid = eng.begin(db, doc, "live", approval=digest(eng.plan(db, doc, "live")))
    for _ in range(200):
        action = eng.step(db, rid, pace=True)
        if not action:
            break
        clock += timedelta(seconds=action + 0.01 if isinstance(action, float) else 0.9)
    assert not responses
    assert called[pv.TF][-1] < called[pv.VT][4]
    for name, times in called.items():
        size, window = (4, 60) if name == pv.VT else (1, 1)
        assert all(
            (b - a).total_seconds() >= window for a, b in zip(times, times[size:])
        )
    got = report(db, rid)
    assert got["run_status"] == "complete"
    for a, b in zip(got["alerts"], evidence["alerts"], strict=True):
        assert a["assessment"]["score"] == b["assessment"]["score"]
        assert a["suggested_priority"] == b["suggested_priority"]


def test_quota(db, monkeypatch):
    doc = parse(b"one.org\ntwo.org\nthree.org\nfour.org\nfive.org", True)
    monkeypatch.setenv("VT_API_KEY", "dummy")
    monkeypatch.setattr(pv, "lookup", lambda *a: pv.result("no_match"))
    rid = approve(db, doc, [pv.VT])
    assert eng.one(db, "select count(*) from attempts")[0] == 4
    assert report(db, rid)["run_status"] == "partial"


@pytest.mark.parametrize(
    "source,kind,val,payload,points",
    [
        (
            pv.VT,
            "domain",
            "publicsite.org",
            dict(
                data=dict(
                    id="publicsite.org",
                    type="domain",
                    attributes=dict(
                        last_analysis_stats=dict(malicious=10, suspicious=0)
                    ),
                )
            ),
            60,
        ),
        (
            pv.AB,
            "ipv4",
            "8.8.8.8",
            dict(data=dict(ipAddress="8.8.8.8", abuseConfidenceScore=75)),
            50,
        ),
        (
            pv.TF,
            "domain",
            "publicsite.org",
            dict(
                query_status="ok", data=[dict(ioc="publicsite.org", ioc_type="domain")]
            ),
            55,
        ),
        (
            pv.TF,
            "sha256",
            "a" * 64,
            dict(query_status="ok", data=[dict(ioc="indicator")]),
            20,
        ),
    ],
)
def test_http(monkeypatch, source, kind, val, payload, points):
    class Response:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def iter_content(self, n):
            yield json.dumps(payload).encode()

    def mock(session, method, url, **kw):
        assert not kw["allow_redirects"] and not session.trust_env
        assert url.startswith(
            (
                "https://www.virustotal.com/",
                "https://api.abuseipdb.com/",
                "https://threatfox-api.abuse.ch/",
            )
        )
        return Response()

    monkeypatch.setattr(pv.requests.Session, "request", mock)
    monkeypatch.setenv(pv.KEYS[source], "dummy")
    assert pv.lookup(source, kind, val)["points"] == points
