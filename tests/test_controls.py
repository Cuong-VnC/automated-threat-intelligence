from src import engine as e, providers as pv
from src.inputs import parse, digest, SAMPLES
import pytest


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "demo")
    d = e.connect(":memory:")
    yield d
    d.close()


def test_pacing_and_recovery(db, monkeypatch):
    monkeypatch.setattr(pv, "lookup", lambda *a: pv.result("no_match"))
    doc = parse(b"a.org\nb.org\nc.org\nd.org\ne.org", True)
    p = e.plan(db, doc, "live", [pv.VT])
    rid = e.begin(db, doc, "live", [pv.VT], digest(p))
    for i in range(4):
        assert e.step(db, rid, True) is True
    assert 0 < e.step(db, rid, True) <= 60
    assert e.one(db, "select count(*) from attempts")[0] == 4
    db.execute("update attempts set started=?", (e.offset(-100),))
    while e.step(db, rid, True):
        pass
    assert e.one(db, "select count(*) from attempts")[0] == 5
    assert e.one(db, "select status from runs")[0] == "complete"


def test_changed_configuration(db, monkeypatch):
    doc = parse(b"8.8.8.8", True)
    p = e.plan(db, doc, "live", [pv.VT])
    rid = e.begin(db, doc, "live", [pv.VT], digest(p))
    monkeypatch.setenv("INTERNAL_DOMAINS", "test.local")
    with pytest.raises(ValueError):
        e.step(db, rid)
    assert e.one(db, "select status from runs")[0] == "cancelled"


def test_offline_ordinary(db):
    doc = parse(b"8.8.8.8\n8.8.8.8\n8.8.4.4", True)
    rid = e.execute(db, doc)
    assert e.one(db, "select count(*) from attempts")[0] == 4
    assert e.one(db, "select count(*) from ioc_scores where score is not null")[0] == 0
    assert e.one(db, "select count(*) from alert_scores where run_id=?", rid)[0] == 3


@pytest.mark.parametrize(
    "status,expected",
    [
        (301, "unavailable"),
        (404, "no_match"),
        (403, "unavailable"),
        (429, "unavailable"),
        (503, "unavailable"),
        (200, "unavailable"),
    ],
)
def test_provider_error(db, monkeypatch, status, expected):
    class Response:
        headers = {"Retry-After": "125"}
        status_code = status

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def iter_content(self, n):
            yield b"bad response"

    monkeypatch.setattr(pv.requests.Session, "request", lambda *a, **kw: Response())
    r = pv.lookup(pv.VT, "ipv4", "8.8.8.8")
    assert r["status"] == expected
    if status == 429:
        assert r["delay"] == 125


def test_limits(db):
    for raw in [b"", b"\xff", b"X" * 10485761, b"x\n" * 101]:
        with pytest.raises(ValueError):
            parse(raw, True)
    with pytest.raises(ValueError):
        parse(b"not json")
    with pytest.raises(ValueError):
        parse(b"1.2.3.4", True, True)


def test_expiry(db, tmp_path):
    path = tmp_path / "runs.sqlite"
    disk = e.connect(path)
    doc = parse((SAMPLES / "ioc30.txt").read_bytes(), True, True)
    e.execute(disk, doc)
    disk.execute("update runs set created=?", (e.offset(-31 * 86400),))
    disk.commit()
    disk.close()
    disk = e.connect(path)
    assert e.one(disk, "select count(*) from indicators")[0] == 0
    disk.close()
