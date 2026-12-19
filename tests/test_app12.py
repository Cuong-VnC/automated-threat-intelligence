"""Isolated Streamlit interaction, with private files and network excluded."""

import dotenv
import pytest
import requests
from streamlit.testing.v1 import AppTest

from src import engine, feeds
from src.inputs import ROOT


def test_fresh_workspace(tmp_path, monkeypatch):
    connect = engine.connect
    monkeypatch.setattr(engine, "connect", lambda: connect(tmp_path / "test.sqlite"))
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **kw: False)
    monkeypatch.setattr(
        requests.Session, "request", lambda *a, **kw: pytest.fail("unexpected HTTP")
    )
    idx = {k: set() for k in feeds.SOURCE}
    idx["domain"].add(feeds.fingerprint("domain", "one.org"))
    snap = ({"fetched": engine.utc(), "expires": engine.offset(3600)}, idx, "demo")
    monkeypatch.setattr(feeds, "current", lambda: snap)
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()

    def press(label):
        next(b for b in app.button if b.label == label).click().run()
        assert not app.exception

    assert not app.exception
    assert app.title[0].value == "Đánh giá"
    press("Nhập dữ liệu")
    app.text_area[0].set_value("one.org\ntwo.org").run()
    assert not app.exception
    press("Bắt đầu phân tích")
    with connect(tmp_path / "test.sqlite") as db:
        assert db.execute("select count(*) from attempts").fetchone()[0] == 0
        assert (
            db.execute("select count(*) from runs where status='complete'").fetchone()[
                0
            ]
            == 1
        )
        assert (
            db.execute("select count(*) from ioc_scores where score=50").fetchone()[0]
            == 1
        )
    db.close()
    press("›")
    assert any(s.value == "Ghi nhận kết quả" for s in app.subheader)
    press("Lịch sử")
