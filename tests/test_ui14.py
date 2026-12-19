import re

import dotenv
import pytest
import requests
from streamlit.testing.v1 import AppTest

from src import engine, feeds
from src.analysis14 import dataset, evaluate
from src.inputs import ROOT
from src.providers import AB, KEYS, TF, VT


def test_source_status_and_missing_keys(tmp_path, monkeypatch):
    connect = engine.connect
    monkeypatch.setattr(engine, "connect", lambda: connect(tmp_path / "local.sqlite"))
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.setattr(
        requests.Session, "request", lambda *a, **kw: pytest.fail("network")
    )
    monkeypatch.setattr(feeds, "current", lambda: None)
    monkeypatch.setattr(
        engine, "quota", lambda db, s: "2031-01-02T00:05:00+00:00" if s == AB else None
    )
    for s in [VT, AB]:
        monkeypatch.setenv(KEYS[s], "private-test-value")
    monkeypatch.delenv(KEYS[TF], raising=False)
    ui = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()
    next(b for b in ui.button if b.label == "Nguồn tra cứu").click().run()
    assert not ui.exception
    content = " ".join(x.value for x in ui.markdown)
    assert content.count('class="service14"') == 3
    for key in ["ready", "pause", "off"]:
        assert content.count("service-state " + key) == 1
    assert "Tạm dừng tới" in content and "2031" in content
    assert all(
        x not in content
        for x in ("private-test-value", "lượt/ngày", "lượt/phút", "URL và mã băm")
    )
    assert any(b.label == "Cập nhật từ GitHub" for b in ui.button)


def test_snapshot_line_endings_preserve_integrity():
    import hashlib
    from src.analysis14 import matches_snapshot

    lf = (ROOT / "reports/v13/online150.json").read_bytes().replace(b"\r\n", b"\n")
    crlf = lf.replace(b"\n", b"\r\n")
    for original in (lf, crlf):
        digest = hashlib.sha256(original).hexdigest()
        assert matches_snapshot(lf, digest)
        assert matches_snapshot(crlf, digest)
        assert not matches_snapshot(lf + b" ", digest)
        assert not matches_snapshot(crlf.replace(b"D120", b"D121"), digest)


def test_published_tables_and_images():
    rows = dataset()["rows"]
    readme = (ROOT / "README.md").read_text(encoding="utf8")
    for t in (30, 45, 50, 60):
        m = evaluate(rows, t)
        cells = [t, m["TP"] + m["FP"], m["TP"], m["FP"], m["FN"], m["TN"]]
        cells.extend(f"{m[k]:.1%}" for k in ("precision", "recall", "f1"))
        assert "| " + " | ".join(map(str, cells)) + " |" in readme.replace(
            "**", ""
        ).replace(" (default)", "")
    doc = (ROOT / "docs/v14.md").read_text(encoding="utf8")
    for k, display in [
        ("ipv4", "IPv4"),
        ("domain", "Tên miền"),
        ("url", "URL"),
        ("md5", "MD5"),
        ("sha256", "SHA-256"),
    ]:
        m = evaluate([r for r in rows if r["kind"] == k], 50)
        assert (
            f"| {display} | "
            + " | ".join(str(m[c]) for c in ("TP", "FP", "FN", "TN", "unknown"))
            + " |"
            in doc
        )
    gallery = (ROOT / "docs/Screenshots.md").read_text(encoding="utf8")
    paths = re.findall(r"!\[.*?\]\((.+?\.png)\)", gallery)
    assert len(set(paths)) == len(paths) == 12
    for p in paths:
        file = (ROOT / "docs" / p).resolve()
        assert file.parent == ROOT / "screenshots" and file.name.startswith("v14-")
        assert file.read_bytes().startswith(b"\x89PNG")
