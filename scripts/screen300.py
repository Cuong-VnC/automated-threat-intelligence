"""Render the actual Streamlit detail view for each completed IOC. Read-only offline checks."""

import html
import json
import logging
import re
import sqlite3
from collections import Counter
from datetime import datetime
from unittest.mock import patch

import dotenv
import requests
from online_v13 import OUT, ROOT, batches, engine, feeds, pv, rechecks, unique
from streamlit.testing.v1 import AppTest

from src.export import report
from src.inputs import defang


def readonly():
    db = sqlite3.connect((ROOT / "local/soc.sqlite").as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def plain(raw):
    return html.unescape(re.sub("<[^>]+>", "", raw)).strip()


def date(iso):
    return datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y %H:%M")


def verify_ui(app, rid, a):
    ui = app.session_state
    ui["page"] = 0
    ui["offset"] = 0
    ui["rid"] = rid
    ui["detail"] = a["score_id"]
    app.run()
    if app.exception:
        raise RuntimeError("Streamlit exception on " + a["alert_id"])
    x = a["iocs"][0]
    visible = [r for r in x["providers"] if r["status"] != "not_applicable"]
    assert len(visible) == 2
    vt = next(r for r in visible if r["provider"] == pv.VT)
    nflags = len(vt.get("details", {}).get("detections", []))
    if nflags > 5:
        assert len(app.toggle) == 1
        app.toggle[0].set_value(True).run()
        assert not app.exception
    content = "\n".join(m.value for m in app.markdown)
    assert x["display"] in plain(content)
    assert content.count('class="source-head"') == 2
    notes = "\n".join(v.value for v in app.caption)
    errors = []
    tests = 0

    def check(result, key):
        nonlocal tests
        tests += 1
        if not result:
            errors.append(key)

    for r in visible:
        src = r["provider"]
        check(f"<strong>{src}</strong>" in content, src + "-panel")
        card = content.split(f"<strong>{src}</strong>", 1)[-1].split(
            'class="source-head"', 1
        )[0]
        header = plain(card.split("</div>", 1)[0])
        reason = next(
            ((n, note) for s, n, note in x["assessment"]["reasons"] if s == src), None
        )
        score = "—" if not reason else f"+{reason[0]} điểm"
        check(score in header, src + "-score")
        check("Cache" not in header, src + "-live")
        if r.get("fetched"):
            check("Tra cứu " + date(r["fetched"]) in notes, src + "-fetched")
        if r.get("expires"):
            check("Hạn cache " + date(r["expires"]) in notes, src + "-expiry")
        if r["status"] == "no_match":
            check("Không tìm thấy" in header, src + "-no_match")
            check("src-facts" not in card and "detections" not in card, src + "-empty")
            continue
        if r["status"] == "unavailable":
            check("Chưa nhận được kết quả" in header, src + "-error")
            continue
        check(
            (
                "Quá 30 ngày"
                if reason and reason[1] == "outdated"
                else "Liên quan qua mã băm"
                if r.get("indirect")
                else "Khớp trực tiếp"
                if src == pv.TF
                else "Có báo cáo"
            )
            in header,
            src + "-stale",
        )
        if r.get("observed"):
            check(date(r["observed"]) in notes, src + "-observed")
        d = r.get("details", {})
        check(bool(d), src + "-details")
        fields = {
            plain(k): plain(v)
            for k, v in re.findall(r"<small>(.*?)</small><b>(.*?)</b>", card)
        }

        def field(k, title, fmt=str, d=d, fields=fields, src=src):
            if k in d:
                check(fields.get(title) == fmt(d[k]), src + "-" + k)

        if src == pv.VT:
            stats = d["stats"]
            for k, title in [
                ("malicious", "độc hại"),
                ("suspicious", "nghi vấn"),
                ("harmless", "lành tính"),
                ("undetected", "không phát hiện"),
            ]:
                if stats.get(k) or k in ("malicious", "suspicious"):
                    check(f"<b>{stats[k]}</b> {title}" in card, k)
            other = sum(
                stats.get(k, 0)
                for k in ("timeout", "confirmed-timeout", "failure", "type-unsupported")
            )
            if other:
                check(f"{other} không có kết luận" in card, "other")
            flags = d.get("detections", [])
            rows = re.findall(
                r"<tr><td>(.*?)</td><td>(.*?)</td><td>(.*?)</td></tr>", card
            )
            check(len(flags) == len(rows), "row-count")
            for hit, (name, tag, label) in zip(flags, rows):
                check(plain(name) == hit["engine"], "engine")
                check(
                    plain(tag)
                    == ("Độc hại" if hit["category"] == "malicious" else "Nghi vấn"),
                    "tag",
                )
                check(plain(label) == hit.get("result", "Không có tên cụ thể"), "label")
            for k, t in [
                ("file_type", "Loại tệp"),
                ("threat_label", "Nhãn VirusTotal"),
                ("extension", "Phần mở rộng"),
                ("owner", "Tổ chức"),
                ("country", "Quốc gia"),
                ("asn", "ASN"),
                ("registrar", "Nhà đăng ký"),
                ("reputation", "Điểm cộng đồng"),
                ("http_status", "HTTP gần nhất"),
            ]:
                field(k, t)
            field(
                "size",
                "Dung lượng",
                lambda b: (
                    f"{b / 1048576:.2f} MiB"
                    if b >= 1048576
                    else f"{b / 1024:.1f} KiB"
                    if b >= 1024
                    else f"{b} B"
                ),
            )
            field("names", "Tên phổ biến", ", ".join)
            field("categories", "Phân loại", " · ".join)
            for k, t in [
                ("created", "Ngày đăng ký"),
                ("first_submission", "Gửi lần đầu"),
                ("last_submission", "Lần gửi cuối"),
            ]:
                field(k, t, date)
            for k in ("sha256", "md5"):
                if k in d:
                    check(d[k] in [v.value for v in app.code], k)
        elif src == pv.AB:
            field("abuse_score", "Điểm lạm dụng", lambda v: f"{v}/100")
            field("reports", "Báo cáo trong 30 ngày")
            field("reporters", "Người báo cáo")
            field("country", "Quốc gia")
            field("isp", "Nhà mạng")
            field("usage", "Mục đích sử dụng")
            field("tor", "Tor", lambda b: "Có" if b else "Không")
            field("last_report", "Báo cáo gần nhất", date)
        elif src == pv.TF:
            field("malware", "Mã độc")
            field("threat", "Mối đe dọa")
            field("confidence", "Độ tin cậy nguồn", lambda v: f"{v}%")
            field("ioc_type", "Loại IOC")
            field("first_seen", "Ghi nhận đầu", date)
            field("last_seen", "Ghi nhận cuối", date)
    return {"tests": tests, "diff": errors, "flags": nflags}


def check():
    logging.getLogger(
        "streamlit.runtime.scriptrunner_utils.script_run_context"
    ).setLevel(logging.ERROR)
    db = readonly()
    jobs = 0
    with (
        patch.object(engine, "connect", readonly),
        patch.object(dotenv, "load_dotenv", lambda *a, **kw: False),
        patch.object(
            requests.Session, "request", side_effect=RuntimeError("Offline only")
        ),
    ):
        for name, doc in batches() + rechecks():
            path = OUT / (name + ".json")
            if not path.is_file():
                continue
            rid = (OUT / (name + ".id")).read_text().strip()
            actual = report(db, rid)
            assert (
                actual["alerts"]
                == json.loads(path.read_text(encoding="utf8"))["alerts"]
            )
            app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=20)
            records = {}
            for (kind, value), a in zip(unique(doc), actual["alerts"], strict=True):
                assert defang(value) == a["iocs"][0]["display"]
                records[feeds.fingerprint(kind, value)] = verify_ui(app, rid, a)
                jobs += 1
            (OUT / (name + ".screens")).write_text(json.dumps(records), encoding="utf8")
            print(
                name,
                len(records),
                sum(r["tests"] for r in records.values()),
                Counter(d for r in records.values() for d in r["diff"]),
                flush=True,
            )
    db.close()
    print("Rendered", jobs)


if __name__ == "__main__":
    check()
