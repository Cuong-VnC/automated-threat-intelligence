import json

import pytest

from src import engine
from src import providers as pv
from src.details import vt_details
from src.export import export_json, report
from src.history13 import benchmark_target, detail_plan, latest_detail
from src.inputs import digest, parse
from src.source_view import facts, flagged_rows


def attrs():
    return {
        "type_description": "Win32 EXE",
        "size": 8192,
        "md5": "a" * 32,
        "sha256": "b" * 64,
        "first_submission_date": 1,
        "last_analysis_stats": {"malicious": 1, "suspicious": 1, "undetected": 20},
        "popular_threat_classification": {
            "suggested_threat_label": "trojan.alpha",
            "popular_threat_name": [{"value": "alpha"}],
        },
        "last_analysis_results": {
            "A": {
                "engine_name": "Tool A",
                "result": "Trojan.Test",
                "category": "malicious",
            },
            "B": {"result": "Possible risk", "category": "suspicious"},
            "C": {"result": "unused", "category": "undetected"},
        },
        "raw_private": "PRIVATE",
        "names": ["private_path"],
    }


def test_vt_fields_and_scores():
    a = attrs()
    r = pv.decode(pv.VT, "md5", "a" * 32, {"data": {"type": "file", "attributes": a}})
    assert r["points"] == 20
    d = r["details"]
    assert (
        d["file_type"] == "Win32 EXE"
        and d["threat_label"] == "trojan.alpha"
        and d["size"] == 8192
    )
    assert d["names"] == ["alpha"] and d["sha256"] == "b" * 64
    assert [h["engine"] for h in d["detections"]] == ["Tool A", "B"]
    assert not any(v in json.dumps(d) for v in ["unused", "PRIVATE", "private_path"])
    assert (
        pv.decode(pv.VT, "md5", "f" * 32, {"data": {"type": "file", "attributes": a}})[
            "error"
        ]
        == "identity"
    )


def test_untrusted_and_absent_metadata():
    a = attrs()
    a.update(
        type_description="<img src=x>",
        size=-2,
        first_submission_date=10**200,
        last_analysis_results={
            "test": {
                "engine_name": "<img>",
                "result": "https://host.invalid",
                "category": "malicious",
            }
        },
        popular_threat_classification=None,
    )
    d = vt_details("md5", a)
    assert not {"file_type", "size", "first_submission", "threat_label"} & d.keys()
    assert d["detections"] == [{"engine": "test", "category": "malicious"}]
    assert "<script>" not in facts([("Test", "<script>")])
    assert "<svg>" not in flagged_rows(
        [{"engine": "<svg>", "category": "malicious", "result": "<svg>"}]
    )
    assert not vt_details("sha256", {}).get("detections")


@pytest.mark.parametrize("kind", ["url", "ipv4", "domain"])
def test_network_fields(kind):
    d = vt_details(
        kind,
        dict(
            attrs(),
            categories={"test": "Education"},
            country="US",
            asn=1,
            last_http_response_code=200,
        ),
    )
    assert d["categories"] == ["Education"] and d["asn"] == 1
    assert (
        not {"file_type", "size", "threat_label", "names", "md5", "sha256"} & d.keys()
    )


def test_abuse_and_threatfox():
    a = pv.decode(
        pv.AB,
        "ipv4",
        "1.1.1.1",
        {
            "data": {
                "ipAddress": "1.1.1.1",
                "abuseConfidenceScore": 35,
                "totalReports": 0,
                "numDistinctUsers": 0,
                "isTor": False,
                "countryCode": "VN",
                "reports": ["PRIVATE"],
            }
        },
    )
    assert (
        a["details"]["reports"] == 0
        and a["details"]["tor"] is False
        and "PRIVATE" not in json.dumps(a)
    )
    payload = {
        "query_status": "ok",
        "data": [
            {"ioc": "unrelated.org", "ioc_type": "domain", "malware": "wrong"},
            {
                "ioc": "one.org",
                "ioc_type": "domain",
                "malware_printable": "TestFamily",
                "threat_type": "botnet_cc",
                "confidence_level": 95,
                "first_seen": "2026-12-01 11:23:45 UTC",
                "reference": "PRIVATE",
            },
        ],
    }
    b = pv.decode(pv.TF, "domain", "one.org", payload)
    assert b["details"]["malware"] == "TestFamily" and b["details"]["confidence"] == 95
    assert b["points"] == 55 and "PRIVATE" not in json.dumps(b)
    assert pv.decode(pv.TF, "domain", "other.org", payload) == {"status": "no_match"}
    assert pv.decode(pv.TF, "md5", "a" * 32, payload)["indirect"]
    assert "details" not in pv.decode(
        pv.TF, "md5", "a" * 32, {"query_status": "no_result"}
    )


def test_archive_and_cache(monkeypatch):
    db = engine.connect(":memory:")
    monkeypatch.setenv("VT_API_KEY", "test")
    monkeypatch.setattr(pv, "lookup", lambda *_: pv.match(20, "old"))
    doc = parse(("a" * 32).encode(), True)
    opts = [pv.VT]

    def lookup():
        p = engine.plan(db, doc, "live", opts)
        return engine.execute(db, doc, mode="live", providers=opts, approval=digest(p))

    monkeypatch.setattr(engine, "DETAIL_SCHEMA", "v1")
    rid = lookup()
    old = report(db, rid)["alerts"][0]["iocs"][0]
    monkeypatch.setattr(engine, "DETAIL_SCHEMA", "source-detail-1")
    _fresh, providers, p = detail_plan(db, old)
    assert not p["items"][0]["cache"] and providers == opts
    assert latest_detail(db, old, rid) is None
    monkeypatch.setattr(
        pv,
        "lookup",
        lambda *_: pv.decode(
            pv.VT, "md5", "a" * 32, {"data": {"type": "file", "attributes": attrs()}}
        ),
    )
    newer = lookup()
    assert latest_detail(db, old, rid)[0] == newer
    assert report(db, rid)["alerts"][0]["iocs"][0] == old
    again = lookup()
    saved = json.loads(export_json(report(db, again)))["alerts"][0]["iocs"][0][
        "providers"
    ][0]
    assert saved["cache"] and len(saved["details"]["detections"]) == 2
    assert db.execute("select count(*) from attempts").fetchone()[0] == 2
    assert detail_plan(db, dict(old, handling="restricted")) is None
    assert benchmark_target(db, [], {}) is None
    db.close()
