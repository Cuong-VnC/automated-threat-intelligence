"""Replay prior decisions at their original timestamps. Export a portable public example."""

import json
import sqlite3
import sys
from datetime import datetime
from html import escape
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import engine
from src.eval12 import classify, measures
from src.export import report
from src.history13 import benchmark_target
from src.inputs import ROOT


def main():
    db = sqlite3.connect((ROOT / "local/soc.sqlite").as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    batch = json.loads((ROOT / "reports/v12/hybrid.json").read_text(encoding="utf8"))
    rows = []
    for ref in batch["rows"]:
        rid, sid = benchmark_target(db, batch["batches"], ref)
        res = engine.one(
            db,
            "SELECT leading_indicator_id,priority,finished FROM alert_scores s JOIN runs r ON r.id=s.run_id WHERE s.id=?",
            sid,
        )
        when = datetime.fromisoformat(res["finished"])

        class ReplayClock(datetime):
            @classmethod
            def now(cls, tz=None, instant=when):
                return instant.astimezone(tz)

        evidence = engine.evidence(db, rid, res["leading_indicator_id"])
        with patch.object(engine, "datetime", ReplayClock):
            checked = engine.evaluate(evidence)
        assert checked["score"] == ref["score"]
        assert res["priority"] == engine.priority(
            None, checked["score"], checked["direct"]
        )
        rows.append(
            {
                "score": checked["score"],
                "result": classify(ref["label"], checked["score"]),
            }
        )
    assert len(rows) == 300 and measures(rows) == batch["stats"]
    path = ROOT / "reports/v13"
    path.mkdir(exist_ok=True)
    trial = json.loads((ROOT / "local/check13.json").read_text(encoding="utf8"))
    full = report(db, trial["id"])
    sample = full["alerts"][1]
    corrected = ROOT / "local/online-v13/md51-fix1.id"
    if corrected.is_file():
        updated = report(db, corrected.read_text().strip())
        sample = next(
            a
            for a in updated["alerts"]
            if a["iocs"][0]["display"] == sample["iocs"][0]["display"]
        )
    provider = next(
        r for r in sample["iocs"][0]["providers"] if r["provider"] == "VirusTotal"
    )
    details = provider["details"]
    assert details["md5"] == "7c245595bc97373754cc5b453b3fed2b"
    signals = details["detections"]
    assert len(signals) == trial["example"]["detections"]
    records = engine.allrows(
        db,
        "SELECT provider,count(*) n FROM checks JOIN attempts ON checks.id=attempts.check_id WHERE run_id=? GROUP BY provider",
        trial["id"],
    )
    trial.update(
        replay=measures(rows), provider_calls={x["provider"]: x["n"] for x in records}
    )
    (path / "checks.json").write_text(json.dumps(trial, indent=2), encoding="utf8")
    # Only public summary fields, no raw response or IOC links.
    doc = """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dấu Vết · M-002</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f7f9;color:#163449;font:15px/1.5 "Segoe UI",sans-serif}
main,header>div{max-width:1100px;margin:auto;padding:24px 4vw}header{background:#112e39;color:white}small{color:#81e0ba;letter-spacing:2px}h1{font-size:26px;overflow-wrap:anywhere;margin:8px 0}h2{font-size:20px;margin:0 0 12px}
article{background:white;padding:20px;border:1px solid #dee8ed;border-radius:14px;margin-bottom:15px}section{display:grid;grid-template-columns:2fr 1fr 1fr;gap:12px}section div{background:#eef6f4;border-radius:9px;padding:14px;color:#496673}b{display:block;color:#135744;font-size:17px;overflow-wrap:anywhere}
table{margin-top:16px;width:100%;border-collapse:collapse;text-align:left}td,th{padding:10px;border-bottom:1px solid #e1e9ed;overflow-wrap:anywhere}th{background:#eaf1f4;position:sticky;top:0}td:nth-child(2){color:#a1243d;white-space:nowrap}td:last-child,code{font:14px Consolas,monospace;overflow-wrap:anywhere}
input{padding:10px;border-radius:7px;border:1px solid #adc3c8;width:60%;font:inherit}output{margin-left:12px;color:#116555}p{color:#4b6573}
@media(max-width:650px){section{grid-template-columns:1fr}article{padding:10px}td,th{padding:6px;font-size:12px}table{table-layout:fixed}}
</style>"""
    dt = (
        datetime.fromisoformat(provider["observed"])
        .astimezone()
        .strftime("%d/%m/%Y %H:%M")
    )
    doc += f"""<header><div><small>DẤU VẾT / v1.3 / M-002</small><h1>{details["md5"]}</h1>MD5 · {sample["assessment"]["score"]}/100 điểm · Mức cao</div></header>
<main><article><h2>VirusTotal</h2><section><div>Nhãn đề xuất<b>{escape(details["threat_label"])}</b></div><div>Loại tệp<b>{escape(details["file_type"])}</b></div><div>Dung lượng<b>{details["size"] / 1048576:.2f} MiB</b></div></section>
<p>Phân tích {dt} · {details["stats"]["malicious"]} công cụ báo độc hại · {details["stats"]["suspicious"]} nghi vấn</p>
<code>SHA-256 &nbsp; {details["sha256"]}</code></article>
<article><h2>Công cụ cảnh báo</h2><input id="q" placeholder="Tìm công cụ hoặc tên phát hiện" aria-label="Tìm kiếm"><output id="total">{len(signals)} kết quả</output>
<table><thead><tr><th>Công cụ</th><th>Đánh giá</th><th>Tên phát hiện</th></tr></thead><tbody id="list">"""
    for r in signals:
        tag = "Độc hại" if r["category"] == "malicious" else "Nghi vấn"
        doc += f"<tr><td>{escape(r['engine'])}</td><td>{tag}</td><td>{escape(r.get('result', '—'))}</td></tr>"
    doc += "</tbody></table></article><article><h2>Nguồn khác</h2>"
    for r in sample["iocs"][0]["providers"]:
        if r["provider"] != "VirusTotal" and r["status"] == "no_match":
            doc += (
                f"<p>{escape(r.get('list_source', r['provider']))} · Không tìm thấy</p>"
            )
    doc += """</article></main><script>
const q=document.querySelector('#q');q.oninput=()=>{let n=0;for(const row of document.querySelectorAll('#list tr')){
row.hidden=!row.textContent.toLowerCase().includes(q.value.toLowerCase().trim());if(!row.hidden)n++}
document.querySelector('#total').textContent=n+' kết quả'}</script></html>"""
    (path / "M-002.html").write_text(doc, encoding="utf8")
    print(
        "Replayed", len(rows), "unchanged decisions. Example:", len(signals), "engines"
    )
    db.close()


if __name__ == "__main__":
    main()
