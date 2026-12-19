"""Self-contained results. No network, raw indicators, raw API bodies or API keys."""

import json
import sys
from datetime import datetime
from html import escape
from pathlib import Path

dest = Path(__file__).resolve().parents[1] / "reports/v13"
snapshot = "--snapshot" in sys.argv
partial = "--partial" in sys.argv or snapshot
source = (
    dest / "online150.json"
    if snapshot
    else (
        dest.parents[1] / "local/online-v13/progress.json"
        if partial
        else dest / "online300.json"
    )
)
data = json.loads(source.read_text(encoding="utf8"))
n = len(data["rows"])
positive = sum(r["label"] for r in data["rows"])
title = (
    f"Kiểm thử trực tuyến · {n} IOC"
    if snapshot
    else f"Tiến độ tạm thời · {n}/300 IOC"
    if partial
    else "Kiểm thử 300 IOC trực tuyến"
)
a = data["stats"]
summary = data["summary"]
assert n == a["n"] and (partial or (n == 300 and summary["bad"] == 0))


def fmt(v):
    return "—" if v is None else f"{v * 100:.1f}%".replace(".", ",")


def day(t):
    return datetime.fromisoformat(t).astimezone().strftime("%d/%m/%Y %H:%M")


def cell(v):
    return "<td>" + escape(str(v if v is not None else "—")) + "</td>"


def table(cols, rows):
    return (
        '<div class="scroll"><table><thead><tr>'
        + "".join("<th>" + x + "</th>" for x in cols.split("|"))
        + "</tr></thead><tbody>"
        + "".join("<tr>" + "".join(cell(v) for v in row) + "</tr>" for row in rows)
        + "</tbody></table></div>"
    )


def status(p):
    if not p:
        return "—"
    return (
        "Không thấy"
        if p["status"] == "no_match"
        else "Quá hạn"
        if p["stale"]
        else "+" + str(p["points"]) + " điểm"
    )


html = """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dấu Vết · Kiểm thử Online v1.3</title>
<style>
*{box-sizing:border-box}body{margin:0;color:#153144;background:#f3f7f7;font:15px/1.55 'Segoe UI',sans-serif}header{background:#102f38;color:#fff;padding:32px 6% 40px}header small{color:#79e3c1;font-weight:700;letter-spacing:2px}
h1{font-size:clamp(27px,4vw,44px);margin:12px 0;line-height:1.2;letter-spacing:-1.4px}header p{margin:6px 0;color:#d2e3e6}
main{width:min(88%,1190px);margin:24px auto 60px}h2{font-size:22px;letter-spacing:-.4px;margin:30px 0 12px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
section,.scroll,select,input{background:white;border:1px solid #d9e7e6;border-radius:14px}section{padding:16px 20px;color:#4d6572}section b{display:block;font-size:30px;color:#076552}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;white-space:nowrap;font-variant-numeric:tabular-nums}
th,td{padding:11px 16px;text-align:right;border-bottom:1px solid #e6edef}th:first-child,td:first-child{text-align:left;font-weight:650}th{background:#e1f0eb;color:#185a4e;font-size:14px;position:sticky;top:0}tr:hover td{background:#effbf7}
main p{color:#486371;max-width:950px}select,input{padding:10px 14px;font:inherit;color:inherit;margin:0 6px 10px 0}#all .scroll{max-height:580px}
output{font-weight:600;color:#0b6753}footer{margin-top:28px;color:#536976;font-size:13px;overflow-wrap:anywhere}
@media print{#all .scroll{max-height:none}.scroll{overflow:visible}td,th{font-size:9px;padding:5px}input,select{display:none}}
</style>"""
html += f"""<header><small>DẤU VẾT　 /　 SOC　 /　 V1.3</small>
<h1>{title}</h1>
<p>{day(min(b["created"] for b in data["batches"]))} – {day(max(b["finished"] for b in data["batches"]))} · Giờ Việt Nam</p>
<p>{2 * n} cặp IOC và nguồn · {data["calls"]} lượt gọi API · {len(data["rechecks"])} lượt kiểm tra lại IOC · Không dùng cache</p></header><main>"""
html += (
    '<div class="metrics">'
    + "".join(
        f"<section>{k}<b>{v}</b></section>"
        for k, v in [
            ("Hồ sơ đã kiểm tra", f"{n}/300"),
            ("Sai lệch còn lại", summary["bad"]),
            ("Precision", fmt(a["precision"])),
            ("Recall", fmt(a["recall"])),
            ("F1-score", fmt(a["f1"])),
        ]
    )
    + "</div>"
)
html += "<h2>Đối chiếu chi tiết từng nguồn</h2>"
html += table(
    "Nguồn|Đã tra|Có báo cáo|Không tìm thấy|Quá 30 ngày|Lỗi|Lượt gọi|Trung vị (ms)",
    [
        (
            s,
            p["total"],
            p["reports"],
            p["no_match"],
            p["stale"],
            p["errors"],
            p["attempts"],
            p["median_ms"],
        )
        for s, p in data["providers"].items()
    ],
)
html += f"""<p>Đã kiểm tra {summary["ui"]} điều kiện trên màn hình chi tiết, gồm {summary["flags"]} dòng cảnh báo công cụ. VirusTotal có loại tệp ở {summary["files"]} hồ sơ và nhãn đe dọa tổng hợp ở {summary["labels"]} hồ sơ. Các con số có thể gồm cả hai mã băm của cùng một tệp.</p>
<p>VirusTotal áp dụng cho cả 5 loại. AbuseIPDB áp dụng cho IPv4. ThreatFox tra tên miền, URL và liên hệ qua mã băm. Kết quả quá 30 ngày nằm trong số báo cáo đã nhận và không được cộng điểm. Không tìm thấy báo cáo chưa đủ để kết luận an toàn.</p>"""
if not data["providers"]["ThreatFox"]["reports"]:
    html += "<p>ThreatFox không trả về bản ghi khớp trong bộ này. Chỉ xác minh được trạng thái không tìm thấy trên API thật. Các trường khi có kết quả được kiểm tra riêng bằng dữ liệu kiểm thử.</p>"
html += "<h2>Khả năng phát hiện ở ngưỡng 50 điểm</h2>"
html += table(
    "Loại IOC|TP|FP|FN|TN|Chưa có điểm|Precision|Recall|F1-score",
    [
        (
            k.upper(),
            p["TP"],
            p["FP"],
            p["FN"],
            p["TN"],
            p["unknown"],
            fmt(p["precision"]),
            fmt(p["recall"]),
            fmt(p["f1"]),
        )
        for k, p in [*data["by_kind"].items(), ("Tổng", a)]
    ],
)
html += f"""<p>Đã kiểm tra {positive} mẫu rủi ro và {n - positive} mẫu đối chiếu. {a["unknown"]} IOC chưa có điểm được tính là không cảnh báo khi tính chỉ số. Nhãn từ các danh sách công khai có thể thay đổi theo thời gian. Kết quả chỉ phản ánh bộ mẫu này.</p>
<h2>Kết quả từng IOC</h2><input type="search" id="key" placeholder="Tìm mã D001…" aria-label="Mã IOC">
<select id="kind" aria-label="Loại IOC"><option value="">Mọi loại IOC</option>"""
html += (
    "".join(f"<option>{k.upper()}</option>" for k in data["by_kind"])
    + '</select><select id="res" aria-label="Kết quả"><option value="">Mọi kết quả</option><option>TP</option><option>FP</option><option>FN</option><option>TN</option></select> <output>300 hồ sơ</output><div id="all">'
)
html += table(
    "Mã|Loại|Nhãn|Điểm|Kết quả|VirusTotal|AbuseIPDB|ThreatFox|Dòng cảnh báo|Đợt",
    [
        (
            r["id"],
            r["kind"].upper(),
            "Rủi ro" if r["label"] else "Đối chiếu",
            r["score"],
            r["result"],
            *(status(r["providers"].get(s)) for s in data["providers"]),
            r["flags"],
            r["batch"],
        )
        for r in data["rows"]
    ],
)
html += "</div><p>Dấu gạch ngang ở cột nguồn nghĩa là nguồn đó không áp dụng. Điểm hiển thị theo từng nguồn trước khi giới hạn điểm tổng ở 100.</p>"
html += (
    "<footer>SHA-256 của bộ dữ liệu tham chiếu · "
    + escape(data["corpus"])
    + "</footer></main>"
)
html += """<script>
const $=q=>document.querySelector(q)
function filter(){
 let n=0
 for(const row of document.querySelectorAll('#all tbody tr')){
   let c=row.cells
   row.hidden=!c[0].textContent.includes($('#key').value.trim().toUpperCase())||!c[1].textContent.includes($('#kind').value)||!c[4].textContent.includes($('#res').value)
   if(!row.hidden)n++
 }
 $('output').textContent=n+' hồ sơ'
}
filter()
document.addEventListener('input',filter)
</script></html>"""
(
    dest
    / (
        "online150.html"
        if snapshot
        else "progress150.html"
        if partial
        else "online300.html"
    )
).write_text(html.replace("<output>300 hồ sơ", f"<output>{n} hồ sơ"), encoding="utf8")
