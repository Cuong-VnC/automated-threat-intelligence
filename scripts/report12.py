"""Portable benchmark report built from verified, pseudonymised observations."""

import json
from html import escape
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "reports/v12"


def read(key):
    return json.loads((root / (key + ".json")).read_text(encoding="utf8"))


def pct(n):
    return "—" if n is None else f"{100 * n:.2f}%".replace(".", ",")


def cells(name, d):
    return (
        "<tr><th>"
        + escape(name)
        + "</th>"
        + "".join(f"<td>{d[k]}</td>" for k in ["TP", "FP", "FN", "TN", "unknown"])
        + "".join(f"<td>{pct(d[k])}</td>" for k in ["precision", "recall", "f1"])
        + "</tr>"
    )


def table(rows):
    return (
        '<div class="scroll"><table><thead><tr><th>Nhóm</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Chưa có điểm</th><th>Precision</th><th>Recall</th><th>F1-score</th></tr></thead><tbody>'
        + rows
        + "</tbody></table></div>"
    )


def create():
    local = read("results")
    hybrid = read("hybrid")
    assert local["version"] == hybrid["version"] and local["corpus"] == hybrid["corpus"]
    stats = hybrid["stats"]
    calls = hybrid["api_calls"]
    bad = sum(v.get("unavailable", 0) for v in hybrid["status"].values())
    unknown_pos = sum(r["label"] and r["score"] is None for r in hybrid["rows"])
    html = """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dấu Vết · Kết quả 300 IOC</title><style>
*{box-sizing:border-box}body{background:#f6f8fa;color:#173346;margin:0;font:15px/1.55 "Segoe UI",sans-serif}
header{background:#112e39;color:white}header div,main{max-width:1240px;margin:auto;padding:24px 4vw}header small{color:#80eac0;letter-spacing:1.7px}
h1{margin:6px 0;font-size:32px}h2{margin:0 0 12px;font-size:19px}
article,.tile{background:white;padding:19px;border:1px solid #dce5eb;border-radius:14px;margin-bottom:15px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.tile{color:#536b79}.tile b{display:block;font-size:29px;color:#116254}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;white-space:nowrap}td,th{border-bottom:1px solid #e8eef2;text-align:right;padding:8px 10px}th:first-child,td:first-child{text-align:left}
thead tr{background:#eef7f3;color:#126457}a{color:#076653}p{color:#425c6b;margin:8px 0}td{font-variant-numeric:tabular-nums}
input,select{max-width:100%;padding:9px;border:1px solid #ccdbe1;border-radius:6px;font:inherit;margin:0 6px 10px 0}
.FP,.FN{color:#a54b1b}.TP{color:#0e7056}output{font-weight:bold;color:#126457}
@media(max-width:760px){.grid{grid-template-columns:1fr 1fr;gap:6px}.tile{padding:10px}}
</style>"""
    html += f"""<header><div><small>DẤU VẾT &nbsp; / &nbsp; v1.2</small><h1>Kết quả kiểm thử 300 IOC</h1>
{hybrid["created"][:10]} &nbsp; · &nbsp; 150 mẫu rủi ro, 150 mẫu đối chiếu &nbsp; · &nbsp; Ngưỡng cảnh báo từ 50 điểm</div></header>
<main><div class="grid">"""
    for label, val in [
        ("Precision", pct(stats["precision"])),
        ("Recall", pct(stats["recall"])),
        ("F1-score", pct(stats["f1"])),
        ("Phát hiện", str(stats["TP"]) + " / 150"),
    ]:
        html += f'<div class="tile">{label}<b>{val}</b></div>'
    html += "</div><article><h2>So sánh trên cùng bộ dữ liệu</h2>" + table(
        cells("Cục bộ", local["stats"]) + cells("Cục bộ + API", stats)
    )
    html += f"""<p>Trong {stats["FN"]} mẫu rủi ro chưa cảnh báo, {unknown_pos} mẫu thiếu điểm và {stats["FN"] - unknown_pos} mẫu dưới ngưỡng. Có {stats["FP"]} cảnh báo trong nhóm đối chiếu. Trường hợp thiếu điểm tính là không cảnh báo khi lập bảng, vẫn giữ trạng thái chưa rõ trong ứng dụng.</p></article>
<article><h2>Đối chiếu cục bộ kết hợp API</h2>"""
    html += table("".join(cells(k.upper(), v) for k, v in hybrid["by_kind"].items()))
    html += f"""<p>Thời gian đối chiếu cục bộ là {local["elapsed"] * 1000:.0f} ms khi chỉ mục đã nạp. Lượt kết hợp mất {hybrid["elapsed"] / 60:.1f} phút, gồm thời gian chờ hạn mức. Số lượt gọi thực tế gồm VirusTotal {calls.get("VirusTotal", 0)}, AbuseIPDB {calls.get("AbuseIPDB", 0)} và ThreatFox {calls.get("ThreatFox", 0)}. Có {bad} kết quả nguồn không khả dụng.</p>
<p>Tra VirusTotal khi chưa khớp cục bộ. IP dùng thêm AbuseIPDB, tên miền dùng thêm ThreatFox. Không sử dụng ThreatFox cho URL và mã băm trong đợt này.</p></article>
<article><h2>Dữ liệu và cách tính</h2><p>Bộ nhãn dương gồm IP bị báo cáo trên <a href="https://www.blocklist.de/en/export.html">Blocklist.de</a>, URL và tên miền gốc từ <a href="https://github.com/openphish/public_feed">OpenPhish</a>, mã băm có nhãn malicious của <a href="https://github.com/bitdefender/malware-ioc">Bitdefender</a>. Nhóm đối chiếu gồm IP GitHub, website công khai và mã băm gói PyPI. Các nhãn này là chỉ báo tham chiếu, có thể sai và không đại diện cho tỉ lệ rủi ro ngoài thực tế.</p>
<p>Chỉ mục sử dụng <a href="https://github.com/stamparm/ipsum">IPsum mức 3</a>, <a href="https://github.com/romainmarcoux/malicious-hash">Romain Marcoux</a> và <a href="https://github.com/Sky-ey/mirror-phishtank">bản sao PhishTank</a>. Nguồn tổng hợp hoặc API có thể dùng chung dữ liệu gốc với nguồn nhãn.</p>
<p>Precision = TP / (TP + FP) &nbsp; · &nbsp; Recall = TP / (TP + FN) &nbsp; · &nbsp; F1 = 2TP / (2TP + FP + FN). Dấu gạch ngang biểu thị mẫu số bằng 0.</p></article>
<article><h2>Chi tiết từng mẫu</h2>
<p><a href="hybrid.csv">CSV kết hợp</a> · <a href="results.csv">CSV cục bộ</a> · <a href="hybrid.json">JSON</a></p>
<input aria-label="Tìm mã" id="q" placeholder="Mã hoặc nguồn nhãn">
<select aria-label="Loại IOC" id="type"><option value="">Tất cả loại</option>"""
    for k in hybrid["by_kind"]:
        html += f'<option value="{k}">{k.upper()}</option>'
    html += '</select><select aria-label="Kết quả" id="outcome"><option value="">Tất cả kết quả</option><option>TP</option><option>FP</option><option>FN</option><option>TN</option></select><output id="total">300 IOC</output><div class="scroll"><table><thead><tr><th>Mã</th><th>Loại</th><th>Nguồn nhãn</th><th>Nhãn</th><th>Cục bộ</th><th>Kết hợp</th><th>Kết quả</th></tr></thead><tbody id="rows">'
    for r in hybrid["rows"]:
        vals = [
            r["id"],
            r["kind"].upper(),
            r["source"],
            "Rủi ro" if r["label"] else "Đối chiếu",
            r["local_score"],
            r["score"],
            r["result"],
        ]
        html += (
            f'<tr class="{r["result"]}" data-kind="{r["kind"]}">'
            + "".join(
                "<td>" + (escape(str(v)) if v is not None else "—") + "</td>"
                for v in vals
            )
            + "</tr>"
        )
    html += """</tbody></table></div></article></main><script>
const one=x=>document.getElementById(x),typeEl=one('type'),outcome=one('outcome'),q=one('q');
function filter(){let n=0;for(const r of one('rows').rows){
r.hidden=(typeEl.value&&r.dataset.kind!==typeEl.value)||(outcome.value&&r.className!==outcome.value)||!r.textContent.toLowerCase().includes(q.value.trim().toLowerCase());
if(!r.hidden)n++}one('total').textContent=n+' IOC'}
q.oninput=filter;typeEl.onchange=outcome.onchange=filter;
</script></html>"""
    (root / "index.html").write_text(html, encoding="utf8")


if __name__ == "__main__":
    create()
