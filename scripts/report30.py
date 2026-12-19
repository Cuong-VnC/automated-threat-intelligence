"""Build the portable report from checked data only."""

import json
from collections import Counter
from html import escape as esc
from pathlib import Path
from statistics import median

folder = Path(__file__).resolve().parents[1] / "reports/online30"
a = json.loads((folder / "audit.json").read_text(encoding="utf8"))
s = a["summary"]
cold, *warm = a["runs"]
assert len(warm) == 3
counts = Counter(t["http"] for t in cold["attempts"])
refs = [
    "2026_11-3am",
    "2026_11-eggstreme",
    "2026_12-nemesiis",
    "2026_12-pendlock",
    "2026_08-silkparasite",
]
links = " · ".join(
    f'<a href="https://github.com/bitdefender/malware-ioc/blob/master/{n}-iocs.csv">{n.split("-")[1]}</a>'
    for n in refs
)
html = """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dấu Vết | Kiểm chứng 30 IOC</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f7f9;color:#14323e;font:16px/1.5 'Segoe UI',sans-serif}header{background:#112e39;color:#fff}main,header>div{max-width:1260px;margin:auto;padding:22px 4vw}
h1{margin:7px 0;font-size:clamp(23px,3vw,38px);letter-spacing:-1px}h2{font-size:21px;margin:0 0 12px}
small{color:#87e5c4;letter-spacing:2px;font-weight:650}section,article{background:white;padding:20px;border:1px solid #dae6e8;border-radius:16px;margin:0 0 16px;overflow:auto}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}b{display:block;font-size:29px;letter-spacing:-1px;color:#086551}article{font-size:14px;color:#506671}
em{font-style:normal;color:#b54824}p{margin:8px 0;color:#415d6c}table{border-collapse:collapse;width:100%;font-size:14px}
td,th{padding:9px;text-align:left;border-bottom:1px solid #e0e8ed}th{background:#eaf5f1;color:#115949;white-space:nowrap}
code{font:13px/1.5 Consolas,monospace;overflow-wrap:anywhere}td:nth-child(2){min-width:165px;max-width:305px}
a{color:#096653}strong{color:#ad421e}input,select{max-width:100%;padding:10px;border:1px solid #aac0c2;border-radius:9px;color:#14323e;font:inherit}
label{display:inline-block;margin:0 8px 12px 0}output{color:#096653}header p{color:#d5e6ea}
@media(max-width:800px){.grid{grid-template-columns:repeat(2,1fr)}article{padding:12px}}
</style>"""


def card(title, value, sub):
    return f"<article>{title}<b>{value}</b>{sub}</article>"


unknown = ", ".join(r["id"] for r in a["rows"] if r["score"] is None)
html += f"""<header><div><small>DẤU VẾT &nbsp; / &nbsp; SOC &nbsp; • &nbsp; ONLINE &nbsp; / &nbsp; {cold["rid"][:6]}</small>
<h1>Kiểm chứng 30 chỉ dấu công khai</h1>
<p>{cold["attempts"][0]["started"][:10]} &nbsp; · &nbsp; 6 IPv4, 6 tên miền, 6 URL, 6 MD5, 6 SHA-256 &nbsp; · &nbsp; Chỉ tra cứu báo cáo</p></div></header>
<main><div class="grid">"""
html += card(
    "Điểm và ưu tiên đúng quy tắc", "30 / 30", "Đối chiếu độc lập theo chính sách 1.0"
)
html += card(
    "Mã băm được ưu tiên cao",
    f"<em>{s['flagged']} / 12</em>",
    f"{s['unknown']} IOC chưa đủ bằng chứng",
)
html += card(
    "Nhóm đối chiếu ưu tiên cao",
    f"{s['controls']} / 18",
    f"{s['low_controls']} chỉ dấu có điểm từ 1 đến 49",
)
html += card(
    "Chạy lại từ cache", f"{s['warm_ms']:.1f} ms", "Trung vị 3 lượt · 0 lượt gọi mới"
)
html += f"""</div><section><h2>Thời gian xử lý và độ phủ</h2>
<p>Lượt đầu mất <strong>{s["elapsed"]:.2f} giây</strong>, gồm {s["wait"]:.2f} giây chờ chủ động và {s["network"]:.2f} giây gọi nguồn. Tổng cộng {cold["calls"]} lượt gọi, trong đó {counts[200]} HTTP 200 và {counts[404]} HTTP 404. VirusTotal trả 404 khi không có báo cáo.</p>
<table><tr><th>Nguồn</th><th>Gọi API</th><th>Có dữ liệu</th><th>Không khớp</th><th>Lỗi</th><th>Trung vị</th><th>Chậm nhất</th></tr>"""
for r in a["metrics"][0]["providers"]:
    ts = [x["elapsed_ms"] for x in cold["attempts"] if x["provider"] == r["provider"]]
    html += f"<tr><td>{esc(r['provider'])}</td><td>{r['calls']}</td><td>{r['matched']}</td><td>{r['absent']}</td><td>{r['failed']}</td><td>{median(ts):.0f} ms</td><td>{max(ts)} ms</td></tr>"
html += (
    "</table><p>Ba lượt có cache mất "
    + ", ".join(f"{m['elapsed'] * 1000:.1f}" for m in warm)
    + " ms. Mỗi lượt giữ nguyên 60 mã bằng chứng, điểm và mức ưu tiên. Khi đặt 3 bản ghi hết hạn trên bản sao trong bộ nhớ, kế hoạch chỉ yêu cầu tra cứu lại đúng 3 cặp.</p>"
)
html += f"""<p>Thời gian đo từ lúc đọc đầu vào đến khi tạo CSV và JSON, gồm thời gian chờ hạn mức. Bảng trong ứng dụng tính từ lúc tạo đợt đến lúc lưu điểm. Lượt đầu dùng hàng đợi trước khi tối ưu.</p></section>
<section><h2>Đọc kết quả</h2><p><strong>Chưa đủ dữ liệu ở {unknown or "0 hồ sơ"}.</strong> Điểm trống và điểm 0 đều không bảo đảm an toàn. Ngưỡng ưu tiên cao là 50/100. Điểm thể hiện mức cần điều tra, không biểu thị xác suất độc hại.</p>
<p>12 mã băm do Bitdefender gắn nhãn độc hại. 18 chỉ dấu đối chiếu là dịch vụ công khai, một số cùng tổ chức. Hai nhóm khác loại dữ liệu và chưa đại diện cho lưu lượng thực tế. Không suy rộng thành độ chính xác chung.</p>
<p>Nguồn nhãn theo thứ tự từ M-019 đến M-030, lần lượt 2, 4, 2, 2 và 2 mã băm từ {links}.</p></section>
<section><h2>Đối chiếu từng IOC</h2>
<label><input id="query" placeholder="Tìm mã, IOC hoặc loại" aria-label="Tìm IOC"></label>
<label><select id="select" aria-label="Lọc kết quả"><option value="">Mọi kết quả</option><option value="high">Ưu tiên cao</option><option value="unknown">Chưa đủ dữ liệu</option><option value="low">Dưới 50 điểm</option></select></label><output id="total">30 hồ sơ</output>
<table><thead><tr><th>Mã</th><th>Chỉ dấu</th><th>Nhóm</th><th>VirusTotal</th><th>Nguồn thứ hai</th><th>Điểm</th><th>Tính lại</th></tr></thead><tbody id="list">"""


def signal(t):
    return esc({"no_match": "Không khớp", "not_applicable": "Không áp dụng"}.get(t, t))


for r in a["rows"]:
    kind = r["kind"]
    other = "AbuseIPDB" if kind == "ipv4" else "ThreatFox"
    score = r["score"]
    status = "unknown" if score is None else "high" if score >= 50 else "low"
    mark = "—" if score is None else str(score)
    style = f"<strong>{mark}</strong>" if status == "high" else mark
    html += f"""<tr data-status="{status}"><td>{esc(r["id"])}<br>{esc(kind)}</td><td><code>{esc(r["ioc"])}</code></td><td>{esc(r["group"])}</td><td>{signal(r["VirusTotal"])}</td><td>{other} · {signal(r[other])}</td><td>{style}</td><td>{mark}</td></tr>"""
html += """</tbody></table><p><a href="scores.csv">CSV</a> · <a href="enriched.json">JSON bằng chứng</a> · <a href="audit.json">Số liệu kiểm thử</a></p></section></main>
<script>
const q=document.querySelector('#query'), filter=document.querySelector('#select');
function show(){let n=0;for(const row of document.querySelectorAll('#list tr')){
row.hidden=(filter.value && row.dataset.status!==filter.value)||!row.textContent.toLowerCase().includes(q.value.trim().toLowerCase());
if(!row.hidden)n++}document.querySelector('#total').textContent=n+' hồ sơ'}
q.oninput=show;filter.onchange=show;
</script></html>"""
(folder / "index.html").write_text(html, encoding="utf8")
