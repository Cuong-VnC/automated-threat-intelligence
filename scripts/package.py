"""Build a self-contained screenshot review and a scoped source archive."""

import base64
import html
import json
import posixpath
import re
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

root = Path(__file__).resolve().parents[1]
screens = [
    (
        "v14-ioc",
        "Phân tích IOC",
        "D120 · Kiểm tra bằng chứng trái chiều trên một địa chỉ CDN",
    ),
    ("v14-threshold45", "Thử ngưỡng", "So sánh ngưỡng 45 và 50 trên cùng 150 hồ sơ"),
    ("v14-study", "Tình huống", "Phân tích nguyên nhân cảnh báo nhầm"),
    (
        "v14-investigation",
        "Điều tra log",
        "Ba sự kiện Windows từ dữ liệu huấn luyện Project 1",
    ),
    ("v14-report", "Báo cáo", "Chọn hai hoặc ba sự kiện để xuất Markdown"),
    (
        "v14-performance",
        "Ngưỡng gốc",
        "Ngưỡng 50 trên 150 IOC · Phân biệt hồ sơ thiếu điểm và hồ sơ dưới ngưỡng",
    ),
    (
        "v14-evaluation",
        "Đánh giá",
        "Kết quả Online được lưu từ v1.3 để đối chiếu với các phương pháp trước đó",
    ),
    ("v14-import", "Nhập dữ liệu", "Bộ 30 dòng có sẵn để thực hành ngoại tuyến"),
    (
        "v14-queue",
        "Hàng đợi",
        "Kiểm tra mức ưu tiên, trạng thái bằng chứng và hồ sơ cần xem lại",
    ),
    (
        "v14-alert",
        "Cảnh báo Project 1",
        "Đánh giá ngữ cảnh sự kiện khi không có IOC đủ điều kiện tra cứu",
    ),
    ("v14-history", "Lịch sử", "Xem lại các đợt phân tích trên máy"),
    ("v14-sources", "Nguồn tra cứu", "Trạng thái cấu hình trên máy mới"),
]
gallery = [
    "# Dấu Vết v1.4 · Giao diện",
    "Ảnh chụp từ bản chạy cục bộ không có khóa API. [Kịch bản demo](Demo.md) · [Quay về README](../README.md)",
]
for i, (name, title, caption) in enumerate(screens, 1):
    gallery.extend(
        (f"## {i:02} · {title}", caption, f"![{title}](../screenshots/{name}.png)")
    )
(root / "docs/Screenshots.md").write_text(
    "\n\n".join(gallery) + "\n", encoding="utf8", newline="\n"
)
doc = """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dấu Vết – Project 2</title><style>
body{margin:0;background:#f3f6fa;color:#112e39;font:16px/1.55 'Segoe UI',sans-serif}header{background:#112e39;color:white;padding:32px 6%}h1{font-size:clamp(25px,4vw,46px);letter-spacing:-1.5px;line-height:1.2;margin:12px 0}small{color:#8ee8cd;letter-spacing:2px}
nav{display:flex;gap:6px;background:white;padding:12px 5%;position:sticky;top:0;overflow-x:auto;border-bottom:1px solid #dfe6eb}
a{color:#086b55;text-decoration:none;font-weight:600;white-space:nowrap;padding:6px 13px;border-radius:10px}a:hover{background:#e6f5ed}
section{max-width:1240px;width:89%;margin:36px auto 68px;scroll-margin-top:95px}h2{font-size:26px;margin-bottom:0}
img{width:100%;display:block;border-radius:16px;border:1px solid #dde5ea;box-shadow:0 8px 24px #2540520d}
p{margin:6px 0 18px;color:#506579}header p{color:#d4e8ec;margin:10px 0}
</style><header><small>PROJECT 02 / SOC</small><h1>Dấu Vết · Tra cứu IOC</h1>
<p>v1.4 · Phân tích SOC và điều tra log</p></header><nav>"""
doc += (
    "".join(
        f'<a href="#s{i}">{i:02} {title}</a>'
        for i, (_, title, _) in enumerate(screens, 1)
    )
    + "</nav>"
)
for i, (name, title, caption) in enumerate(screens, 1):
    data = base64.b64encode(
        (root / "screenshots" / f"{name}.png").read_bytes()
    ).decode()
    doc += f'<section id="s{i}"><h2>{i:02}　{title}</h2><p>{html.escape(caption)}</p><img alt="{title}" src="data:image/png;base64,{data}"></section>'
(root / "Giao-dien-Project-2.html").write_text(doc + "</html>", encoding="utf8")
files = [
    ".env.example",
    ".gitignore",
    ".gitattributes",
    ".github/workflows/tests.yml",
    "SECURITY.md",
    ".streamlit/config.toml",
    "app.py",
    "pytest.ini",
    "requirements.txt",
    "requirements-dev.txt",
    "README.md",
    "Project-2-De-xuat-duyet.md",
    "Giao-dien-Project-2.html",
]
for glob in [
    "assets/*.css",
    "config/*.*",
    "data/samples/*.*",
    "docs/*.*",
    "scripts/*.py",
    "scripts/*.ps1",
    "src/*.py",
    "tests/*.py",
    "screenshots/v14-*.png",
]:
    files.extend(p.relative_to(root).as_posix() for p in root.glob(glob))
files.extend(
    "reports/" + n
    for n in [
        "enriched_alerts.json",
        "ioc30.csv",
        "project1.enriched_alerts.json",
        "project1.csv",
        "validation.md",
        "QA.md",
    ]
)
for name in ["scores.csv", "enriched.json", "audit.json", "index.html"]:
    files.append("reports/online30/" + name)
for name in ["results.json", "results.csv", "hybrid.csv", "hybrid.json", "index.html"]:
    files.append("reports/v12/" + name)
files.extend(["reports/v13/M-002.html", "reports/v13/checks.json"])
files.extend(
    "reports/v14/" + f
    for f in ("Nghien-cuu-IOC.md", "Dieu-tra-3-log.md", "evidence.json")
)
files.extend("reports/v13/online150." + ext for ext in ("json", "csv", "html"))
files = [
    n
    for n in files
    if n not in {"scripts/ui_check.py", "scripts/ui_online.py", "scripts/ui12.py"}
]
assert len(files) == len(set(files))
from dotenv import dotenv_values

keys = dotenv_values(root / ".env")
for n in files:
    path = root / n
    if path.is_symlink() or not path.resolve().is_relative_to(root):
        raise RuntimeError("External file")
    data = path.read_bytes()
    if n.endswith(".md"):
        for link in re.findall(r"\]\(([^()]+?)\)", data.decode("utf8")):
            if link.startswith(("https://", "http://", "#")):
                continue
            target_path = posixpath.normpath(
                posixpath.join(posixpath.dirname(n), link.split("#")[0])
            )
            if target_path not in files:
                raise RuntimeError(f"Missing link {n} -> {target_path}")
    if any(
        keys.get(k) and keys[k].encode() in data
        for k in ["VT_API_KEY", "ABUSEIPDB_KEY", "THREATFOX_KEY"]
    ):
        raise RuntimeError("Unsafe file")
target = root.parent / "Project-2-GitHub-v1.4.zip"
with ZipFile(target, "w", compression=ZIP_DEFLATED) as z:
    for n in sorted(files):
        z.write(root / n, "automated-threat-intelligence/" + n)
with ZipFile(target) as z:
    assert z.testzip() is None
    assert not any(
        n.endswith((".env", ".sqlite", ".log")) or "/local/" in n for n in z.namelist()
    )
    assert (
        json.loads(
            z.read("automated-threat-intelligence/reports/enriched_alerts.json")
        )["count"]
        == 30
    )
    assert (
        len(
            json.loads(
                z.read("automated-threat-intelligence/reports/v13/online150.json")
            )["rows"]
        )
        == 150
    )
    for key in ["results", "hybrid"]:
        data = json.loads(
            z.read("automated-threat-intelligence/reports/v12/" + key + ".json")
        )
        assert len(data["rows"]) == 300
    print(len(z.namelist()), target.stat().st_size)
