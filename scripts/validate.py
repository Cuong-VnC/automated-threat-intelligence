"""Reproducible offline integration run. All generated outputs are local."""

from pathlib import Path
from time import perf_counter
from statistics import median
import hashlib
import csv
import socket
import sys
import io

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.inputs import ROOT, SAMPLES, parse, unique
from src.engine import connect, execute, one
from src.export import report, export_json, export_csv


def deny(*args, **kwargs):
    raise AssertionError("Unexpected network use")


def run():
    socket.socket.connect = deny
    socket.getaddrinfo = deny
    out = ROOT / "local/validation"
    out.mkdir(parents=True, exist_ok=True)
    parent = ROOT.parent / "windows-threat-hunting" / "reports" / "runs"
    release = parent / "portfolio-release-demo" / "alerts.json"
    files = [release if release.exists() else SAMPLES / "alerts.json"]
    suites = sorted(parent.glob("validation-*"))
    if suites:
        files += sorted(suites[-1].glob("*/alerts.json"))
    summary = []
    hashes = []
    db = connect(":memory:")
    for j, path in enumerate(files):
        raw = path.read_bytes()
        hashes.append((path.parent.name, hashlib.sha256(raw).hexdigest()))
        p = parse(raw)
        doc = report(db, execute(db, p, new_version=True))
        assert [a["alert_id"] for a in doc["alerts"]] == [
            a["alert_id"] for a in p["alerts"]
        ]
        assert [a["evidence_ids"] for a in doc["alerts"]] == [
            a["evidence_ids"] for a in p["alerts"]
        ]
        assert all(a["level"] == a["suggested_priority"] for a in doc["alerts"])
        lines = (
            len(list(csv.reader(io.StringIO(export_csv(doc).decode("utf-8-sig"))))) - 1
        )
        summary.append(
            (
                path.parent.name,
                len(p["alerts"]),
                sum(len(a["items"]) for a in p["alerts"]),
                doc["count"],
                lines,
            )
        )
        if j == 0:
            assert lines == 6 and doc["count"] == 5
            (out / "project1.enriched_alerts.json").write_bytes(export_json(doc))
            (out / "project1.csv").write_bytes(export_csv(doc))
    raw = (SAMPLES / "ioc30.txt").read_bytes()
    times = {"cold": [], "warm": []}
    for n in range(3):
        bench = connect(":memory:")
        for mode in times:
            start = perf_counter()
            p = parse(raw, True, True)
            rid = execute(bench, p)
            doc = report(bench, rid)
            js, cs = export_json(doc), export_csv(doc)
            elapsed = (perf_counter() - start) * 1000
            times[mode].append(round(elapsed, 2))
            assert doc["count"] == 30 and len(unique(p)) == 20
            checks = one(
                bench,
                "SELECT count(*),sum(cache_hit) FROM checks WHERE run_id=? AND state='done'",
                rid,
            )
            assert tuple(checks) == (40, 40 if mode == "warm" else 0)
            assert one(bench, "SELECT count(*) FROM attempts")[0] == 40
            if n == 0 and mode == "cold":
                (out / "enriched_alerts.json").write_bytes(js)
                (out / "ioc30.csv").write_bytes(cs)
                scores = [a["assessment"]["score"] for a in doc["alerts"]]
                print(scores)
                assert (
                    scores
                    == [
                        95,
                        50,
                        0,
                        None,
                        100,
                        75,
                        0,
                        None,
                        100,
                        20,
                        0,
                        None,
                        65,
                        20,
                        0,
                        None,
                        80,
                        20,
                        0,
                        None,
                        95,
                        100,
                        0,
                        20,
                    ]
                    + [None] * 6
                )
        bench.close()
    print(summary, times)
    md = "# Kết quả chạy ngoại tuyến\n\n| Đầu vào Project 1 | Cảnh báo | IOC | JSON | CSV |\n|---|---:|---:|---:|---:|\n"
    for row in summary:
        md += "| " + " | ".join(map(str, row)) + " |\n"
    md += "\nBảo toàn mã cảnh báo, mã bằng chứng và mức gốc. Không gọi mạng. Bộ 30 dòng có 20 chỉ dấu riêng, 4 dòng trùng, 3 dòng sai và 3 dòng hạn chế. Cả 30 điểm khớp kỳ vọng của bộ mô phỏng. Không suy ra độ chính xác trên dữ liệu thực.\n\n"
    md += "| Cache | Ba lần chạy (ms) | Trung vị (ms) | Lượt nguồn giả lập mỗi đợt | Trúng cache |\n|---|---|---:|---:|---:|\n"
    for k, v in times.items():
        md += f"| {k} | {v} | {median(v):.2f} | {40 if k == 'cold' else 0} | {0 if k == 'cold' else 40}/40 |\n"
    md += "\nĐo từ đọc nội dung đã nạp trong bộ nhớ tới kết xuất JSON và CSV, dùng SQLite trong bộ nhớ. Không gồm mở trình duyệt, tốc độ mạng hay ghi ra đĩa. Chưa đo thao tác người thật hoặc API thật.\n"
    md += "\n## Đối chiếu tệp nguồn\n\n" + "".join(
        f"- {case} — {sha}\n" for case, sha in hashes
    )
    (out / "validation.md").write_text(md, encoding="utf8")


if __name__ == "__main__":
    run()
