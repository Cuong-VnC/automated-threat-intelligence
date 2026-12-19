"""Offline evidence and threshold analysis. Labels never enter the analyst inference."""

import csv
import hashlib
import io
import json
from pathlib import Path

from .eval12 import measures

ROOT = Path(__file__).resolve().parents[1]
PUB = ROOT / "reports/v14"
VT, AB, TF = "VirusTotal", "AbuseIPDB", "ThreatFox"
BASE = 50
ACTIONS = {
    "review": "Cần xác minh",
    "escalate": "Chuyển điều tra",
    "benign": "Đã giải thích lành tính",
}


def matches_snapshot(raw, expected):
    # The original archive used CRLF. Git checks JSON out with LF.
    # Only line endings may change. Keep all other bytes in the integrity check.
    lf = raw.replace(b"\r\n", b"\n")
    return any(
        hashlib.sha256(b).hexdigest() == expected
        for b in (lf, lf.replace(b"\n", b"\r\n"))
    )


def dataset():
    raw = (ROOT / "reports/v13/online150.json").read_bytes()
    facts = json.loads((PUB / "evidence.json").read_text(encoding="utf8"))
    if not matches_snapshot(raw, facts["snapshot_sha256"]):
        raise ValueError("Bộ đánh giá đã thay đổi. Cần đối chiếu lại bằng chứng.")
    data = json.loads(raw)
    for r in data["rows"]:
        r["facts"] = facts["ioc"][r["id"]]
    return data


def classify_rows(rows, threshold, source=None):
    if type(threshold) != int or not 1 <= threshold <= 100:
        raise ValueError("Ngưỡng phải từ 1 đến 100.")
    results = []
    for r in rows:
        if source and source not in r["providers"]:
            continue
        n = r["providers"][source]["points"] if source else r["score"]
        alarm = n is not None and n >= threshold
        flag = (
            ("TP" if r["label"] else "FP") if alarm else ("FN" if r["label"] else "TN")
        )
        results.append(dict(r, result=flag, score=n))
    return results


def evaluate(rows, threshold, source=None):
    return measures(classify_rows(rows, threshold, source))


def curve(rows, threshold):
    # One point per operating boundary. A no-alert point has undefined precision.
    levels = {r["score"] for r in rows if r["score"]} | {1, BASE, threshold, 100}
    return [dict(threshold=t, **evaluate(rows, t)) for t in sorted(levels)]


def source_table(rows, threshold):
    table = []
    for s in (VT, AB, TF):
        part = classify_rows(rows, threshold, s)
        m = measures(part)
        reports = sum(r["providers"][s]["status"] == "matched" for r in part)
        # Remove a source only on the subset for which it was applicable.
        affected = [
            r
            for r in rows
            if s in r["providers"]
            and (r["score"] or 0) >= threshold
            and sum(p["points"] or 0 for key, p in r["providers"].items() if key != s)
            < threshold
        ]
        table.append(
            dict(
                source=s,
                reports=reports,
                lost_tp=sum(r["label"] for r in affected),
                lost_fp=sum(1 - r["label"] for r in affected),
                **m,
            )
        )
    return table


def result_csv(rows, t):
    buf = io.StringIO(newline="")
    w = csv.writer(buf)
    w.writerow(
        ["id", "kind", "label", "score", "threshold", "result", "reference_result"]
    )
    for r in classify_rows(rows, t):
        w.writerow(
            [
                r["id"],
                r["kind"],
                r["label"],
                r["score"],
                t,
                r["result"],
                classify_rows([r], BASE)[0]["result"],
            ]
        )
    return buf.getvalue().encode("utf-8-sig")


def queue_input(ioc):
    providers = {}
    facts = {}
    reasons = ioc.get("assessment", {}).get("reasons", [])
    for p in ioc["providers"]:
        if p["status"] in ("excluded", "not_applicable"):
            continue
        s = p.get("list_source", p["provider"])
        stale = any(row[0] == p["provider"] and row[2] == "outdated" for row in reasons)
        providers[s] = dict(
            status=p["status"],
            stale=stale,
            points=None if stale else p.get("points"),
            indirect=p.get("indirect", False),
        )
        facts[s] = p.get("details", {})
    return {
        "kind": ioc["kind"],
        "score": ioc.get("assessment", {}).get("score"),
        "providers": providers,
        "facts": facts,
    }


def interpret(r):
    """Separate adverse evidence, counterevidence, missing data and next steps."""
    score = r["score"]
    support, against, gaps = [], [], []
    direct = 0
    for s, p in r["providers"].items():
        if p.get("stale"):
            gaps.append(f"{s} có báo cáo quá 30 ngày, đã loại khỏi điểm.")
            continue
        if p["status"] != "matched":
            gaps.append(
                f"{s} chưa có bản ghi khớp."
                if p["status"] == "no_match"
                else f"{s} chưa trả kết quả hợp lệ."
            )
            continue
        d = r["facts"].get(s, {})
        stats = d.get("stats", {})
        points = p.get("points")
        if points:
            indirect = p.get("indirect") or (s == TF and r["kind"] in ("md5", "sha256"))
            direct += int(not indirect)
            if s == VT and stats:
                support.append(
                    f"VirusTotal có {stats.get('malicious', 0)} đánh giá độc hại và {stats.get('suspicious', 0)} nghi vấn (+{points})."
                )
            elif s == AB and "abuse_score" in d:
                support.append(
                    f"AbuseIPDB ghi nhận {d['abuse_score']}/100, {d.get('reports', '—')} báo cáo từ {d.get('reporters', '—')} người (+{points})."
                )
            else:
                support.append(
                    f"{s} có liên hệ gián tiếp qua mã băm (+{points})."
                    if indirect
                    else f"{s} ghi nhận IOC (+{points})."
                )
        elif points == 0:
            against.append(f"{s} không ghi nhận rủi ro trong lần tra cứu này.")
        if stats.get("harmless", 0) and points:
            against.append(f"{stats['harmless']} công cụ đánh giá lành tính.")
        if stats.get("undetected", 0):
            gaps.append(f"{stats['undetected']} công cụ không phát hiện.")
        if d.get("usage") == "Content Delivery Network":
            against.append("IP thuộc CDN. Cần đối chiếu tên miền đích.")
    if not r["providers"]:
        gaps.append("Chưa có nguồn đủ điều kiện tra cứu.")
    if score is None:
        title = "Chưa đủ dữ liệu để kết luận"
        confidence = "Chưa xác định"
    elif score >= BASE:
        title = "Ưu tiên xác minh"
        confidence = (
            "Cao"
            if direct >= 2 and not against and not gaps
            else "Vừa"
            if direct
            else "Thấp"
        )
    elif score > 0:
        title = "Có dấu hiệu dưới ngưỡng cảnh báo"
        confidence = "Vừa" if direct and not against and not gaps else "Thấp"
    else:
        title = "Chưa có cảnh báo"
        confidence = "Thấp"
    steps = {
        "ipv4": "Đối chiếu nhật ký DNS và proxy cùng thời điểm. Xác định máy, tiến trình và tên miền đích trước khi cân nhắc chặn IP.",
        "domain": "So khớp truy vấn DNS với thiết bị, tài khoản và lịch sử truy cập. Xác minh mục đích nghiệp vụ của tên miền.",
        "url": "Đối chiếu thư gốc và nhật ký proxy để xác định người nhận, lượt truy cập và tệp đã tải. Giữ URL ở dạng vô hiệu hóa.",
        "md5": "Tìm SHA-256 tương ứng trong dữ liệu EDR và kiểm tra chữ ký số, đường dẫn cùng bằng chứng thực thi.",
        "sha256": "Đối chiếu mã băm với EDR, chữ ký số, nguồn tệp và cây tiến trình. Xác minh tệp đã chạy hay mới xuất hiện.",
    }
    return dict(
        title=title,
        confidence=confidence,
        support=support,
        against=against,
        gaps=gaps,
        next=steps.get(r["kind"], "Đối chiếu sự kiện và bằng chứng gốc."),
        direct=direct,
    )
