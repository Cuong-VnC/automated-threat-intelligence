"""Evidence-bound notes and Markdown for the three selected training records."""

import json
import re
from datetime import datetime

from .analysis14 import ACTIONS, PUB, ROOT

TECH = {
    "T1685.005": "Clear Windows Event Logs",
    "T1053.005": "Scheduled Task",
    "T1059.001": "PowerShell",
    "T1136": "Create Account",
    "T1112": "Modify Registry",
}
SELECTED = (1102, 4698, 4104)
GUIDE = {
    1102: (
        "Xóa nhật ký Security",
        "Security ghi nhận thao tác xóa nhật ký và có thông tin chủ thể. Khoảng trống trong log có thể làm mất ngữ cảnh trước sự kiện.",
        "Thao tác bảo trì đã được duyệt hoặc hành động che giấu hoạt động trước đó. Chưa có phiếu thay đổi để phân biệt.",
        "Đối chiếu chủ thể và phiên đăng nhập với lịch bảo trì. Tìm bản sao log đã chuyển về máy chủ tập trung trước thời điểm xóa.",
        "Chuyển điều tra nếu chủ thể không được phép hoặc không có thay đổi tương ứng. Giữ bản sao log tập trung.",
    ),
    4698: (
        "Tạo tác vụ ẩn",
        "XML trong bản ghi tạo tác vụ có cờ Hidden, định danh S-1-5-18 và tham chiếu tasklist. Hai chuỗi lấy từ XML được giữ nội bộ.",
        "Tác vụ kiểm kê có thể do quản trị viên tạo. Cũng cần kiểm tra khả năng có tác vụ ngoài quy trình. Bản ghi tạo tác vụ chưa chứng minh tác vụ đã chạy.",
        "Đối chiếu chủ sở hữu tác vụ với danh mục vận hành. Kiểm tra lịch sử Task Scheduler và bản ghi tạo tiến trình tương ứng.",
        "Kiểm tra trước khi thay đổi tác vụ. Nâng ưu tiên nếu thấy lần thực thi trái phép hoặc tài khoản tạo tác vụ bất thường.",
    ),
    4104: (
        "PowerShell có nhắc đến LSASS",
        "Script block chứa các từ MiniDump, LSASS và training. Địa chỉ trong sự kiện thuộc phạm vi nội bộ. Dữ liệu này chưa chứng minh có truy cập bộ nhớ hoặc trích xuất thông tin đăng nhập.",
        "Có thể là nội dung huấn luyện. Cần phân biệt văn bản trong script với hoạt động thực tế của tiến trình.",
        "Đối chiếu lịch huấn luyện, tiến trình cha, nhật ký EDR về truy cập tiến trình và dấu vết tạo tệp cùng thời điểm.",
        "Giữ mức cao để xác minh. Chỉ kết luận có truy cập nhạy cảm khi tìm được bằng chứng độc lập.",
    ),
    4720: (
        "Tạo tài khoản",
        "Quy tắc nhận diện tài khoản có tên giống tài khoản máy.",
        "Có thể là tài khoản dịch vụ hoặc một thay đổi ngoài quy trình.",
        "Kiểm tra yêu cầu cấp tài khoản, chủ thể tạo và lần đăng nhập đầu tiên.",
        "Chuyển điều tra khi không có chủ sở hữu hợp lệ.",
    ),
    13: (
        "Thay đổi Registry",
        "Quy tắc ghi nhận thay đổi cấu hình PowerShell.",
        "Có thể do chính sách quản trị hoặc thay đổi cục bộ ngoài kế hoạch.",
        "So sánh giá trị trước và sau với chính sách cùng tiến trình thực hiện.",
        "Xác minh phạm vi thay đổi trước khi đề xuất khôi phục.",
    ),
}


def link(code):
    if code not in TECH:
        return code
    return f"[{code} · {TECH[code]}](https://attack.mitre.org/techniques/{code.replace('.', '/')}/)"


def logs():
    facts = json.loads((PUB / "evidence.json").read_text(encoding="utf8"))
    doc = json.loads(
        (ROOT / "reports/project1.enriched_alerts.json").read_text(encoding="utf8")
    )
    out = []
    for a in doc["alerts"]:
        if a["event_id"] not in SELECTED:
            continue
        e = facts["records"].get(a["evidence_ids"][0])
        if (
            not a["synthetic"]
            or not e
            or any(a[k] != e[k] for k in ("event_id", "timestamp"))
        ):
            raise ValueError("Không khớp log gốc của Project 1.")
        out.append(dict(a, **e))
    out.sort(key=lambda a: a["timestamp"])
    if (
        tuple(a["event_id"] for a in out) != SELECTED
        or len({a["host_ref"] for a in out}) != 1
        or len({a["user_ref"] for a in out}) != 1
        or set(facts["common"]) != {"host", "user_sid", "logon_id"}
    ):
        raise ValueError("Cần xác minh lại ba sự kiện.")
    return out


def guidance(a):
    n = a["event_id"]
    if n in GUIDE:
        # Never attribute lab-only XML or script content to an unrelated imported event.
        ref = next((x for x in logs() if x["event_id"] == n), None)
        if (
            ref
            and a.get("synthetic")
            and all(
                a.get(k) == ref[k]
                for k in (
                    "rule_id",
                    "timestamp",
                    "evidence_ids",
                    "rule_title",
                    "alert_id",
                    "event_id",
                )
            )
        ):
            return GUIDE[n]
        if a.get("rule_id") in {
            x["rule_id"]
            for x in json.loads(
                (ROOT / "data/samples/alerts.json").read_text(encoding="utf8")
            )["alerts"]
            if x["event_id"] == n
        }:
            title, _, hyp, step, decision = GUIDE[n]
            return (
                title,
                "Cảnh báo do quy tắc nguồn ghi nhận. Cần đối chiếu bản ghi gốc.",
                hyp,
                step,
                decision,
            )
    return (
        "Sự kiện cần xác minh",
        "Chưa có phân tích chuyên biệt cho quy tắc này.",
        "Xem xét cả hoạt động nghiệp vụ hợp lệ và hành vi trái phép.",
        "Đối chiếu chủ thể, thời điểm, thiết bị và bằng chứng nguồn.",
        "Giữ mức ban đầu trong khi thu thập bằng chứng.",
    )


def duration(rows):
    times = [
        datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00")) for a in rows
    ]
    return int((max(times) - min(times)).total_seconds())


def markdown(ids=SELECTED, notes=None):
    if (
        len(set(ids)) != len(ids)
        or len(ids) not in (2, 3)
        or not set(ids) <= set(SELECTED)
    ):
        raise ValueError("Chọn hai hoặc ba log khác nhau.")
    rows = [a for a in logs() if a["event_id"] in ids]
    notes = notes or {}
    text = [
        f"# Điều tra {len(rows)} sự kiện Windows trên cùng máy",
        "Dấu Vết v1.4 · Project 1 · 12/01/2026 · Giờ UTC",
        "## Nhận định ban đầu",
        f"Đây là dữ liệu huấn luyện của Project 1. Các sự kiện đã chọn xuất hiện trong {duration(rows)} giây, cùng máy, cùng SID và cùng mã phiên đăng nhập. Mối liên hệ về thời gian đủ để rà soát chung. Dữ liệu chưa xác nhận chuỗi tấn công hay thiệt hại.",
        "Giữ mức ưu tiên của quy tắc gốc. Không có IOC đủ điều kiện tra cứu bên ngoài trong các log đã chọn. Phân tích dựa trên sự kiện Windows và mã bằng chứng.",
        "## Trình tự sự kiện",
        "| UTC | Event ID | Bản ghi | Sự kiện | Ưu tiên |\n|---|---:|---:|---|---|\n"
        + "\n".join(
            f"| {a['timestamp'][11:19]} | {a['event_id']} | {a['record_id']} | {GUIDE[a['event_id']][0]} | {'Cao' if a['level'] == 'high' else 'Trung bình'} |"
            for a in rows
        ),
    ]
    for a in rows:
        n = a["event_id"]
        title, obs, hyp, step, decision = GUIDE[n]
        text.extend(
            [
                f"## {n} · {title}",
                f"{a['channel']} · {a['provider']}  \nBằng chứng `{a['evidence_ids'][0]}` · Cảnh báo `{a['alert_id']}`  \nMITRE ATT&CK · "
                + ", ".join(link(v) for v in a["attack_techniques"]),
                "**Quan sát**  \n" + obs,
                "**Giả thuyết**  \n" + hyp,
                "**Bằng chứng cần bổ sung**  \n" + step,
                "**Đề xuất xử lý**  \n" + decision,
            ]
        )
        if n in notes:
            note = notes[n]
            safe = re.sub(r"[^\w .,!?()–-]", " ", note["rationale"])[:180].strip()
            text.append(
                f"**Quyết định đã lưu · {ACTIONS[note['decision']]}**  \n{safe}"
            )
    text.extend(
        [
            "## Kết luận và giới hạn",
            "Đối chiếu lịch thay đổi và chủ thể của phiên trước khi đóng hồ sơ. Nếu hoạt động vượt phạm vi được phê duyệt, chuyển nhóm điều tra kèm log tập trung, lịch sử tiến trình và mốc thời gian. Ánh xạ ATT&CK được giữ theo quy tắc Project 1.",
            "Nguồn đối chiếu gồm `portfolio-release-demo/events.json` của Project 1, `reports/project1.enriched_alerts.json` và `reports/v14/evidence.json`. Bản trích đã bỏ tên người dùng, máy và nội dung thô.",
        ]
    )
    return "\n\n".join(text) + "\n"
