"""Source evidence on an IOC. All provider strings are escaped and non-interactive."""

from datetime import datetime
from html import escape

import streamlit as st

from .feeds import LOCAL
from .providers import AB, TF, VT


def esc(value):
    return escape(str(value))


def date(value):
    try:
        return (
            datetime.fromisoformat(value).astimezone().strftime("%d/%m/%Y %H:%M")
            if value
            else None
        )
    except (TypeError, ValueError):
        return None


def size(value):
    if type(value) is not int:
        return None
    if value >= 1048576:
        return f"{value / 1048576:.2f} MiB"
    return f"{value / 1024:.1f} KiB" if value >= 1024 else f"{value} B"


def facts(items):
    content = "".join(
        f"<div><small>{esc(k)}</small><b>{esc(v)}</b></div>"
        for k, v in items
        if v is not None and v != ""
    )
    return '<div class="src-facts">' + content + "</div>" if content else ""


def flagged_rows(rows):
    body = ""
    for r in rows:
        malicious = r["category"] == "malicious"
        status = "Độc hại" if malicious else "Nghi vấn"
        badge = "alarm" if malicious else "warn"
        body += f'<tr><td>{esc(r["engine"])}</td><td><span class="finding {badge}">{status}</span></td><td>{esc(r.get("result") or "Không có tên cụ thể")}</td></tr>'
    return (
        '<div class="engine-scroll"><table class="detections"><thead><tr><th>Công cụ</th><th>Đánh giá</th><th>Tên phát hiện</th></tr></thead><tbody>'
        + body
        + "</tbody></table></div>"
    )


def vt_panel(d, kind, key):
    stats = d.get("stats", {})
    flags = d.get("detections", [])
    if kind in ("md5", "sha256"):
        fields = [
            ("Nhãn VirusTotal", d.get("threat_label") or "Chưa có nhãn"),
            ("Loại tệp", d.get("file_type") or "Chưa xác định"),
            ("Dung lượng", size(d.get("size"))),
            ("Gửi lần đầu", date(d.get("first_submission"))),
        ]
        st.markdown(facts(fields), unsafe_allow_html=True)
    else:
        fields = [
            ("Quốc gia", d.get("country")),
            ("Tổ chức", d.get("owner")),
            ("ASN", d.get("asn")),
            ("Nhà đăng ký", d.get("registrar")),
            ("Ngày đăng ký", date(d.get("created"))),
            ("HTTP gần nhất", d.get("http_status")),
            ("Gửi lần đầu", date(d.get("first_submission"))),
            ("Điểm cộng đồng", d.get("reputation")),
            ("Phân loại", " · ".join(d.get("categories", []))),
        ]
        if block := facts(fields):
            st.markdown(block, unsafe_allow_html=True)
    counts = [
        ("malicious", "độc hại"),
        ("suspicious", "nghi vấn"),
        ("harmless", "lành tính"),
        ("undetected", "không phát hiện"),
    ]
    chips = "".join(
        f'<span class="stat {k}"><b>{stats[k]}</b> {v}</span>'
        for k, v in counts
        if k in stats and (stats[k] or k in ("malicious", "suspicious"))
    )
    other = sum(
        stats.get(k, 0)
        for k in ["failure", "timeout", "confirmed-timeout", "type-unsupported"]
    )
    if other:
        chips += f'<span class="stat">{other} không có kết luận</span>'
    st.markdown('<div class="stats-line">' + chips + "</div>", unsafe_allow_html=True)
    expected = stats.get("malicious", 0) + stats.get("suspicious", 0)
    if flags:
        expanded = len(flags) > 5 and st.toggle(
            f"Xem đủ {len(flags)} công cụ cảnh báo", key="all" + key
        )
        rows = flags[:5]
        if expanded:
            query = (
                st.text_input(
                    "Tìm công cụ hoặc tên phát hiện",
                    key="tool" + key,
                    placeholder="Nhập tên để lọc…",
                )
                .strip()
                .casefold()
            )
            rows = [
                r
                for r in flags
                if query in (r["engine"] + " " + r.get("result", "")).casefold()
            ]
        if rows:
            st.markdown(flagged_rows(rows), unsafe_allow_html=True)
        else:
            st.caption("Không có kết quả phù hợp.")
    if expected != len(flags):
        st.caption(f"Nguồn cung cấp tên của {len(flags)}/{expected} công cụ cảnh báo.")
    if kind in ("md5", "sha256") and (d.get("sha256") or d.get("md5")):
        with st.expander("Thông tin tệp"):
            st.markdown(
                facts(
                    [
                        ("Tên phổ biến", ", ".join(d.get("names", []))),
                        ("Phần mở rộng", d.get("extension")),
                        ("Lần gửi cuối", date(d.get("last_submission"))),
                        ("Điểm cộng đồng", d.get("reputation")),
                    ]
                ),
                unsafe_allow_html=True,
            )
            for h in ("md5", "sha256"):
                if d.get(h):
                    st.caption(h.upper())
                    st.code(d[h], language=None)


def panel(ioc, result, key, fixture=False):
    source = result["provider"]
    status = result["status"]
    details = result.get("details") or {}
    reason = next(
        ((p, why) for name, p, why in ioc["assessment"]["reasons"] if name == source),
        None,
    )
    points = reason[0] if reason else None
    stale = reason is not None and reason[1] == "outdated"
    headline = {
        "no_match": "Không tìm thấy",
        "unavailable": "Chưa nhận được kết quả",
        "not_applicable": "Không áp dụng",
        "excluded": "Chưa chọn",
    }.get(status)
    if not headline:
        headline = (
            "Đã khớp"
            if source == LOCAL
            else "Liên quan qua mã băm"
            if result.get("indirect")
            else "Khớp trực tiếp"
            if source == TF
            else "Có báo cáo"
        )
    if stale:
        headline = "Quá 30 ngày"
    if result.get("cache"):
        headline += " · Cache"
    value = f"+{points} điểm" if points is not None else "—"
    tone = "risk" if points else "neutral"
    title = result.get("list_source", source)
    with st.container(border=True):
        st.markdown(
            f'<div class="source-head"><strong>{esc(title)}</strong><span>{esc(headline)}</span><b class="{tone}">{value}</b></div>',
            unsafe_allow_html=True,
        )
        if source == LOCAL:
            how = {
                "IPsum": "IP xuất hiện trong ít nhất 3 danh sách",
                "Marcoux MD5": "Đối chiếu mã MD5",
                "Marcoux SHA256": "Đối chiếu mã SHA-256",
                "PhishTank": "Tên miền của URL gốc đã xác minh"
                if ioc["kind"] == "domain"
                else "Đối chiếu URL đã xác minh",
            }.get(title, "Danh sách cục bộ")
            if title == "IPsum" and status != "matched":
                how = "Danh sách IPsum mức 3"
            st.caption(
                f"{how} · Bản {result['snapshot'][:8]} · Hạn {date(result.get('expires'))}"
            )
            return
        if status == "matched":
            if source == VT and details and not fixture:
                vt_panel(details, ioc["kind"], key)
            elif source == AB and details:
                st.markdown(
                    facts(
                        [
                            ("Điểm lạm dụng", f"{details['abuse_score']}/100"),
                            ("Báo cáo trong 30 ngày", details.get("reports")),
                            ("Người báo cáo", details.get("reporters")),
                            ("Quốc gia", details.get("country")),
                            ("Nhà mạng", details.get("isp")),
                            ("Mục đích sử dụng", details.get("usage")),
                            (
                                "Tor",
                                ("Có" if details["tor"] else "Không")
                                if "tor" in details
                                else None,
                            ),
                            ("Báo cáo gần nhất", date(details.get("last_report"))),
                        ]
                    ),
                    unsafe_allow_html=True,
                )
            elif source == TF and details:
                st.markdown(
                    facts(
                        [
                            ("Mã độc", details.get("malware") or "Chưa có tên"),
                            ("Mối đe dọa", details.get("threat")),
                            (
                                "Độ tin cậy nguồn",
                                str(details["confidence"]) + "%"
                                if "confidence" in details
                                else None,
                            ),
                            ("Loại IOC", details.get("ioc_type")),
                            ("Ghi nhận đầu", date(details.get("first_seen"))),
                            ("Ghi nhận cuối", date(details.get("last_seen"))),
                        ]
                    ),
                    unsafe_allow_html=True,
                )
            else:
                st.text(result.get("signal", ""))
        if result.get("error"):
            st.warning(result["error"])
        if stale:
            st.caption("Không cộng điểm do bằng chứng đã quá hạn.")
        info = []
        if date(result.get("observed")):
            info.append(
                "Phân tích " + date(result["observed"])
                if source == VT
                else "Ghi nhận " + date(result["observed"])
            )
        if result.get("fetched"):
            info.append("Tra cứu " + date(result["fetched"]))
        if result.get("expires"):
            info.append("Hạn cache " + date(result["expires"]))
        if info:
            st.caption("   ·   ".join(info))
