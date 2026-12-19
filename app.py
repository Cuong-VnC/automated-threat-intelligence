"""Streamlit entry point, served only on loopback."""

import csv
import json
import os
import sqlite3
import time
from datetime import datetime
from html import escape as esc

import requests
import streamlit as st
from dotenv import load_dotenv

from src import feeds
from src.engine import (
    allrows,
    begin,
    connect,
    one,
    pause,
    plan,
    quota,
    remove,
    resume,
    review,
    step,
)
from src.export import export_csv, export_json, report
from src.history13 import detail_plan, latest_detail
from src.inputs import LEVELS, PROVIDERS, ROOT, SAMPLES, digest, parse, unique
from src.metrics import metrics
from src.providers import KEYS
from src.source_view import panel as source_panel

load_dotenv(ROOT / ".env")
st.set_page_config(page_title="Dấu Vết · SOC", layout="wide")
st.markdown(
    "<style>" + (ROOT / "assets/style.css").read_text(encoding="utf8") + "</style>",
    unsafe_allow_html=True,
)
ss = st.session_state
db = connect()
PAGES = [
    "Hàng đợi",
    "Nhập dữ liệu",
    "Lịch sử",
    "Nguồn tra cứu",
    "Đánh giá",
    "Phân tích IOC",
    "Thử ngưỡng",
    "Tình huống",
    "Điều tra log",
    "Báo cáo",
]
STATUS = {
    "fixture": "Dữ liệu mẫu",
    "live": "Trực tuyến",
    "complete": "Đã hoàn thành",
    "partial": "Thiếu nguồn",
    "running": "Đang xử lý",
    "cancelled": "Đã dừng",
}
NAMES = {
    "critical": "Nghiêm trọng",
    "high": "Cao",
    "medium": "Trung bình",
    "low": "Thấp",
    "informational": "Thông tin",
    None: "Chưa xếp",
}
CONF = ["Chưa đủ", "Thấp", "Vừa", "Cao"]
REASONS = {
    "invalid": "Sai định dạng",
    "invalid_value": "Sai định dạng",
    "non_public": "Địa chỉ ngoài phạm vi công khai",
    "private_domain": "Tên miền nội bộ hoặc thử nghiệm",
    "sensitive_url": "URL có thông tin nhạy cảm",
    "sensitive_path": "Đường dẫn cần bảo mật",
    "personal_data": "Dữ liệu cá nhân",
    "sensitive_host": "Tên miền cần bảo mật",
    "restricted_context": "Liên quan đến giá trị cần giữ nội bộ",
    "xml_context": "Có thể là định danh XML",
    "review_required": "Cần xác nhận khi gửi",
    "no_ioc": "Không có IOC",
    "no_evidence": "Chưa có bằng chứng",
    "unavailable": "Thiếu dữ liệu nguồn",
    "assessed": "Đã đánh giá",
    "restricted": "Giữ nội bộ",
    "matched": "Có bản ghi",
    "no_match": "Không tìm thấy",
    "not_applicable": "Không áp dụng",
    "excluded": "Đã bỏ qua",
}
DECISIONS = {
    "review": "Cần xem thêm",
    "escalate": "Chuyển điều tra",
    "benign": "Đã giải thích lành tính",
}


def html(t):
    st.markdown(t, unsafe_allow_html=True)


def go(page, run=None, detail=None):
    ss.page = page
    if run:
        ss.rid = run
    ss.detail = detail
    ss.offset = 0
    st.rerun()


def local(t):
    return (
        datetime.fromisoformat(t).astimezone().strftime("%d/%m/%Y %H:%M:%S")
        if t
        else "—"
    )


def tag(level):
    return f'<span class="tag {level}">{NAMES[level]}</span>'


def tile(label, n, helper, accent="#056b58"):
    html(
        f'<div class="tile" style="--ink:{accent}"><div>{label}</div><strong>{n}</strong><small>{helper}</small></div>'
    )


def score(a):
    return a["assessment"]["score"]


def render_score(n):
    color = (
        "#a32a42"
        if n != None and n >= 75
        else "#b6580a"
        if n != None and n >= 50
        else "#126858"
    )
    return (
        '<span class="muted">—</span>'
        if n is None
        else f'<b style="color:{color}">{n}</b> <span class="meter"><i style="width:{n}%;background:{color}"></i></span>'
    )


def title(t, sub):
    html("<h1>" + esc(t) + '</h1><div class="subtitle">' + esc(sub) + "</div>")


def summary(x):
    return (
        "Project 1"
        if x["origin"] == "project1"
        else "30 IOC mẫu"
        if x["synthetic"]
        else "Nhập tay"
    )


def run_mode(r):
    if r["mode"] == "fixture":
        return (
            "Dữ liệu mẫu" if json.loads(r["metadata"])["synthetic"] else "Ngoại tuyến"
        )
    providers = json.loads(r["plan"])["providers"]
    if providers == [feeds.LOCAL]:
        return "Cục bộ"
    return "Cục bộ + API" if feeds.LOCAL in providers else "API"


def batch_name(r):
    meta = json.loads(r["metadata"])
    if r["mode"] == "live" and meta["origin"] == "manual":
        kinds = {item["kind"] for item in json.loads(r["plan"])["items"]}
        if len(kinds) == 1:
            return next(iter(kinds)).upper()
        return "IOC"
    return summary(meta)


def run_name(r):
    return f"{batch_name(r)}   /   {local(r['created'])}   /   {r['id'][:6]}"


def counts(doc):
    items = [x for a in doc["alerts"] for x in a["items"]]
    n = len(unique(doc))
    return [
        n,
        sum(x["handling"] == "eligible" for x in items) - n,
        sum(x["handling"] == "invalid" for x in items),
        sum(x["handling"] == "restricted" for x in items),
    ]


def sources_for(a):
    return [
        r
        for x in a["iocs"]
        for r in x["providers"]
        if r["status"] not in ("not_applicable", "excluded")
    ]


def label_row(a):
    row = a["iocs"][0] if a["iocs"] else {}
    return row.get("display", "") if a["level"] is None else a["rule_title"]


if "page" not in ss:
    ss.page = (
        0
        if one(
            db,
            "SELECT 1 FROM runs WHERE mode='live' AND status IN ('complete','partial')",
        )
        else 4
    )
    ss.detail = None
    ss.offset = 0
runs = allrows(
    db,
    "SELECT r.*,i.metadata FROM runs r JOIN imports i ON r.import_id=i.id ORDER BY r.created DESC",
)
closed = {r["id"]: r for r in runs if r["status"] in ("complete", "partial")}
if ss.get("rid") not in closed:
    ss.rid = next(iter(closed), None)
    ss.detail = None
with st.sidebar:
    html(
        '<div class="brand"><span>◎</span> Dấu Vết</div><div class="kicker">TRA CỨU IOC</div>'
    )
    icons = [
        "dashboard",
        "add_circle",
        "history",
        "hub",
        "bar_chart",
        "troubleshoot",
        "tune",
        "menu_book",
        "manage_search",
        "description",
    ]
    for j in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9):
        name, icon = PAGES[j], icons[j]
        if j == 5:
            html('<div class="kicker section14">PHÂN TÍCH SOC</div>')
        if st.button(
            name,
            icon=f":material/{icon}:",
            width="stretch",
            type="primary" if ss.page == j else "tertiary",
        ):
            go(j)
    st.divider()
    if closed and ss.page == 0:
        st.caption("ĐỢT ĐANG XEM")
        opts = list(closed)
        selected = st.selectbox(
            "Chọn đợt",
            opts,
            index=opts.index(ss.rid),
            format_func=lambda i: batch_name(closed[i]) + " · " + i[:6],
            key="which" + ss.rid,
            label_visibility="collapsed",
        )
        if selected != ss.rid:
            go(0, selected)
        r = closed[ss.rid]
        st.caption(local(r["created"]))
        html('<div class="sidebadge">● &nbsp; ' + run_mode(r) + "</div>")
    st.caption("Dấu Vết · v1.4")
if ss.get("notice"):
    st.success(ss.pop("notice"))
active = ss.get("active")
busy = next((r["id"] for r in runs if r["status"] == "running"), None)


@st.fragment(run_every=15)
def running_count(run):
    # A fragment can run after the page's main SQLite connection has closed.
    uri = (ROOT / "local/soc.sqlite").as_uri() + "?mode=ro"
    progress_db = sqlite3.connect(uri, uri=True)
    try:
        row = progress_db.execute(
            "SELECT status FROM runs WHERE id=?", (run,)
        ).fetchone()
        if not row or row[0] != "running":
            st.rerun()
            return
        kind, total, done = progress_db.execute(
            """SELECT CASE WHEN count(DISTINCT label)=1 THEN min(label) ELSE 'IOC' END,
              count(*),sum(complete) FROM
              (SELECT i.kind label,min(c.state IN ('done','skipped')) complete
               FROM checks c JOIN indicators i ON i.id=c.indicator_id
               WHERE c.run_id=? GROUP BY c.indicator_id)""",
            (run,),
        ).fetchone()
    finally:
        progress_db.close()
    if total:
        st.progress(
            (done or 0) / total,
            text=f"Đang tra cứu {kind.upper()} · {done or 0}/{total} IOC",
        )


if busy and active != busy:
    running_count(busy)
if active and one(db, "SELECT 1 FROM runs WHERE id=? AND status='running'", active):
    title("Đang phân tích", "Đang tra cứu IOC")
    progress = st.empty()
    if st.button("Dừng xử lý"):
        pause(db, active)
        ss.active = None
        go(2)
    try:
        while True:
            total, done = one(
                db,
                "SELECT count(*),sum(state IN ('done','skipped')) FROM checks WHERE run_id=?",
                active,
            )
            progress.progress(
                (done or 0) / max(1, total), text=f"{done or 0} / {total} mục đã xử lý"
            )
            action = step(db, active, pace=True)
            if not action:
                break
            if isinstance(action, float):
                progress.progress(
                    (done or 0) / max(1, total),
                    text=f"Chờ hạn mức nguồn · còn {action:.1f} giây",
                )
                time.sleep(min(action, 1))
        ss.active = None
        selected = None
        if ss.pop("open_single", None) == active:
            first = one(
                db,
                "SELECT id FROM alert_scores WHERE run_id=? ORDER BY id LIMIT 1",
                active,
            )
            if first:
                selected = first[0]
        go(0, active, selected)
    except ValueError as ex:
        st.error(str(ex))
    st.stop()


def older_details(ioc, key):
    # Always keep the original assessment and its evidence in its own run.
    previous = latest_detail(db, ioc, ss.rid)
    if previous:
        rid, score_id, created = previous
        if st.button(
            "Xem bản chi tiết · " + local(created),
            key="newer" + key,
            icon=":material/description:",
        ):
            go(0, rid, score_id)
        return
    with st.expander("Tra cứu báo cáo chi tiết"):
        available = detail_plan(db, ioc)
        if not available:
            st.caption("Không có nguồn phù hợp.")
            return
        single, opts, p = available
        network = [x for x in p["items"] if not x["reason"] and not x["cache"]]
        st.text(ioc["display"])
        st.caption(" · ".join(opts) + f" · {len(network)} lượt gọi API")
        missing = [x["provider"] for x in network if not os.getenv(KEYS[x["provider"]])]
        if missing:
            st.warning("Thiếu khóa · " + ", ".join(missing))
        ready = not network or st.checkbox(
            "Cho phép gửi IOC này đến các API trên.", key="send" + key + digest(p)
        )
        if st.button(
            "Mở báo cáo mới",
            key="refresh" + key,
            disabled=bool(missing) or not ready or busy is not None,
        ):
            ss.active = begin(db, single, "live", opts, digest(p))
            ss.open_single = ss.active
            st.rerun()


def show_detail(doc, a):
    if st.button("Hàng đợi", icon=":material/arrow_back:", type="tertiary"):
        go(0)
    d = a["assessment"]
    single_ioc = len(a["iocs"]) == 1 and a["level"] is None
    desc = a["alert_id"] + "  /  " + REASONS[d["state"]]
    if single_ioc:
        kind = a["iocs"][0]["kind"].upper()
        html(
            '<div class="detail-id"><span>'
            + esc(kind)
            + "</span><strong>"
            + esc(label_row(a))
            + '</strong></div><div class="subtitle">'
            + esc(desc)
            + "</div>"
        )
    else:
        title(label_row(a), desc)
    c = st.columns(4)
    with c[0]:
        tile(
            "Điểm IOC",
            score(a) if score(a) != None else "—",
            "Trên 100" if score(a) != None else "Chưa có điểm",
        )
    with c[1]:
        tile(
            "Ưu tiên",
            NAMES[a["suggested_priority"]],
            "Mức gốc · " + NAMES[a["level"]],
            "#a43347" if a["suggested_priority"] in ("high", "critical") else "#385568",
        )
    with c[2]:
        tile("Tin cậy", CONF[d["confidence"]], "")
    with c[3]:
        tile("Độ phủ", " / ".join(map(str, d["coverage"])), "Nguồn phản hồi")
    if a["evidence_ids"]:
        st.subheader("Bằng chứng Project 1")
        st.text("  ·  ".join(a["evidence_ids"]))
        st.caption(
            f"{a['timestamp']} UTC   /   Event {a['event_id']}   /   {a['host_ref']}   /   "
            + ", ".join(a["attack_techniques"])
        )
    from src.workbench14 import queue_context, queue_explain

    queue_context(a)
    if not a["iocs"]:
        st.info("Không có IOC · Giữ mức ưu tiên gốc")
    for ix, x in enumerate(a["iocs"]):
        if not single_ioc:
            html("<h3>" + esc(x["kind"].upper() + "   /   " + x["display"]) + "</h3>")
        queue_explain(x)
        if not x["providers"]:
            st.warning(REASONS.get(x["reason"], x["reason"]))
            continue
        key = f"{ss.rid}-{a['score_id']}-{ix}"
        results = [
            r
            for r in x["providers"]
            if r["status"] not in ("excluded", "not_applicable")
        ]
        old = any(
            r["provider"] in KEYS and r["status"] == "matched" and not r.get("details")
            for r in results
        )
        if old and doc["mode"] != "fixture":
            st.caption("Bản cũ chỉ lưu số liệu tổng hợp.")
            older_details(x, key)
        for result in sorted(
            results,
            key=lambda r: (r["provider"] == feeds.LOCAL, r["status"] != "matched"),
        ):
            source_panel(x, result, key, fixture=doc["mode"] == "fixture")
        if not results:
            st.caption("Không có nguồn phù hợp.")
        elif doc["mode"] != "fixture" and all(
            r["provider"] == feeds.LOCAL for r in results
        ):
            older_details(x, key)
    if d["uncertain"]:
        st.warning("Bằng chứng chưa đủ hoặc trái chiều.")
    st.subheader("Ghi nhận kết quả")
    for rev in a["reviews"]:
        st.text(
            local(rev["created"])
            + " · "
            + DECISIONS[rev["decision"]]
            + " · "
            + rev["rationale"]
        )
    with st.form("review"):
        choice = st.selectbox("Quyết định", DECISIONS.keys(), format_func=DECISIONS.get)
        note = st.text_input("Ghi chú", max_chars=180)
        if st.form_submit_button("Lưu kết luận", type="primary"):
            try:
                review(db, a["score_id"], choice, note)
                ss.notice = "Đã lưu kết luận."
                st.rerun()
            except ValueError as e:
                st.error(str(e))


def performance(rid):
    data = metrics(db, rid)
    if not data:
        return
    seconds = data["elapsed"]
    duration = (
        f"{seconds * 1000:.0f} ms"
        if seconds < 1
        else f"{seconds:.1f} giây"
        if seconds < 60
        else f"{int(seconds // 60)} phút {seconds % 60:.1f} giây"
    )
    with st.expander(
        f"Hiệu năng theo nguồn   ·   {data['calls']} lượt gọi API   ·   {duration}",
        icon=":material/speed:",
    ):
        body = ""
        for p in data["providers"]:
            name = esc(p["provider"])
            p50 = "—" if p["p50"] is None else f"{p['p50']:.0f} ms"
            body += f"""<tr><td><b>{name}</b></td><td>{p["total"]}</td><td>{p["matched"]}</td><td>{p["absent"]}</td><td>{p["failed"]}</td><td>{p["hits"]}</td><td>{p["calls"]}</td><td>{p50}</td></tr>"""
        html(
            '<div style="overflow:auto"><table class="timings"><thead><tr><th>Nguồn</th><th>IOC</th><th>Có dữ liệu</th><th>Không khớp</th><th>Lỗi</th><th>Cache</th><th>Gọi API</th><th>Trung vị</th></tr></thead><tbody>'
            + body
            + "</tbody></table></div>"
        )
        st.caption("Tổng thời gian gồm cả lúc chờ hạn mức.")


def queue(doc):
    rows = doc["alerts"]
    if ss.detail:
        a = next((r for r in rows if r["score_id"] == ss.detail), None)
        if a:
            show_detail(doc, a)
            return
    col = st.columns([4, 1], vertical_alignment="center")
    with col[0]:
        title(
            "Hàng đợi điều tra",
            run_mode(closed[ss.rid])
            + "   /   "
            + (doc["source_run_id"] or "Danh sách IOC")
            + "   /   "
            + local(closed[ss.rid]["created"]),
        )
    if col[1].button(
        "Nhập dữ liệu mới", icon=":material/add:", type="primary", width="stretch"
    ):
        go(1)
    if doc["run_status"] == "partial":
        st.warning("Thiếu phản hồi từ một số nguồn.")
    high = sum(x["suggested_priority"] in ("critical", "high") for x in rows)
    unknown = sum(score(x) == None for x in rows)
    n = one(
        db,
        "SELECT count(*),sum(cache_hit) FROM checks WHERE run_id=? AND state='done'",
        ss.rid,
    )
    cs = st.columns(4)
    with cs[0]:
        tile("Tổng số hồ sơ", len(rows), "Đợt " + ss.rid[:6], "#163955")
    with cs[1]:
        tile("Cần ưu tiên", high, "Cao và nghiêm trọng", "#b43148")
    with cs[2]:
        tile("Chưa có điểm", unknown, "", "#a45a13")
    with cs[3]:
        tile(
            "Lượt dùng cache",
            n[1] or 0,
            f"Trong {n[0]} kết quả nguồn" if n[0] else "Không cần tra cứu",
        )
    if doc["mode"] in ("live", "local"):
        performance(ss.rid)
    with st.container(border=True):
        top = st.columns([2, 1, 1, 1])
        q = top[0].text_input(
            "Tìm hồ sơ",
            placeholder="Tìm IOC, mã hoặc quy tắc…",
            label_visibility="collapsed",
            key="q" + ss.rid,
        )
        lvl = top[1].selectbox(
            "Ưu tiên",
            ["Tất cả ưu tiên"] + list(NAMES.values()),
            label_visibility="collapsed",
            key="pri" + ss.rid,
        )
        original = top[2].selectbox(
            "Mức gốc",
            ["Mức gốc"] + list(NAMES.values()),
            label_visibility="collapsed",
            key="orig" + ss.rid,
        )
        state = top[3].selectbox(
            "Trạng thái",
            [
                "Mọi trạng thái",
                "Chưa có điểm",
                "Lỗi nguồn",
                "Đã nhận xét",
                "Chưa nhận xét",
            ],
            label_visibility="collapsed",
            key="st" + ss.rid,
        )
        filtered = [
            a
            for a in rows
            if (
                q.lower()
                in (
                    a["alert_id"]
                    + " "
                    + label_row(a)
                    + " "
                    + " ".join(x["display"] for x in a["iocs"])
                ).lower()
            )
            and (lvl == "Tất cả ưu tiên" or NAMES[a["suggested_priority"]] == lvl)
            and (original == "Mức gốc" or NAMES[a["level"]] == original)
            and (
                state == "Mọi trạng thái"
                or state == "Chưa có điểm"
                and score(a) == None
                or state == "Lỗi nguồn"
                and any(r["status"] == "unavailable" for r in sources_for(a))
                or state == "Đã nhận xét"
                and a["reviews"]
                or state == "Chưa nhận xét"
                and not a["reviews"]
            )
        ]
        filtered.sort(
            key=lambda a: (
                LEVELS.index(a["suggested_priority"])
                if a["suggested_priority"]
                else -1,
                a.get("timestamp", ""),
                score(a) if score(a) != None else -1,
            ),
            reverse=True,
        )
        start = ss.offset if ss.offset < len(filtered) else 0
        keys = [1.35, 3, 1, 1.1, 1.35, 0.55]
        for c, h in zip(
            st.columns(keys),
            [
                "ƯU TIÊN",
                "CẢNH BÁO / CHỈ DẤU",
                "MỨC GỐC",
                "ĐIỂM IOC",
                "BẰNG CHỨNG",
                "XEM",
            ],
        ):
            c.caption(h)
        if not filtered:
            st.info("Không có hồ sơ phù hợp.")
        for a in filtered[start : start + 25]:
            x = st.columns(keys, vertical_alignment="center")
            with x[0]:
                html(tag(a["suggested_priority"]))
            subtitle = (
                a["alert_id"][:12]
                + "   /   "
                + (
                    a["iocs"][0]["kind"].upper()
                    if a["level"] == None
                    else str(len(a["iocs"])) + " IOC"
                )
            )
            with x[1]:
                html(
                    '<div class="rowname">'
                    + esc(label_row(a))
                    + '</div><div class="muted">'
                    + esc(subtitle)
                    + "</div>"
                )
            x[2].write(NAMES[a["level"]] if a["level"] else "—")
            with x[3]:
                html(render_score(score(a)))
            src = sources_for(a)
            x[4].caption(
                "Đã nhận xét"
                if a["reviews"]
                else f"{sum(r['status'] in ('matched', 'no_match') for r in src)}/{len(src)} nguồn"
                if src
                else REASONS.get(a["iocs"][0]["reason"], "—")
                if a["iocs"]
                else "Không có IOC"
            )
            if x[5].button(
                "›", key="open" + str(a["score_id"]), help="Mở " + a["alert_id"]
            ):
                go(0, detail=a["score_id"])
        a, b, c = st.columns([4, 1, 1])
        a.caption(f"{len(filtered)} hồ sơ · Trang {start // 25 + 1}")
        if b.button("Trước", disabled=not start):
            ss.offset = start - 25
            st.rerun()
        if c.button("Sau", disabled=start + 25 >= len(filtered)):
            ss.offset = start + 25
            st.rerun()
    with st.expander("Xuất kết quả"):
        chosen = (
            filtered
            if st.radio("Phạm vi", ["Cả đợt", "Đang lọc"], horizontal=True)
            == "Đang lọc"
            else None
        )
        st.caption(f"{len(rows if chosen is None else chosen)} hồ sơ")
        c1, c2 = st.columns(2)
        c1.download_button(
            "JSON cho Project 3",
            export_json(doc, chosen),
            "enriched_alerts.json",
            "application/json",
        )
        c2.download_button(
            "CSV đã làm sạch", export_csv(doc, chosen), "ioc.csv", "text/csv"
        )


def intake():
    title(
        "Nhập dữ liệu",
        "IP, tên miền, URL, MD5, SHA-256",
    )
    kind = st.radio(
        "Nguồn đầu vào",
        ["Nhập tay", "Project 1", "30 IOC mẫu", "Mẫu Project 1"],
        horizontal=True,
    )
    if kind == "Project 1":
        f = st.file_uploader(
            "Tệp alerts.json · schema 1.0 · tối đa 10 MiB", type=["json"]
        )
        if not f:
            return
        data = f.getvalue()
    elif kind == "Nhập tay":
        t = st.text_area(
            "Mỗi dòng một IOC",
            height=150,
            max_chars=205000,
        )
        if not t.strip():
            return
        data = t.encode()
    else:
        data = (
            SAMPLES / ("ioc30.txt" if kind == "30 IOC mẫu" else "alerts.json")
        ).read_bytes()
    doc = parse(data, kind in ("Nhập tay", "30 IOC mẫu"), kind == "30 IOC mẫu")
    for c, k, v in zip(
        st.columns(4),
        ["IOC riêng", "Dòng trùng", "Sai định dạng", "Giữ nội bộ"],
        counts(doc),
    ):
        with c:
            tile(k, v, "")
    snapshot = feeds.current() if not doc["synthetic"] else None
    if doc["synthetic"]:
        st.caption("Dữ liệu mẫu · Ngoại tuyến")
        choice = PROVIDERS
        live = False
    else:
        if not snapshot:
            st.info("Cần cập nhật danh sách IOC.")
        use_list = st.checkbox(
            "Đối chiếu cục bộ trước", value=bool(snapshot), disabled=not snapshot
        )
        use_api = st.toggle("Tra cứu qua API", value=False, key="live" + doc["digest"])
        choice = [feeds.LOCAL] if use_list and snapshot else []
        if use_api:
            choice += st.multiselect("API", PROVIDERS, default=PROVIDERS)
        if not choice:
            st.caption("Chọn nguồn để tiếp tục.")
            return
        live = True
    mode = "live" if live else "fixture"
    p = plan(db, doc, mode, choice)
    eligible = (
        [x for x in p["items"] if not x["reason"] and x["provider"] != feeds.LOCAL]
        if live
        else []
    )
    matches = sum(
        x["provider"] == feeds.LOCAL and x["evidence"]["status"] == "matched"
        for x in p["items"]
    )
    network = [x for x in eligible if not x["cache"]]
    if live:
        st.caption(
            f"{matches} khớp cục bộ · {len(eligible) - len(network)} từ cache · {len(network)} lượt gọi API"
        )
    outbound = {(r["kind"], r["value"]) for r in network}
    cached_pairs = {(r["kind"], r["value"]) for r in eligible if r["cache"]}
    local_matches = {
        (r["kind"], r["value"])
        for r in p["items"]
        if r["provider"] == feeds.LOCAL and r["evidence"]["status"] == "matched"
    }

    def reason_for(item):
        if not item["value"]:
            return REASONS.get(item["reason"], item["reason"])
        pair = (item["kind"], item["value"])
        if not live:
            return "Mẫu"
        if pair in local_matches:
            return "Khớp cục bộ"
        if pair in outbound:
            return "Chờ xác nhận"
        if pair in cached_pairs:
            return "Cache"
        return "Không khớp" if feeds.LOCAL in choice else "Không áp dụng"

    items = [
        {
            "Mã": a["alert_id"],
            "Loại": x["kind"],
            "Giá trị": x["display"],
            "Xử lý": reason_for(x),
        }
        for a in doc["alerts"]
        for x in a["items"]
    ]
    if items:
        st.dataframe(
            items,
            hide_index=True,
            width="stretch",
            height=min(250, 38 + 35 * len(items)),
        )
    ready = any(not x["reason"] for x in p["items"]) if live else True
    if network:
        st.dataframe(
            [
                dict(
                    IOC=x["value"].replace(".", "[.]").replace("://", "[://]"),
                    Nguồn=x["provider"],
                )
                for x in network
            ],
            hide_index=True,
        )
        missing = sorted(
            {x["provider"] for x in network if not os.getenv(KEYS[x["provider"]])}
        )
        if missing:
            st.warning("Thiếu khóa · " + ", ".join(missing))
        ready = (
            st.checkbox("Cho phép gửi các IOC trên đến API đã chọn.", key=digest(p))
            and not missing
        )
    separate = bool(doc["source_run_id"]) and st.checkbox("Lưu thành phiên bản mới")
    if st.button(
        "Bắt đầu phân tích", type="primary", disabled=not ready or busy is not None
    ):
        ss.active = begin(db, doc, mode, choice, digest(p) if live else None, separate)
        st.rerun()


def history():
    title(
        "Lịch sử phân tích",
        "Lưu trên máy trong 30 ngày",
    )
    if len(closed) > 1:
        with st.expander("So sánh hai đợt"):
            ids = list(closed)
            pick = lambda r: run_name(closed[r])
            left = st.selectbox("Đợt trước", ids, index=1, format_func=pick)
            right = st.selectbox("Đợt sau", ids, format_func=pick)
            if closed[left]["import_id"] != closed[right]["import_id"]:
                st.info("Hai đợt khác dữ liệu đầu vào.")
            else:
                l, r = [report(db, i)["alerts"] for i in (left, right)]
                st.dataframe(
                    [
                        {
                            "Mã": a["alert_id"],
                            "Điểm trước": score(a),
                            "Điểm sau": score(b),
                            "Ưu tiên trước": NAMES[a["suggested_priority"]],
                            "Ưu tiên sau": NAMES[b["suggested_priority"]],
                        }
                        for a, b in zip(l, r)
                    ],
                    hide_index=True,
                )
    for r in runs:
        rid = r["id"]
        with st.container(border=True):
            st.write("**" + run_name(r) + "**")
            st.caption(
                run_mode(r)
                + "  /  "
                + STATUS[r["status"]]
                + "  /  Chính sách "
                + json.loads(r["policy"])["version"]
            )
            c1, c2, c3 = st.columns([1, 2, 1])
            if rid in closed and c1.button("Mở kết quả", key="h" + rid):
                go(0, rid)
            if r["status"] in ("running", "cancelled"):
                confirm = c2.checkbox(
                    "Đã kiểm tra yêu cầu dở dang và đồng ý thử lại", key="cf" + rid
                )
                if c1.button("Tiếp tục", key="resume" + rid, disabled=not confirm):
                    resume(db, rid, confirm)
                    ss.active = rid
                    st.rerun()
                if c3.button("Dừng", key="pause" + rid):
                    pause(db, rid)
                    st.rerun()
            else:
                yes = c2.checkbox("Xác nhận xóa đợt này", key="y" + rid)
                if c3.button("Xóa", key="del" + rid, disabled=not yes):
                    remove(db, rid)
                    st.rerun()


try:
    if ss.page == 0:
        if ss.rid:
            queue(report(db, ss.rid))
        else:
            st.info("Chưa có hồ sơ.")
    elif ss.page == 1:
        intake()
    elif ss.page == 2:
        history()
    elif ss.page == 4:
        from src.view12 import evaluation

        evaluation(db, go)
    elif 5 <= ss.page <= 9:
        from src.workbench14 import show

        show(ss.page, db, go)
    else:
        st.title("Nguồn tra cứu")
        snap = feeds.current()
        with st.container(border=True):
            info, action = st.columns([2.2, 1], vertical_alignment="center")
            with info:
                st.subheader("Danh sách IOC")
                if snap:
                    meta = snap[0]
                    st.caption(
                        f"{sum(meta['counts'].values()):,} IOC · Cập nhật {local(meta['fetched'])}"
                    )
                else:
                    st.caption("Cần cập nhật")
            if action.button(
                "Cập nhật từ GitHub",
                icon=":material/sync:",
                type="primary",
                width="stretch",
                disabled=busy is not None,
            ):
                try:
                    with st.spinner("Đang cập nhật…"):
                        feeds.refresh()
                    ss.notice = "Đã cập nhật danh sách IOC."
                    st.rerun()
                except (
                    ValueError,
                    KeyError,
                    OSError,
                    requests.RequestException,
                    csv.Error,
                ):
                    st.error("Không cập nhật được. Bản cũ vẫn được giữ lại.")
        rows = []
        for s, initials in zip(PROVIDERS, ("VT", "AB", "TF"), strict=True):
            configured = bool(os.getenv(KEYS[s]))
            limit = quota(db, s) if configured else None
            state = "pause" if limit else "ready" if configured else "off"
            status = (
                "Tạm dừng tới " + local(limit)
                if limit
                else "Đã cấu hình"
                if configured
                else "Chưa cấu hình"
            )
            rows.append(
                f'<div class="service14"><span class="service-mark">{initials}</span><b>{esc(s)}</b><span class="service-state {state}">{esc(status)}</span></div>'
            )
        html('<div class="services14">' + "".join(rows) + "</div>")

except ValueError as ex:
    st.error(str(ex))
finally:
    db.close()
