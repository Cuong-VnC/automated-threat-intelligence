"""Analyst workbench. All data paths are local, read-only apart from explicit review saves."""

from datetime import datetime
from html import escape

import streamlit as st

from .analysis14 import (
    AB,
    ACTIONS,
    BASE,
    PUB,
    VT,
    classify_rows,
    curve,
    dataset,
    evaluate,
    interpret,
    queue_input,
    result_csv,
    source_table,
)
from .inputs import KINDS
from .investigate14 import GUIDE, TECH, duration, guidance, link, logs, markdown
from .notes14 import history, store_note, subject
from .view12 import pct


def table(headers, rows):
    def cells(tag, row):
        return (
            "<tr>" + "".join(f"<{tag}>{escape(str(c))}</{tag}>" for c in row) + "</tr>"
        )

    st.markdown(
        '<div style="overflow:auto"><table class="timings"><thead>'
        + cells("th", headers)
        + "</thead><tbody>"
        + "".join(cells("td", row) for row in rows)
        + "</tbody></table></div>",
        unsafe_allow_html=True,
    )


def cards(info):
    for col, (label, value, helper) in zip(st.columns(len(info)), info):
        col.markdown(
            f'<div class="tile brief14" style="--ink:#056b58">{escape(label)}<strong>{escape(str(value))}</strong>{escape(helper)}</div>',
            unsafe_allow_html=True,
        )


def heading(title, description):
    st.title(title)
    if description:
        st.caption(description)


def open_ioc(code, go):
    st.session_state["jump14"] = code
    go(5)


def record(db, row):
    ref = subject(row)
    st.markdown("#### Kết luận")
    for item in history(db, row)[:3]:
        st.text(ACTIONS[item["decision"]] + " · " + item["rationale"])
        st.caption(
            datetime.fromisoformat(item["created"])
            .astimezone()
            .strftime("%d/%m/%Y %H:%M")
        )
    with st.form("note" + ref, clear_on_submit=True):
        c1, c2 = st.columns([1, 2])
        action = c1.selectbox("Hướng xử lý", list(ACTIONS), format_func=ACTIONS.get)
        note = c2.text_input("Lý do", max_chars=180, placeholder="Ghi lý do xử lý")
        if st.form_submit_button("Lưu đánh giá", type="primary"):
            try:
                store_note(db, row, action, note)
                st.session_state.notice = "Đã lưu đánh giá."
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))


def explain(row):
    info = interpret(row)
    with st.container(border=True):
        st.markdown("#### " + info["title"])
        st.caption(
            f"Độ tin cậy · {info['confidence']}   ·   {info['direct']} nguồn trực tiếp"
        )
        left, right = st.columns(2)
        with left:
            st.markdown("**Tín hiệu rủi ro**")
            for s in info["support"] or ["Chưa có tín hiệu."]:
                st.write(s)
        with right:
            st.markdown("**Thông tin đối chiếu**")
            for s in info["against"] or ["Chưa có dữ liệu đối chiếu."]:
                st.write(s)
        if info["gaps"]:
            st.caption(" ".join(info["gaps"]))
        with st.expander("Bước xác minh"):
            st.write(info["next"])


def queue_context(a):
    if a.get("level") is not None:
        title, obs, hyp, step, decision = guidance(a)
        with st.expander("Điều tra hành vi · " + title, expanded=True):
            st.write(obs)
            st.write(hyp)
            st.info(step)
            st.write(decision)
            for t in a.get("attack_techniques", []):
                if t in TECH:
                    st.markdown(link(t))
                else:
                    st.text(t)


def queue_explain(x):
    if x.get("providers"):
        with st.expander("Nhận định và bước xác minh"):
            explain(queue_input(x))


def analysis(db, go):
    data = dataset()
    rows = data["rows"]
    items = {r["id"]: r for r in rows}
    heading("Phân tích IOC", "150 hồ sơ đã lưu · 19/12/2026")
    ss = st.session_state
    if "jump14" in ss:
        ss["ioc14"] = ss.pop("jump14")
    if ss.get("ioc14") not in items:
        ss["ioc14"] = ss.get("last14", "D120")
    left, right = st.columns([2, 1], vertical_alignment="bottom")
    code = left.selectbox(
        "Mã hồ sơ",
        list(items),
        format_func=lambda k: f"{k}   ·   {items[k]['kind'].upper()}",
        key="ioc14",
    )
    ss["last14"] = code
    r = items[code]
    if right.button("Xem tình huống", width="stretch"):
        ss["study14"] = (
            0
            if code == "D035"
            else 1
            if code == "D120"
            else 2
            if r["kind"] in ("md5", "sha256") and r["result"] == "FN"
            else 3
            if code in ("D060", "D076", "D084")
            else 4
        )
        go(7)
    p = r["providers"]
    cards(
        [
            ("Điểm IOC", r["score"] if r["score"] is not None else "—", "Ngưỡng 50"),
            (
                "Công cụ cảnh báo",
                r["flags"] if p[VT]["status"] == "matched" else "—",
                "VirusTotal",
            ),
            (
                "Nguồn có báo cáo",
                str(sum(q["status"] == "matched" for q in p.values()))
                + " / "
                + str(len(p)),
                "",
            ),
        ]
    )
    explain(r)
    st.markdown("### Kết quả theo nguồn")
    table(
        ["Nguồn", "Trạng thái", "Ngày ghi nhận (UTC)", "Điểm"],
        [
            (
                s,
                "Quá 30 ngày"
                if v["stale"]
                else "Có báo cáo"
                if v["status"] == "matched"
                else "Không tìm thấy",
                r["facts"][s].get("observed", "—")[:10],
                v["points"] if v["points"] is not None else "—",
            )
            for s, v in p.items()
        ],
    )
    vt = r["facts"][VT]
    if vt.get("file_type"):
        st.text(
            f"{vt['file_type']} · {vt.get('size', '—')} byte · {vt.get('threat_label', 'Chưa có nhãn')}"
        )
    for sample in vt.get("examples", []):
        st.text(sample)
    ab = r["facts"].get(AB, {})
    if ab and not p[AB]["points"]:
        st.caption(
            f"AbuseIPDB · {ab.get('abuse_score', '—')}/100 · {ab.get('reports', '—')} báo cáo"
        )
    from .history13 import benchmark_target

    target = benchmark_target(db, data["batches"], r)
    if target and st.button("Mở hồ sơ gốc"):
        go(0, *target)
    with st.expander("Nhãn tham chiếu"):
        st.text(
            f"{r['result']} · {r['source']} · "
            + ("Mẫu rủi ro" if r["label"] else "Mẫu đối chiếu")
        )
    record(db, r)


def performance(go):
    import altair as alt

    rows = dataset()["rows"]
    heading(
        "Thử ngưỡng cảnh báo",
        "150 IOC · Ngưỡng mặc định 50",
    )
    t = st.slider(
        "Ngưỡng thử nghiệm",
        1,
        100,
        value=st.session_state.get("last_threshold", BASE),
        key="threshold14",
    )
    st.session_state.last_threshold = t
    sub = classify_rows(rows, t)
    m = evaluate(rows, t)
    base = evaluate(rows, BASE)
    changed = [
        r
        for r in sub
        if r["result"] != next(q["result"] for q in rows if q["id"] == r["id"])
    ]
    cards(
        [
            ("Precision", pct(m["precision"]), ""),
            ("Recall", pct(m["recall"]), ""),
            ("F1-score", pct(m["f1"]), ""),
            ("Cảnh báo", m["TP"] + m["FP"], f"{len(changed)} hồ sơ đổi nhóm"),
        ]
    )
    c, d = st.columns([1, 1.15], gap="large")
    with c:
        st.markdown("#### Ma trận nhầm lẫn")
        table(
            ["Nhãn", "Cảnh báo", "Không báo"],
            [
                ("Rủi ro", str(m["TP"]) + " TP", str(m["FN"]) + " FN"),
                ("Đối chiếu", str(m["FP"]) + " FP", str(m["TN"]) + " TN"),
            ],
        )
        st.caption(
            f"{m['unknown']} IOC chưa có điểm được tính vào nhóm không cảnh báo."
        )
        st.markdown("**So với ngưỡng 50**")
        st.write(
            f"{m['TP'] - base['TP']:+d} phát hiện đúng   ·   {m['FP'] - base['FP']:+d} cảnh báo nhầm"
        )
        if changed:
            st.caption(
                "Mã đổi nhóm · "
                + ", ".join(r["id"] for r in changed[:12])
                + ("…" if len(changed) > 12 else "")
            )
    with d:
        st.markdown("#### Precision và Recall")
        points = [r for r in curve(rows, t) if r["precision"] is not None]
        spec = alt.Chart(alt.Data(values=points)).encode(
            x=alt.X(
                "recall:Q",
                title="Recall",
                axis=alt.Axis(format=".0%"),
                scale=alt.Scale(domain=[0, 1]),
            ),
            y=alt.Y(
                "precision:Q",
                title="Precision",
                axis=alt.Axis(format=".0%"),
                scale=alt.Scale(domain=[0, 1]),
            ),
            tooltip=[
                alt.Tooltip("threshold:Q", title="Ngưỡng"),
                alt.Tooltip("precision:Q", format=".1%"),
                alt.Tooltip("recall:Q", format=".1%"),
            ],
        )
        line = spec.mark_line(color="#148570", strokeWidth=3).encode(
            order=alt.Order("threshold:Q")
        )
        dots = spec.mark_circle(opacity=1).encode(
            color=alt.condition(
                alt.datum.threshold == t, alt.value("#bb472f"), alt.value("#126554")
            ),
            size=alt.condition(alt.datum.threshold == t, alt.value(160), alt.value(42)),
        )
        st.altair_chart((line + dots).properties(height=205), width="stretch")

    missed = [r for r in sub if r["result"] == "FN"]
    missing = sum(r["score"] is None for r in missed)
    st.markdown("### Phân tích sai số")
    st.caption(
        f"Bỏ sót {len(missed)} IOC · {missing} chưa có điểm · {len(missed) - missing} dưới ngưỡng"
    )
    a, b = st.columns([1, 1])
    mode = a.selectbox(
        "Nhóm cần xem",
        ["Bỏ sót · FN", "Cảnh báo nhầm · FP", "Đổi nhóm", "Đúng · TP", "Đúng · TN"],
    )
    kind = b.selectbox("Loại chỉ dấu", ["Tất cả"] + [s.upper() for s in KINDS])
    chosen = [
        r
        for r in (changed if mode == "Đổi nhóm" else sub)
        if (mode == "Đổi nhóm" or r["result"] == mode[-2:])
        and (kind == "Tất cả" or r["kind"].upper() == kind)
    ]
    if chosen:
        pick = st.selectbox(
            "Hồ sơ",
            chosen,
            format_func=lambda r: (
                f"{r['id']}  ·  {r['kind'].upper()}  ·  "
                + ("Thiếu dữ liệu" if r["score"] is None else f"{r['score']} điểm")
            ),
        )
        if st.button("Phân tích hồ sơ"):
            open_ioc(pick["id"], go)
        with st.expander(f"Xem {len(chosen)} hồ sơ"):
            table(
                ["Mã", "Loại", "Điểm", "Kết quả", "Nguồn nhãn"],
                [
                    (
                        r["id"],
                        r["kind"],
                        r["score"] if r["score"] is not None else "—",
                        r["result"],
                        r["source"],
                    )
                    for r in chosen
                ],
            )
    else:
        st.caption("Không có hồ sơ phù hợp.")
    st.markdown("### Hiệu quả từng nguồn")
    table(
        [
            "Nguồn",
            "Áp dụng",
            "Báo cáo",
            "TP",
            "FP",
            "Precision",
            "Recall",
            "Mất TP khi bỏ nguồn",
        ],
        [
            (
                v["source"],
                v["n"],
                v["reports"],
                v["TP"],
                v["FP"],
                pct(v["precision"]),
                pct(v["recall"]),
                v["lost_tp"],
            )
            for v in source_table(rows, t)
        ],
    )

    st.markdown("### Theo loại IOC")
    stats = {k: evaluate([r for r in rows if r["kind"] == k], t) for k in KINDS}
    table(
        ["Loại", "TP", "FP", "FN", "TN", "Thiếu điểm", "Precision", "Recall", "F1"],
        [
            (
                k.upper(),
                v["TP"],
                v["FP"],
                v["FN"],
                v["TN"],
                v["unknown"],
                pct(v["precision"]),
                pct(v["recall"]),
                pct(v["f1"]),
            )
            for k, v in stats.items()
        ],
    )
    st.download_button(
        "Tải kết quả theo ngưỡng",
        result_csv(rows, t),
        file_name=f"nguong-{t}.csv",
        mime="text/csv",
    )


def studies(go):
    heading(
        "Tình huống",
        "",
    )
    texts = (PUB / "Nghien-cuu-IOC.md").read_text(encoding="utf8").split("\n## ")[1:]
    titles = [v.splitlines()[0] for v in texts]
    ss = st.session_state
    if "study14" not in ss:
        ss.study14 = ss.get("last_study14", 0)
    ix = st.selectbox(
        "Tình huống",
        range(len(texts)),
        format_func=lambda n: titles[n],
        key="study14",
        label_visibility="collapsed",
    )
    ss.last_study14 = ix
    content = (
        texts[ix]
        .split("\n", 1)[1]
        .replace("[hồ sơ M-002](../v13/M-002.html)", "hồ sơ M-002")
    )
    st.markdown(content)
    choices = [
        ["D035"],
        ["D120"],
        ["D042", "D052"],
        ["D060", "D076", "D084"],
        ["D009"],
    ][ix]
    for c, code in zip(st.columns(len(choices)), choices):
        if c.button("Mở " + code, width="stretch"):
            open_ioc(code, go)
    if ix == 4 and st.button("Thử ngưỡng cảnh báo"):
        go(6)


def investigation(db):
    heading("Điều tra log", "Project 1 · 12/01/2026 · Dữ liệu huấn luyện · Giờ UTC")
    rows = logs()
    cards(
        [
            ("Sự kiện", len(rows), "Cùng mã phiên đăng nhập"),
            ("Khoảng thời gian", str(duration(rows)) + " giây", "Cùng máy và SID"),
            ("Mức cao", sum(r["level"] == "high" for r in rows), "Theo quy tắc gốc"),
        ]
    )
    st.markdown("### Trình tự sự kiện")
    table(
        ["Thời gian", "Event ID", "Sự kiện", "Mức gốc", "IOC"],
        [
            (
                a["timestamp"][11:19],
                a["event_id"],
                GUIDE[a["event_id"]][0],
                "Cao" if a["level"] == "high" else "Trung bình",
                f"{len(a['iocs'])} giữ nội bộ" if a["iocs"] else "Không có",
            )
            for a in rows
        ],
    )

    n = st.radio(
        "Chọn sự kiện",
        [r["event_id"] for r in rows],
        format_func=lambda i: f"Event {i}",
        horizontal=True,
    )
    a = next(x for x in rows if x["event_id"] == n)
    title, obs, hyp, step, decision = GUIDE[n]
    with st.container(border=True):
        st.markdown("### " + title)
        st.caption(f"{a['channel']} · Record {a['record_id']} · {a['evidence_ids'][0]}")
        for t in a["attack_techniques"]:
            st.markdown("MITRE ATT&CK · " + link(t))
        for k, v in (
            ("Quan sát", obs),
            ("Giả thuyết", hyp),
            ("Bằng chứng cần bổ sung", step),
        ):
            st.markdown("**" + k + "**  \n" + v)
        st.markdown("**Đề xuất**  \n" + decision)
    record(db, a)


def analyst_report(db):
    heading(
        "Báo cáo điều tra",
        "Project 1 · Markdown",
    )
    rows = logs()
    ids = st.multiselect(
        "Sự kiện (2–3 log)",
        [a["event_id"] for a in rows],
        default=[a["event_id"] for a in rows],
        format_func=lambda n: f"Event {n}",
    )
    include = st.checkbox("Kèm kết luận đã lưu", value=False)
    if len(ids) < 2:
        st.info("Chọn ít nhất 2 log.")
        return
    notes = {}
    if include:
        for row in rows:
            reviews = history(db, row)
            if reviews and row["event_id"] in ids:
                notes[row["event_id"]] = reviews[0]
        st.caption(
            f"{len(notes)} quyết định được thêm. Kiểm tra nội dung riêng tư trước khi chia sẻ."
        )
    text = markdown(ids, notes)
    st.download_button(
        "Tải báo cáo Markdown",
        text.encode("utf8"),
        file_name=f"Dieu-tra-{len(ids)}-log.md",
        mime="text/markdown",
        type="primary",
    )
    with st.expander("Xem trước", expanded=True):
        st.markdown(text)


def show(page, db, go):
    if page == 5:
        analysis(db, go)
    elif page == 6:
        performance(go)
    elif page == 7:
        studies(go)
    elif page == 8:
        investigation(db)
    elif page == 9:
        analyst_report(db)
