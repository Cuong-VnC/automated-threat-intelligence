import json
from datetime import datetime
from html import escape

import streamlit as st

from .benchmark import benchmark
from .inputs import KINDS, ROOT


def pct(x):
    return "—" if x is None else f"{x * 100:.1f}%".replace(".", ",")


def evaluation(db=None, go=None):
    base = ROOT / "reports/v12"
    online = ROOT / "reports/v13"
    names = {
        "online300": "Online 300",
        "online150": "Online v1.3",
        "hybrid": "Cục bộ + API",
        "results": "Cục bộ",
    }
    available = [
        k
        for k in names
        if ((online if k.startswith("online") else base) / (k + ".json")).is_file()
    ]
    st.title("Đánh giá")
    if not available:
        st.caption("Chưa có kết quả")
        return
    left, right = st.columns([1, 1], vertical_alignment="center")

    key = right.radio(
        "Phương pháp",
        available,
        format_func=names.get,
        horizontal=True,
        label_visibility="collapsed",
    )
    if key.startswith("online"):
        base = online
    rec = json.loads((base / (key + ".json")).read_text(encoding="utf8"))
    a = rec["stats"]
    left.caption(
        f"{a['n']} IOC  /  {a['TP'] + a['FN']} mẫu rủi ro  /  {a['TN'] + a['FP']} mẫu đối chiếu"
    )
    date = (
        datetime.fromisoformat(rec["created"]).astimezone().strftime("%d/%m/%Y %H:%M")
    )
    st.caption(
        f"{date}   ·   Ngưỡng cảnh báo ≥ {rec['threshold']} điểm   ·   {rec.get('calls', 0)} lượt gọi API"
    )
    for c, (name, val) in zip(
        st.columns(4),
        [
            ("Precision", pct(a["precision"])),
            ("Recall", pct(a["recall"])),
            ("F1-score", pct(a["f1"])),
            ("Chưa có điểm", a["unknown"]),
        ],
    ):
        c.markdown(
            f'<div class="tile" style="--ink:#135e52;min-height:95px">{name}<strong>{val}</strong></div>',
            unsafe_allow_html=True,
        )
    if key.startswith("online"):
        st.markdown("### Đối chiếu theo nguồn")
        header = "<tr><th>Nguồn</th><th>Đã tra</th><th>Có báo cáo</th><th>Không tìm thấy</th><th>Lỗi</th><th>Quá 30 ngày</th></tr>"
        lines = "".join(
            f"<tr><td>{escape(source)}</td><td>{item['total']}</td><td>{item['reports']}</td><td>{item['no_match']}</td><td>{item['errors']}</td><td>{item['stale']}</td></tr>"
            for source, item in rec["providers"].items()
        )
        st.markdown(
            '<div style="overflow:auto"><table class="timings"><thead>'
            + header
            + "</thead><tbody>"
            + lines
            + "</tbody></table></div>",
            unsafe_allow_html=True,
        )
        if rec["summary"]["bad"]:
            st.warning(f"{rec['summary']['bad']} hồ sơ cần đối chiếu.")
    st.markdown("### Kết quả phân loại")
    left, right = st.columns([1.1, 1])
    with left:
        st.markdown(
            f"""<table class="timings matrix"><thead><tr><th>Nhãn</th><th>Cảnh báo</th><th>Không cảnh báo</th></tr></thead>
<tbody><tr><td>Rủi ro</td><td class="yes">{a["TP"]} TP</td><td class="no">{a["FN"]} FN</td></tr>
<tr><td>Đối chiếu</td><td class="no">{a["FP"]} FP</td><td class="yes">{a["TN"]} TN</td></tr></tbody></table>""",
            unsafe_allow_html=True,
        )
        st.caption("Nhóm không cảnh báo gồm cả IOC chưa có điểm.")
    with right:
        bars = ""
        for k in KINDS:
            v = rec["by_kind"][k]
            positive = v["TP"] + v["FN"]
            bars += f'<div class="recall"><span>{k.upper()}</span><div><i style="width:{100 * v["TP"] / max(1, positive):.2f}%"></i></div><b>{v["TP"]}/{positive}</b></div>'
        st.markdown(
            '<div class="barlabel">Phát hiện theo loại IOC</div>' + bars,
            unsafe_allow_html=True,
        )
    st.markdown("### Theo loại IOC")
    table = ""
    for k in KINDS:
        v = rec["by_kind"][k]
        table += f"""<tr><td>{escape(k.upper())}</td><td>{v["TP"]}</td><td>{v["FP"]}</td><td>{v["FN"]}</td><td>{v["TN"]}</td><td>{v["unknown"]}</td><td>{pct(v["precision"])}</td><td>{pct(v["recall"])}</td><td>{pct(v["f1"])}</td></tr>"""
    st.markdown(
        '<div style="overflow:auto"><table class="timings"><thead><tr><th>Loại</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Chưa có điểm</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead><tbody>'
        + table
        + "</tbody></table></div>",
        unsafe_allow_html=True,
    )
    with st.expander("Danh sách kết quả"):
        outcome = st.multiselect("Lọc theo kết quả", ["TP", "FP", "FN", "TN"])
        filtered = [r for r in rec["rows"] if not outcome or r["result"] in outcome]
        picked = st.dataframe(
            [
                {
                    "Mã": r["id"],
                    "Loại": r["kind"],
                    "Nhãn": r["label"],
                    "Điểm": r["score"],
                    "Kết quả": r["result"],
                    "Nguồn nhãn": r["source"],
                }
                for r in filtered
            ],
            hide_index=True,
            width="stretch",
            on_select="rerun",
            selection_mode="single-row",
            key="pick-" + key + "-".join(outcome),
        )
        if picked.selection.rows and db is not None and go and rec.get("batches"):
            from .history13 import benchmark_target

            row = filtered[picked.selection.rows[0]]
            target = benchmark_target(db, rec["batches"], row)
            if target:
                if st.button(
                    "Xem chi tiết " + row["id"], icon=":material/description:"
                ):
                    go(0, *target)
            else:
                if row.get("providers"):
                    st.caption("Kết quả đã lưu")
                    for name, detail in row["providers"].items():
                        state = (
                            "Không tìm thấy"
                            if detail["status"] == "no_match"
                            else "Quá 30 ngày"
                            if detail["stale"]
                            else f"+{detail['points']} điểm"
                        )
                        st.text(f"{name}  ·  {state}")
                else:
                    st.caption("Hồ sơ gốc không có trên máy.")
    st.download_button(
        "Tải CSV",
        (base / (key + ".csv")).read_bytes(),
        file_name="ioc-" + key + ".csv",
        mime="text/csv",
    )
    with st.expander("Đo thời gian thủ công"):
        benchmark()
