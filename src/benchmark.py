"""Manual benchmark worksheet, using the same fixed evidence as the offline suite."""

import json
import time
from statistics import median

import streamlit as st

from .engine import connect, execute
from .export import export_csv, export_json, report
from .inputs import SAMPLES, parse, utc


def reference():
    data = (SAMPLES / "ioc30.txt").read_bytes()
    db = connect(":memory:")
    times = {}
    for phase in ["cold", "warm"]:
        t = time.perf_counter()
        doc = report(db, execute(db, parse(data, True, True)))
        export_json(doc)
        export_csv(doc)
        times[phase] = round((time.perf_counter() - t) * 1000, 2)
    db.close()
    return doc["alerts"], times


def benchmark():
    st.caption("30 IOC mẫu · Chấm điểm thủ công")
    with st.expander("Quy tắc tính điểm"):
        st.write(
            "VirusTotal có 1–2, 3–9 hoặc từ 10 phát hiện tương ứng 20, 45 hoặc 60 điểm. Chỉ nghi vấn cho 10. AbuseIPDB từ 1, 25 hoặc 75 cho 10, 30 hoặc 50 điểm. ThreatFox khớp trực tiếp cho 55 và liên hệ qua mã băm cho 20. Cộng tối đa 100. Chỉ ghi 0 khi có báo cáo hợp lệ với chỉ số 0."
        )
    ss = st.session_state
    if "trials" not in ss:
        ss.trials = []
    if not ss.get("bench"):
        if st.button("Bắt đầu tính giờ", type="primary"):
            rows, times = reference()
            ss.bench = (rows, times, time.perf_counter())
            st.rerun()
    else:
        rows, times, start = ss.bench
        if st.button("Hủy lượt đo"):
            ss.bench = None
            st.rerun()
        with st.form(f"manual-{start}"):
            choices = []
            for a in rows:
                x = a["iocs"][0]
                c1, c2 = st.columns([4, 1])
                c1.text(a["alert_id"] + "   " + x["display"])
                c1.caption(
                    " · ".join(
                        r["provider"] + " " + r.get("signal", "Không tìm thấy")
                        for r in x["providers"]
                        if r["status"] != "not_applicable"
                    )
                    or "Không tra cứu"
                )
                choices.append(
                    c2.selectbox(
                        a["alert_id"],
                        ["—", "Unknown"] + list(range(101)),
                        label_visibility="collapsed",
                    )
                )
            if st.form_submit_button("Hoàn thành 30 dòng", type="primary"):
                if "—" in choices:
                    st.warning("Cần chọn kết quả cho từng dòng.")
                else:
                    hits = sum(
                        (None if c == "Unknown" else c) == r["assessment"]["score"]
                        for c, r in zip(choices, rows)
                    )
                    ss.trials.append(
                        dict(
                            timestamp=utc(),
                            manual_s=round(time.perf_counter() - start, 2),
                            correct=hits,
                            cold_ms=times["cold"],
                            warm_ms=times["warm"],
                        )
                    )
                    ss.bench = None
                    st.rerun()
    if ss.trials:
        st.subheader("Kết quả trong phiên")
        st.dataframe(ss.trials, hide_index=True)
        st.caption(
            "Trung vị thao tác thủ công %.2f giây."
            % median(x["manual_s"] for x in ss.trials)
        )
        st.download_button(
            "Lưu số đo", json.dumps(ss.trials, indent=2), "manual-benchmark.json"
        )
