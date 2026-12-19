"""Local analyst decisions for published snapshots, separate from evidence and labels."""

from .analysis14 import ACTIONS
from .inputs import label, utc


def subject(row):
    if "fingerprint" in row:
        return "v13:" + row["batch"] + ":" + row["fingerprint"]
    return "p1:" + row["alert_id"] + ":" + row["evidence_ids"][0]


def store_note(db, row, decision, note):
    cleaned = label(note)
    if (
        decision not in ACTIONS
        or not cleaned
        or cleaned == "Đã ẩn nội dung"
        or len(note) > 180
    ):
        raise ValueError("Nhập lý do ngắn, tránh đường dẫn và dữ liệu nhạy cảm.")
    with db:
        db.execute(
            "INSERT INTO case_notes(subject,decision,rationale,created) VALUES(?,?,?,?)",
            (subject(row), decision, cleaned, utc()),
        )


def history(db, row):
    return [
        dict(v)
        for v in db.execute(
            "SELECT decision,rationale,created FROM case_notes WHERE subject=? ORDER BY id DESC",
            (subject(row),),
        )
    ]
