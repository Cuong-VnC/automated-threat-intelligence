import csv
import io
import json

from .engine import allrows, evidence, one
from .feeds import LOCAL
from .inputs import utc


def report(db, rid):
    run = one(
        db,
        "SELECT r.*,i.metadata FROM runs r JOIN imports i ON i.id=r.import_id WHERE r.id=?",
        rid,
    )
    if not run or run["status"] not in ("complete", "partial"):
        raise ValueError("Đợt chưa có kết quả.")
    meta = json.loads(run["metadata"])
    doc = dict(
        schema_version="enriched-1.0",
        source_schema_version=meta["schema_version"],
        origin=meta["origin"],
        source_run_id=meta["source_run_id"],
        source_generated_at=meta["generated_at"],
        sources=meta["sources"],
        enrichment_run_id=rid,
        generated_at=utc(),
        mode="local"
        if json.loads(run["plan"])["providers"] == [LOCAL]
        else run["mode"],
        policy_version=json.loads(run["policy"])["version"],
        run_status=run["status"],
        alerts=[],
    )
    for a in allrows(
        db,
        "SELECT s.*,a.payload FROM alert_scores s JOIN alerts a ON s.alert_id=a.id WHERE s.run_id=? ORDER BY a.id",
        rid,
    ):
        item = json.loads(a["payload"])
        item.update(
            score_id=a["id"],
            assessment=json.loads(a["detail"]),
            suggested_priority=a["priority"],
            iocs=[],
        )
        item["reviews"] = [
            dict(x)
            for x in allrows(
                db,
                "SELECT decision,rationale,created FROM reviews WHERE score_id=? ORDER BY id",
                a["id"],
            )
        ]
        for o in allrows(
            db,
            "SELECT * FROM occurrences WHERE alert_id=? ORDER BY position",
            a["alert_id"],
        ):
            i = o["indicator_id"]
            data = {
                k: o[k]
                for k in [
                    "position",
                    "kind",
                    "display",
                    "scope",
                    "handling",
                    "reason",
                    "indicator_id",
                ]
            }
            data["providers"] = evidence(db, rid, i) if i else []
            if i:
                data["assessment"] = json.loads(
                    one(
                        db,
                        "SELECT detail FROM ioc_scores WHERE run_id=? AND indicator_id=?",
                        rid,
                        i,
                    )[0]
                )
            item["iocs"].append(data)
        doc["alerts"].append(item)
    doc["count"] = len(doc["alerts"])
    return doc


def export_json(doc, rows=None):
    chosen = doc["alerts"] if rows is None else rows
    return json.dumps(
        dict(
            doc,
            alerts=chosen,
            count=len(chosen),
            scope="all" if rows is None else "filtered",
        ),
        ensure_ascii=False,
        indent=2,
    ).encode()


def csv_text(v):
    s = (
        str(v if v is not None else "")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
    )
    return (
        "'" + s
        if s.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))
        else s
    )


def export_csv(doc, rows=None):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
    writer.writerow(
        [
            "mode",
            "alert_id",
            "level",
            "priority",
            "alert_score",
            "state",
            "kind",
            "indicator",
            "handling",
            "reason",
            "ioc_score",
            "sources",
        ]
    )
    for a in doc["alerts"] if rows is None else rows:
        for x in a["iocs"] or [{}]:
            signals = " / ".join(
                r["provider"] + " " + r["status"] for r in x.get("providers", [])
            )
            writer.writerow(
                [
                    csv_text(v)
                    for v in (
                        doc["mode"],
                        a["alert_id"],
                        a["level"],
                        a["suggested_priority"],
                        a["assessment"]["score"],
                        a["assessment"]["state"],
                        x.get("kind"),
                        x.get("display"),
                        x.get("handling"),
                        x.get("reason"),
                        x.get("assessment", {}).get("score"),
                        signals,
                    )
                ]
            )
    return buf.getvalue().encode("utf-8-sig")
