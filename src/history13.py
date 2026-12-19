"""Open newer evidence without rewriting observations in a historical batch."""

from .engine import one, plan
from .inputs import parse, sources, unique
from .providers import KEYS


def benchmark_target(db, batches, row):
    from .feeds import fingerprint

    batch = next(
        (
            b
            for b in batches
            if b["kind"] == row["kind"]
            and (not row.get("batch") or b["id"] == row["batch"])
        ),
        None,
    )
    if not batch:
        return None
    prefix = batch.get("retry_id") or batch["id"]
    items = db.execute(
        """SELECT r.id,s.id,i.kind,i.value FROM runs r
       JOIN alert_scores s ON s.run_id=r.id JOIN indicators i ON i.id=s.leading_indicator_id
       WHERE substr(r.id,1,6)=? AND r.mode='live' AND r.status IN ('partial','complete')""",
        (prefix,),
    )
    for rid, sid, k, v in items:
        if fingerprint(k, v) == row["fingerprint"]:
            return rid, sid
    return None


def latest_detail(db, ioc, current):
    row = one(
        db,
        """SELECT r.id,a.id,r.created FROM runs r
       JOIN checks c ON c.run_id=r.id JOIN observations o ON o.id=c.observation_id
       JOIN alert_scores a ON a.run_id=r.id
       JOIN occurrences p ON p.alert_id=a.alert_id AND p.indicator_id=c.indicator_id
       JOIN imports i ON i.id=r.import_id
       WHERE c.indicator_id=? AND i.origin='manual' AND r.mode='live'
         AND r.id!=? AND r.status IN ('complete','partial')
         AND (r.created,r.rowid)>(SELECT created,rowid FROM runs WHERE id=?)
         AND json_extract(o.evidence,'$.details.schema') IS NOT NULL
       ORDER BY r.created DESC,r.rowid DESC LIMIT 1""",
        ioc["indicator_id"],
        current,
        current,
    )
    return tuple(row) if row else None


def detail_plan(db, ioc):
    if not ioc.get("indicator_id") or ioc["handling"] != "eligible":
        return None
    row = one(
        db,
        "SELECT kind,value FROM indicators WHERE namespace='local' AND id=?",
        ioc["indicator_id"],
    )
    if not row:
        return None
    kind, value = row
    doc = parse(value.encode(), True)
    if list(unique(doc)) != [(kind, value)]:
        return None
    opts = [
        r["provider"]
        for r in ioc["providers"]
        if r["provider"] in KEYS and r["status"] == "matched" and not r.get("details")
    ]
    if not opts:
        opts = sources(kind)
    return doc, opts, plan(db, doc, "live", opts)
