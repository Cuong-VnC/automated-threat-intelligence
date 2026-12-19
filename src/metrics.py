"""Live counts refer to unique checks, including cache hits. Retries count as HTTP attempts."""

from datetime import datetime
from statistics import median

from .engine import allrows, one


def metrics(db, rid):
    run = one(db, "SELECT created,finished FROM runs WHERE id=? AND mode='live'", rid)
    if not run or not run["finished"]:
        return None
    elapsed = (
        datetime.fromisoformat(run["finished"]) - datetime.fromisoformat(run["created"])
    ).total_seconds()
    rows = []
    for row in allrows(
        db,
        """SELECT c.provider, count(*) total, sum(c.cache_hit) hits,
        sum(o.result='matched') matched,sum(o.result='no_match') absent,
        sum(o.result='unavailable') failed
        FROM checks c JOIN observations o ON o.id=c.observation_id
        WHERE c.run_id=? AND c.state='done' GROUP BY c.provider ORDER BY min(c.id)""",
        rid,
    ):
        times = [
            a[0]
            for a in allrows(
                db,
                """SELECT a.elapsed_ms FROM attempts a JOIN checks c ON c.id=a.check_id
            WHERE c.run_id=? AND c.provider=? AND a.finished IS NOT NULL""",
                rid,
                row["provider"],
            )
        ]
        rows.append(dict(row, calls=len(times), p50=median(times) if times else None))
    return {
        "elapsed": elapsed,
        "providers": rows,
        "calls": sum(r["calls"] for r in rows),
    }
