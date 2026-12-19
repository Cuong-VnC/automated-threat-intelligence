import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone

from . import feeds
from . import providers as pv
from .details import SCHEMA as DETAIL_SCHEMA
from .inputs import LEVELS, PROVIDERS, ROOT, digest, label, sources, unique, utc

POLICY = {
    "version": "1.0",
    "weights": {"vt": [10, 20, 45, 60], "ab": [10, 30, 50], "tf": [20, 55]},
    "thresholds": [25, 50, 75],
    "days": 30,
    "fixture": "ioc30-v1",
}


def dumps(o):
    return json.dumps(o, ensure_ascii=False)


def offset(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(
        timespec="microseconds"
    )


def one(db, q, *args):
    return db.execute(q, args).fetchone()


def allrows(db, q, *args):
    return db.execute(q, args).fetchall()


def connect(path=None):
    if path is None:
        (ROOT / "local").mkdir(exist_ok=True)
        path = ROOT / "local/soc.sqlite"
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    db.executescript((ROOT / "config/schema.sql").read_text(encoding="utf8"))
    with db:
        db.execute("DELETE FROM case_notes WHERE created<?", (offset(-30 * 86400),))
        db.executemany(
            "INSERT OR IGNORE INTO providers(code) VALUES(?)",
            [(s,) for s in [*PROVIDERS, feeds.LOCAL]],
        )
        db.execute(
            "DELETE FROM runs WHERE created<? AND status!=?",
            (offset(-30 * 86400), "running"),
        )
        cleanup(db)
    return db


def cleanup(db):
    db.execute(
        "DELETE FROM imports WHERE NOT EXISTS(SELECT 1 FROM runs WHERE import_id=imports.id)"
    )
    db.execute(
        "DELETE FROM observations WHERE NOT EXISTS(SELECT 1 FROM checks WHERE observation_id=observations.id)"
    )
    db.execute(
        "DELETE FROM indicators WHERE NOT EXISTS(SELECT 1 FROM occurrences WHERE indicator_id=indicators.id)"
    )


def remove(db, rid):
    with db:
        db.execute("DELETE FROM runs WHERE id=? AND status!='running'", (rid,))
        cleanup(db)


def profile(s, mode):
    return digest(
        [
            s,
            DETAIL_SCHEMA if mode == "live" else "v1",
            30,
            mode,
            POLICY["fixture"]
            if mode == "fixture"
            else digest(os.getenv(pv.KEYS[s], "")),
        ]
    )


def cached(db, i, s, mode, pr):
    return one(
        db,
        """SELECT id FROM observations WHERE indicator_id=? AND provider=? AND mode=? AND profile=?
        AND expires>? AND fetched>? AND result IN ('matched','no_match') ORDER BY fetched DESC,id DESC LIMIT 1""",
        i,
        s,
        mode,
        pr,
        utc(),
        offset(-30 * 86400),
    )


def namespace(doc):
    return "demo" if doc["synthetic"] else "local"


def plan(db, doc, mode="fixture", providers=None, *, fresh=False):
    if fresh and mode != "live":
        raise ValueError("Chỉ làm mới kết quả trực tuyến.")
    if mode not in ("fixture", "live") or (mode == "live" and doc["synthetic"]):
        raise ValueError("Dữ liệu mô phỏng chỉ dùng ngoại tuyến.")
    chosen = sorted(PROVIDERS if providers is None else providers)
    if not chosen or not set(chosen) <= set(PROVIDERS + [feeds.LOCAL]):
        raise ValueError("Chọn ít nhất một nguồn.")
    snap = None
    if feeds.LOCAL in chosen:
        snap = feeds.current()
        if mode != "live" or not snap:
            raise ValueError("Cần cập nhật danh sách IOC trước khi tra cứu.")
    items = []
    for (kind, value), x in unique(doc).items():
        row = one(
            db,
            "SELECT id FROM indicators WHERE namespace=? AND kind=? AND value=? AND normalizer=1",
            namespace(doc),
            kind,
            value,
        )
        local_hit = False
        if snap:
            verdict = feeds.lookup(snap, kind, value)
            local_hit = verdict["status"] == "matched"
            items.append(
                dict(
                    kind=kind,
                    value=value,
                    provider=feeds.LOCAL,
                    reason=None,
                    cache=None,
                    profile=snap[2],
                    evidence=verdict,
                    expires=snap[0]["expires"],
                )
            )
        for s in PROVIDERS:
            if snap and (local_hit or s not in chosen):
                continue
            pr = profile(s, mode)
            why = (
                "not_applicable"
                if s not in sources(kind)
                else "excluded"
                if s not in chosen
                else None
            )
            hit = not fresh and not why and row and cached(db, row[0], s, mode, pr)
            items.append(
                dict(
                    kind=kind,
                    value=value,
                    provider=s,
                    profile=pr,
                    reason=why,
                    cache=hit[0] if hit else None,
                )
            )
    return dict(
        items=items,
        mode=mode,
        providers=chosen,
        doc=doc["digest"],
        policy=local_policy() if snap else POLICY,
        scope=os.getenv("INTERNAL_DOMAINS", ""),
        **({"fresh": True} if fresh else {}),
    )


def local_policy():
    return dict(POLICY, version="1.2", local_weights=feeds.WEIGHT)


def ingest(db, doc, new_version):
    existing = one(db, "SELECT id FROM imports WHERE digest=?", doc["digest"])
    if existing:
        return existing[0]
    if (
        not new_version
        and doc["source_run_id"]
        and one(db, "SELECT 1 FROM imports WHERE source_run_id=?", doc["source_run_id"])
    ):
        raise ValueError(
            "Mã đợt đã tồn tại với nội dung khác. Chọn lưu phiên bản riêng."
        )
    imp = db.execute(
        "INSERT INTO imports(origin,source_run_id,digest,metadata,created) VALUES(?,?,?,?,?)",
        (
            doc["origin"],
            doc["source_run_id"],
            doc["digest"],
            dumps({k: v for k, v in doc.items() if k != "alerts"}),
            utc(),
        ),
    ).lastrowid
    for a in doc["alerts"]:
        aid = db.execute(
            "INSERT INTO alerts(import_id,source_id,payload) VALUES(?,?,?)",
            (imp, a["alert_id"], dumps({k: v for k, v in a.items() if k != "items"})),
        ).lastrowid
        for pos, x in enumerate(a["items"]):
            iid = None
            if x["value"]:
                key = (namespace(doc), x["kind"], x["value"])
                db.execute(
                    "INSERT OR IGNORE INTO indicators(namespace,kind,value) VALUES(?,?,?)",
                    key,
                )
                iid = one(
                    db,
                    "SELECT id FROM indicators WHERE namespace=? AND kind=? AND value=? AND normalizer=1",
                    *key,
                )[0]
            db.execute(
                "INSERT INTO occurrences VALUES(?,?,?,?,?,?,?,?)",
                (
                    aid,
                    pos,
                    iid,
                    x["kind"],
                    x["display"],
                    x["scope"],
                    x["handling"],
                    x["reason"],
                ),
            )
    return imp


def begin(
    db,
    doc,
    mode="fixture",
    providers=None,
    approval=None,
    new_version=False,
    *,
    fresh=False,
):
    p = plan(db, doc, mode, providers, fresh=fresh)
    if mode == "live" and (
        digest(p) != approval or not any(not r["reason"] for r in p["items"])
    ):
        raise ValueError("Kế hoạch chưa được duyệt hoặc đã thay đổi.")
    if one(db, "SELECT 1 FROM runs WHERE status='running'"):
        raise ValueError("Có một đợt đang chạy. Xem mục Lịch sử.")
    with db:
        imp = ingest(db, doc, new_version)
        rid = uuid.uuid4().hex
        db.execute(
            "INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                rid,
                imp,
                mode,
                utc(),
                None,
                "running",
                dumps(p["policy"]),
                approval,
                utc() if mode == "live" else None,
                dumps(p),
            ),
        )
        for r in p["items"]:
            iid = one(
                db,
                "SELECT id FROM indicators WHERE namespace=? AND kind=? AND value=? AND normalizer=1",
                namespace(doc),
                r["kind"],
                r["value"],
            )[0]
            observation = r["cache"]
            if r["provider"] == feeds.LOCAL:
                observation = db.execute(
                    "INSERT INTO observations(indicator_id,provider,mode,profile,result,fetched,expires,evidence) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        iid,
                        feeds.LOCAL,
                        mode,
                        r["profile"],
                        r["evidence"]["status"],
                        utc(),
                        r["expires"],
                        dumps(r["evidence"]),
                    ),
                ).lastrowid
            state = "skipped" if r["reason"] else "done" if observation else "pending"
            db.execute(
                "INSERT INTO checks(run_id,indicator_id,provider,mode,profile,state,reason,observation_id,cache_hit) VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    rid,
                    iid,
                    r["provider"],
                    mode,
                    r["profile"],
                    state,
                    r["reason"],
                    observation,
                    int(bool(r["cache"])),
                ),
            )
    return rid


def quota(db, s):
    now = utc()
    until = one(db, "SELECT paused_until FROM providers WHERE code=?", s)[0]
    if until and until > now:
        return until
    past = allrows(
        db,
        """SELECT started FROM attempts a JOIN checks c ON c.id=a.check_id
        WHERE c.mode='live' AND c.provider=? AND started>=? ORDER BY started DESC""",
        s,
        min(now[:10], offset(-60)),
    )
    if sum(r[0][:10] == now[:10] for r in past) >= pv.LIMIT[s]:
        return (
            (datetime.fromisoformat(now) + timedelta(days=1))
            .replace(hour=0, minute=0, second=0)
            .isoformat()
        )
    cap, span = {pv.VT: (4, 60), pv.TF: (1, 1), pv.AB: (1, 1)}[s]
    if len(past) >= cap and past[cap - 1][0] > offset(-span):
        return (
            datetime.fromisoformat(past[cap - 1][0]) + timedelta(seconds=span)
        ).isoformat()
    return None


def evaluate(results):
    score = 0
    direct = 0
    measured = 0
    neutral = False
    missing = False
    notes = []
    applicable = [
        r for r in results if r["status"] not in ("not_applicable", "excluded")
    ]
    coverage = sum(r["status"] in ("matched", "no_match") for r in applicable)
    for r in applicable:
        if r["status"] != "matched":
            continue
        obs = r.get("observed")
        if obs and datetime.fromisoformat(obs) < datetime.now(timezone.utc) - timedelta(
            days=30
        ):
            notes.append([r["provider"], 0, "outdated"])
            missing = True
            continue
        if not obs:
            missing = True
        points = r["points"]
        measured += 1
        direct += int(points > 0 and not r.get("indirect"))
        neutral |= points == 0
        score += points
        notes.append([r["provider"], points, r["signal"]])
    score = min(100, score) if measured else None
    confidence = 0 if score is None else 3 if direct >= 2 else 2 if direct else 1
    if confidence and (missing or coverage < len(applicable) or (score and neutral)):
        confidence = max(1, confidence - 1)
    return dict(
        score=score,
        confidence=confidence,
        direct=direct,
        coverage=[coverage, len(applicable)],
        reasons=notes,
        uncertain=bool(missing or (score and neutral) or coverage < len(applicable)),
    )


def priority(base, score, direct):
    if score is None or score < 25:
        return base
    floor = 4 if score >= 75 and direct >= 2 else 3 if score >= 50 else 2
    return LEVELS[max(LEVELS.index(base) if base else 0, floor)]


def evidence(db, rid, iid):
    rows = allrows(
        db,
        """SELECT c.*,o.evidence,o.fetched,o.expires FROM checks c LEFT JOIN observations o
            ON c.observation_id=o.id WHERE run_id=? AND c.indicator_id=? ORDER BY c.id""",
        rid,
        iid,
    )
    return [
        dict(
            json.loads(r["evidence"])
            if r["evidence"]
            else {"status": r["reason"] or r["state"]},
            provider=r["provider"],
            cache=bool(r["cache_hit"]),
            evidence_ref=r["observation_id"],
            check_id=r["id"],
            fetched=r["fetched"],
            expires=r["expires"],
        )
        for r in rows
    ]


def finalize(db, rid):
    with db:
        run = one(db, "SELECT * FROM runs WHERE id=?", rid)
        if run["status"] != "running":
            return
        scores = {}
        partial = False
        for row in allrows(
            db, "SELECT DISTINCT indicator_id FROM checks WHERE run_id=?", rid
        ):
            iid = row[0]
            results = evidence(db, rid, iid)
            partial |= any(x["status"] == "unavailable" for x in results)
            scores[iid] = d = evaluate(results)
            db.execute(
                "INSERT INTO ioc_scores VALUES(?,?,?,?)",
                (rid, iid, d["score"], dumps(d)),
            )
        for a in allrows(
            db, "SELECT * FROM alerts WHERE import_id=?", run["import_id"]
        ):
            items = allrows(
                db,
                "SELECT * FROM occurrences WHERE alert_id=? ORDER BY position",
                a["id"],
            )
            ids = [x["indicator_id"] for x in items if x["indicator_id"]]
            best = max(
                ids,
                key=lambda i: (
                    -1 if scores[i]["score"] is None else scores[i]["score"],
                    scores[i]["confidence"],
                ),
                default=None,
            )
            d = dict(scores[best]) if best else evaluate([])
            d["state"] = (
                "assessed"
                if d["score"] is not None
                else "no_ioc"
                if not items
                else "invalid"
                if all(x["handling"] == "invalid" for x in items)
                else "restricted"
                if not ids
                else "unavailable"
                if any(scores[i]["uncertain"] for i in ids)
                else "no_evidence"
            )
            d["ties"] = (
                list(dict.fromkeys(i for i in ids if scores[i]["score"] == d["score"]))
                if d["score"] is not None
                else []
            )
            level = priority(json.loads(a["payload"])["level"], d["score"], d["direct"])
            db.execute(
                "INSERT INTO alert_scores(run_id,alert_id,leading_indicator_id,score,priority,detail) VALUES(?,?,?,?,?,?)",
                (rid, a["id"], best, d["score"], level, dumps(d)),
            )
        db.execute(
            "UPDATE runs SET status=?,finished=? WHERE id=?",
            ("partial" if partial else "complete", utc(), rid),
        )


def perform(db, c, pace=False):
    s = c["provider"]
    live = c["mode"] == "live"
    if live and not os.getenv(pv.KEYS[s]):
        return pv.error("missing_key")
    if live and c["profile"] != profile(s, "live"):
        return pv.error("changed_key")
    for attempt in range(2):
        if live:
            waiting = quota(db, s)
            if waiting:
                return dict(pv.error("rate_limit"), retry_at=waiting)
        with db:
            seq = (
                one(db, "SELECT count(*) FROM attempts WHERE check_id=?", c["id"])[0]
                + 1
            )
            idx = db.execute(
                "INSERT INTO attempts(check_id,sequence,started) VALUES(?,?,?)",
                (c["id"], seq, utc()),
            ).lastrowid
        start = time.monotonic()
        if live:
            r = pv.lookup(s, c["kind"], c["value"])
        elif c["namespace"] == "demo":
            r = pv.fixture(s, c["kind"], c["value"])
        else:
            r = pv.result("no_match")
        with db:
            db.execute(
                "UPDATE attempts SET finished=?,http=?,outcome=?,elapsed_ms=? WHERE id=?",
                (
                    utc(),
                    r.get("http"),
                    r.get("error", r["status"]),
                    round(1000 * (time.monotonic() - start)),
                    idx,
                ),
            )
            if live and r.get("error") in ("rate_limit", "key_denied"):
                r["retry_at"] = offset(r.get("delay") or 300)
                db.execute(
                    "UPDATE providers SET paused_until=? WHERE code=?",
                    (r["retry_at"], s),
                )
        if (
            not live
            or r.get("error") not in ("timeout", "network", "server")
            or attempt
            or seq >= 2
        ):
            return r
        if pace:
            # Re-enter the paced scheduler. Other providers stay available while
            # this one waits for quota. Sequence numbers bound retries across restarts.
            return None
        if s == pv.VT and quota(db, s):
            return r
        time.sleep(1.05)
    return r


def step(db, rid, pace=False):
    run = one(db, "SELECT * FROM runs WHERE id=?", rid)
    if not run or run["status"] != "running":
        return False
    if run["mode"] == "live" and (
        digest(json.loads(run["plan"])) != run["approval"]
        or json.loads(run["plan"])["scope"] != os.getenv("INTERNAL_DOMAINS", "")
        or json.loads(run["policy"])
        != (
            local_policy()
            if feeds.LOCAL in json.loads(run["plan"])["providers"]
            else POLICY
        )
        or run["approved_at"] < offset(-86400)
    ):
        pause(db, rid)
        raise ValueError("Cấu hình đã đổi. Hãy lập một đợt mới.")
    # Consider just the oldest pending item per provider, preserving FIFO within each.
    heads = allrows(
        db,
        """SELECT c.*,i.kind,i.value,i.namespace FROM checks c JOIN indicators i ON c.indicator_id=i.id
           WHERE c.id IN (SELECT min(id) FROM checks WHERE run_id=? AND state='pending' GROUP BY provider)
           ORDER BY c.id""",
        rid,
    )
    if not heads:
        if one(db, "SELECT 1 FROM checks WHERE run_id=? AND state='running'", rid):
            raise ValueError("Cần kiểm tra tác vụ dở dang.")
        finalize(db, rid)
        return False
    waits = []
    for c in heads:
        if not pace or c["mode"] != "live":
            break
        until = quota(db, c["provider"])
        if not until:
            break
        delay = (
            datetime.fromisoformat(until) - datetime.now(timezone.utc)
        ).total_seconds()
        paused = one(
            db, "SELECT paused_until FROM providers WHERE code=?", c["provider"]
        )[0]
        if (paused and paused > utc()) or not 0 < delay <= 60:
            break  # perform records a long pause or explicit rejection without sending
        waits.append(delay)
    else:
        return max(0.01, round(min(waits), 2))
    with db:
        if not db.execute(
            "UPDATE checks SET state='running' WHERE id=? AND state='pending'",
            (c["id"],),
        ).rowcount:
            return True
    r = perform(db, c, pace=pace)
    if r is None:
        with db:
            db.execute(
                "UPDATE checks SET state='pending' WHERE id=? AND state='running'",
                (c["id"],),
            )
        return True
    seconds = (
        3600
        if r["status"] == "no_match"
        else 86400
        if c["kind"] in ("sha256", "md5")
        else 21600
    )
    with db:
        oid = db.execute(
            "INSERT INTO observations(indicator_id,provider,mode,profile,result,fetched,expires,evidence) VALUES(?,?,?,?,?,?,?,?)",
            (
                c["indicator_id"],
                c["provider"],
                c["mode"],
                c["profile"],
                r["status"],
                utc(),
                offset(seconds) if r["status"] != "unavailable" else None,
                dumps(r),
            ),
        ).lastrowid
        db.execute(
            "UPDATE checks SET state='done',observation_id=? WHERE id=?", (oid, c["id"])
        )
    return True


def pause(db, rid):
    with db:
        db.execute(
            "UPDATE runs SET status='cancelled' WHERE id=? AND status='running'", (rid,)
        )


def resume(db, rid, confirmed=False):
    with db:
        if one(db, "SELECT 1 FROM runs WHERE status='running' AND id!=?", rid):
            raise ValueError("Đang có đợt khác.")
        if one(db, "SELECT 1 FROM checks WHERE state='running' AND run_id=?", rid):
            if not confirmed:
                raise ValueError("Xác nhận trước khi thử lại yêu cầu chưa rõ kết quả.")
            db.execute(
                "UPDATE checks SET state='pending' WHERE run_id=? AND state='running'",
                (rid,),
            )
        db.execute(
            "UPDATE runs SET status='running' WHERE id=? AND status='cancelled'", (rid,)
        )


def execute(db, doc, **args):
    rid = begin(db, doc, **args)
    while step(db, rid):
        pass
    return rid


def review(db, score_id, decision, reason):
    if decision not in ("review", "escalate", "benign") or not reason.strip():
        raise ValueError("Cần quyết định và lý do.")
    with db:
        db.execute(
            "INSERT INTO reviews(score_id,decision,rationale,created) VALUES(?,?,?,?)",
            (score_id, decision, label(reason), utc()),
        )
