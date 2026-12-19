"""One complete read-only run of the frozen 300. No cache, no local skips or IOC visits."""

import hashlib
import json
import os
import sys
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from dotenv import load_dotenv
from eval300 import PIN, RAW, ROOT, digest, engine, feeds, parse, report, unique, utc

from src import providers as pv
from src.inputs import sources

OUT = ROOT / "local" / "online-v13"
ORDER = ["sha256", "md5", "domain", "url", "ipv4"]


def batches():
    if not (RAW / "frozen.json").is_file():
        raise SystemExit(
            "Private reference corpus absent. To check the public snapshot run python -m pytest -q tests/test_release.py"
        )
    raw = (RAW / "frozen.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != PIN:
        raise ValueError("Reference data changed")
    rows = json.loads(raw)
    if len(rows) != 300 or len({r["value"] for r in rows}) != 300:
        raise ValueError("Invalid corpus")
    result = []
    for part in range(2):
        for k in ORDER:
            group = [r for r in rows if r["kind"] == k]
            sub = [r for r in group if r["label"] == 1][15 * part : 15 * (part + 1)] + [
                r for r in group if r["label"] == 0
            ][15 * part : 15 * (part + 1)]
            vals = [r["value"] for r in group if r in sub]
            doc = parse("\n".join(vals).encode(), True)
            if len(vals) != 30 or list(unique(doc)) != [(k, v) for v in vals]:
                raise ValueError("Unexpected scope")
            result.append((k + str(part + 1), doc))
    return result


def audits():
    path = OUT / "audit.jsonl"
    if not path.exists():
        return {}
    return {
        (r["run"], r["ref"], r["provider"]): r
        for r in (
            json.loads(line) for line in path.read_text(encoding="utf8").splitlines()
        )
    }


def rechecks():
    """Only repeat IOC pairs with a decoding discrepancy or an incomplete response."""
    seen = audits()
    result = []
    for name, doc in batches():
        path = OUT / (name + ".json")
        suffix = 0
        while path.is_file():
            saved = json.loads(path.read_text(encoding="utf8"))
            rid = saved["enrichment_run_id"]
            todo = []
            for (k, v), a in zip(unique(doc), saved["alerts"], strict=True):
                ref = feeds.fingerprint(k, v)
                if any(
                    r["status"] == "unavailable"
                    or seen.get((rid, ref, r["provider"]), {}).get("diff")
                    for r in a["iocs"][0]["providers"]
                ):
                    todo.append(v)
            if not todo:
                break
            suffix += 1
            doc = parse("\n".join(todo).encode(), True)
            retry = f"{name}-fix{suffix}"
            result.append((retry, doc))
            path = OUT / (retry + ".json")
    return result


def record(obj):
    with (OUT / "audit.jsonl").open("a", encoding="utf8") as f:
        f.write(json.dumps(obj, separators=(",", ":")) + "\n")


def dt(t):
    if not t:
        return None
    if isinstance(t, int):
        return datetime.fromtimestamp(t, UTC).isoformat()
    d = datetime.fromisoformat(t.replace(" UTC", "+00:00"))
    return d.astimezone(UTC).isoformat() if d.tzinfo else None


def compare(s, k, v, payload, out):
    """Independently project the wire data and compare before discarding the body."""
    d = out.get("details", {})
    diff = []
    n = 0

    def verify(name, actual, expected):
        nonlocal n
        n += 1
        if actual != expected:
            diff.append(name)

    def compare_fields(a, pairs):
        for source, dest in pairs.items():
            expected = a.get(source)
            if isinstance(expected, str):
                expected = expected.strip() or None
            verify(dest, d.get(dest), expected)

    if s == pv.VT:
        obj = payload["data"]
        a = obj["attributes"]
        verify(
            "identity", a.get(k) if k in ("md5", "sha256", "url") else obj.get("id"), v
        )
        stats = a["last_analysis_stats"]
        if (
            sum(
                stats.get(key, 0)
                for key in ("malicious", "suspicious", "harmless", "undetected")
            )
            == 0
        ):
            verify("empty", out["status"], "no_match")
        else:
            verify("status", out["status"], "matched")
            verify("stats", d.get("stats"), stats)
            verify("observed", out.get("observed"), dt(a.get("last_analysis_date")))
            raw_flags = sorted(
                [
                    (r.get("engine_name") or name, r["category"], r.get("result") or "")
                    for name, r in (a.get("last_analysis_results") or {}).items()
                    if r["category"] in ("malicious", "suspicious")
                ]
            )
            stored = sorted(
                (r["engine"], r["category"], r.get("result", ""))
                for r in d.get("detections", [])
            )
            verify(
                "engines",
                [(e, c) for e, c, l in stored],
                [(e, c) for e, c, l in raw_flags],
            )
            verify("labels", stored, raw_flags)
            verify("count", len(raw_flags), stats["malicious"] + stats["suspicious"])
            verify("reputation", d.get("reputation"), a.get("reputation"))
            if k in ("sha256", "md5"):
                compare_fields(
                    a,
                    {
                        "size": "size",
                        "type_extension": "extension",
                        "md5": "md5",
                        "sha256": "sha256",
                    },
                )
                verify(
                    "file_type",
                    d.get("file_type"),
                    a.get("type_description") or a.get("type_tag") or None,
                )
                cls = a.get("popular_threat_classification") or {}
                verify(
                    "threat_label",
                    d.get("threat_label"),
                    cls.get("suggested_threat_label") or None,
                )
                verify(
                    "names",
                    d.get("names", []),
                    list(
                        dict.fromkeys(
                            e["value"]
                            for e in (cls.get("popular_threat_name") or [])[:4]
                            if e.get("value")
                        )
                    ),
                )
                verify(
                    "last_submission",
                    d.get("last_submission"),
                    dt(a.get("last_submission_date")),
                )
            else:
                compare_fields(
                    a,
                    {
                        "country": "country",
                        "asn": "asn",
                        "as_owner": "owner",
                        "registrar": "registrar",
                        "last_http_response_code": "http_status",
                    },
                )
                verify("created", d.get("created"), dt(a.get("creation_date")))
                verify(
                    "categories",
                    d.get("categories", []),
                    sorted(set((a.get("categories") or {}).values()))[:6],
                )
            verify(
                "first_submission",
                d.get("first_submission"),
                dt(a.get("first_submission_date")),
            )
    elif s == pv.AB:
        a = payload["data"]
        verify("identity", a["ipAddress"], v)
        verify("status", out["status"], "matched")
        compare_fields(
            a,
            {
                "abuseConfidenceScore": "abuse_score",
                "totalReports": "reports",
                "numDistinctUsers": "reporters",
                "countryCode": "country",
                "usageType": "usage",
                "isp": "isp",
                "isTor": "tor",
            },
        )
        verify("last_report", d.get("last_report"), dt(a.get("lastReportedAt")))
    else:
        state = payload.get("query_status")
        data = payload.get("data")
        verify("state", state in ("ok", "no_result"), True)
        rows = (
            [
                r
                for r in data
                if r.get("ioc")
                and (k in ("md5", "sha256") or (r["ioc"] == v and r["ioc_type"] == k))
            ]
            if isinstance(data, list)
            else []
        )
        verify("status", out["status"], "matched" if rows else "no_match")
        if rows:
            a = rows[0]
            verify("relation", out.get("indirect"), k in ("md5", "sha256"))
            verify(
                "malware",
                d.get("malware"),
                a.get("malware_printable") or a.get("malware"),
            )
            verify(
                "threat",
                d.get("threat"),
                a.get("threat_type_desc") or a.get("threat_type"),
            )
            compare_fields(
                a, {"confidence_level": "confidence", "ioc_type": "ioc_type"}
            )
            for name in ("first_seen", "last_seen"):
                verify(name, d.get(name), dt(a.get(name)))
    return n, diff


def wait_for_day():
    now = datetime.now(UTC)
    return (now + timedelta(days=1)).replace(hour=0, minute=0, second=7, microsecond=0)


def run():
    if sys.argv[1:] not in (["--online"], ["--recheck"]):
        raise SystemExit("Pass --online for the frozen reference only.")
    load_dotenv(ROOT / ".env")
    if not all(os.getenv(key) for key in pv.KEYS.values()):
        raise SystemExit("Missing local keys")
    tasks = rechecks() if sys.argv[1:] == ["--recheck"] else batches()
    OUT.mkdir(exist_ok=True)
    db = engine.connect()
    original = pv.decode
    old_quota = engine.quota

    def paced(conn, s):
        blocked = old_quota(conn, s)
        if blocked:
            return blocked
        if s in (pv.TF, pv.VT):
            prev = engine.one(
                conn,
                "SELECT max(a.started) FROM attempts a JOIN checks c ON c.id=a.check_id WHERE c.provider=? AND c.mode='live'",
                s,
            )[0]
            if prev:
                until = datetime.fromisoformat(prev) + timedelta(seconds=15.15)
                if until > datetime.now(UTC):
                    return until.isoformat()
        return None

    def capture(s, k, v, payload):
        result = original(s, k, v, payload)
        try:
            n, diff = compare(s, k, v, payload, result)
        except (
            ValueError,
            TypeError,
            AttributeError,
            KeyError,
            IndexError,
            OverflowError,
            OSError,
        ) as e:
            n, diff = 0, ["audit-" + type(e).__name__]
        record(
            {
                "run": rid,
                "ref": feeds.fingerprint(k, v),
                "provider": s,
                "n": n,
                "diff": diff,
                "hash": digest(result),
            }
        )
        return result

    with patch.object(pv, "decode", capture), patch.object(engine, "quota", paced):
        for name, doc in tasks:
            path = OUT / (name + ".json")
            if path.exists():
                continue
            state = OUT / (name + ".id")
            kind = next(iter(unique(doc)))[0]
            if state.exists():
                rid = state.read_text().strip()
                row = engine.one(
                    db,
                    "select r.status,i.digest from runs r join imports i on i.id=r.import_id where r.id=?",
                    rid,
                )
                if (
                    not row
                    or row["digest"] != doc["digest"]
                    or row["status"] == "cancelled"
                ):
                    raise ValueError("Check saved run")
            else:
                for s in sources(kind):
                    used = engine.one(
                        db,
                        "SELECT count(*) FROM attempts a JOIN checks c ON a.check_id=c.id WHERE c.mode='live' AND c.provider=? AND a.started>=?",
                        s,
                        utc()[:10],
                    )[0]
                    if used + len(unique(doc)) + 2 > pv.LIMIT[s]:
                        print(
                            utc(),
                            "awaiting daily reset",
                            name,
                            s,
                            wait_for_day().isoformat(),
                            flush=True,
                        )
                        return 23
                p = engine.plan(db, doc, "live", fresh=True)
                if sum(
                    not r["reason"] and not r["cache"] for r in p["items"]
                ) != 2 * len(unique(doc)):
                    raise ValueError("Bad plan")
                rid = engine.begin(db, doc, mode="live", approval=digest(p), fresh=True)
                state.write_text(rid)
                print(utc(), name, rid[:6], flush=True)
            while True:
                action = engine.step(db, rid, pace=True)
                if not action:
                    break
                if isinstance(action, float):
                    time.sleep(min(5, action + 0.08))
            doc_out = report(db, rid)
            temp = path.with_suffix(".tmp")
            temp.write_text(json.dumps(doc_out, ensure_ascii=False), encoding="utf8")
            os.replace(temp, path)
            statuses = Counter(
                r.get("error", r["status"])
                for a in doc_out["alerts"]
                for r in a["iocs"][0]["providers"]
                if r["status"] != "not_applicable"
            )
            print(utc(), name, statuses, flush=True)
            if statuses["key_denied"] or statuses["rate_limit"]:
                return 24
    db.close()
    return 0


if __name__ == "__main__":
    sys.exit(run())
