"""Keep a bounded, display-only subset of provider metadata. Never retain raw API bodies."""

import re
from datetime import UTC, datetime

SCHEMA = "source-detail-1"
CATEGORIES = (
    "malicious",
    "suspicious",
    "harmless",
    "undetected",
    "timeout",
    "failure",
    "type-unsupported",
    "confirmed-timeout",
)


def text(v, limit=96):
    if not isinstance(v, str):
        return None
    v = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", " ", v).strip()
    if not v or re.search(
        r"(?i)://|[<>\\@?]|(?:api[_ -]?key|bearer|password|token)\s*[:= ]", v
    ):
        return None
    return v[:limit]


def detection_label(value):
    # Some vendors issue signatures such as Malware@#ABC123. Keep only this
    # tightly scoped form in addition to ordinary labels. Never allow mail/links.
    if (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9_./!:-]{1,84}@#[a-zA-Z0-9_-]{1,48}", value)
        and "://" not in value
    ):
        return value
    return text(value, 140)


def integer(v, minimum=0, maximum=2**63 - 1):
    if type(v) is int and minimum <= v <= maximum:
        return v


def timestamp(v):
    try:
        if type(v) is int:
            return datetime.fromtimestamp(v, UTC).isoformat()
        if isinstance(v, str):
            t = datetime.fromisoformat(v.replace(" UTC", "+00:00"))
            if t.tzinfo:
                return t.astimezone(UTC).isoformat()
    except (ValueError, OverflowError, OSError):
        pass


def mapping(v):
    return v if isinstance(v, dict) else {}


def compact(**values):
    return {k: v for k, v in values.items() if v is not None and v != [] and v != {}}


def vt_details(kind, a):
    stats = mapping(a.get("last_analysis_stats"))
    counts = {
        k: stats[k] for k in CATEGORIES if integer(stats.get(k), 0, 100000) is not None
    }
    hits = []
    engines = mapping(a.get("last_analysis_results"))
    for name, entry in engines.items():
        row = mapping(entry)
        category = row.get("category")
        if category not in ("malicious", "suspicious"):
            continue
        engine = text(row.get("engine_name"), 60) or text(name, 60)
        if not engine:
            continue
        hits.append(
            compact(
                engine=engine,
                category=category,
                result=detection_label(row.get("result")),
            )
        )
        if len(hits) >= 256:
            break
    hits.sort(key=lambda h: (h["category"], h["engine"].casefold()))
    d = compact(
        schema=SCHEMA,
        stats=counts,
        detections=hits,
        reputation=integer(a.get("reputation"), -(10**9), 10**9),
    )
    if kind in ("md5", "sha256"):
        cls = mapping(a.get("popular_threat_classification"))
        labels = cls.get("popular_threat_name")
        candidates = []
        if isinstance(labels, list):
            for t in labels[:4]:
                name = text(mapping(t).get("value"), 50)
                if name and name not in candidates:
                    candidates.append(name)
        d.update(
            compact(
                threat_label=text(cls.get("suggested_threat_label")),
                names=candidates,
                file_type=text(a.get("type_description")) or text(a.get("type_tag")),
                extension=text(a.get("type_extension"), 16),
                size=integer(a.get("size")),
                first_submission=timestamp(a.get("first_submission_date")),
                last_submission=timestamp(a.get("last_submission_date")),
            )
        )
        for k, n in (("sha256", 64), ("md5", 32)):
            val = a.get(k)
            if isinstance(val, str) and re.fullmatch(f"[a-fA-F0-9]{{{n}}}", val):
                d[k] = val.lower()
    else:
        topics = sorted(
            {v for raw in mapping(a.get("categories")).values() if (v := text(raw, 60))}
        )[:6]
        d.update(
            compact(
                country=text(a.get("country"), 3),
                asn=integer(a.get("asn")),
                owner=text(a.get("as_owner")),
                registrar=text(a.get("registrar")),
                created=timestamp(a.get("creation_date")),
                categories=topics,
                http_status=integer(a.get("last_http_response_code"), 100, 599),
                first_submission=timestamp(a.get("first_submission_date")),
            )
        )
    return d


def ab_details(data):
    return compact(
        schema=SCHEMA,
        abuse_score=integer(data.get("abuseConfidenceScore"), 0, 100),
        reports=integer(data.get("totalReports")),
        reporters=integer(data.get("numDistinctUsers")),
        country=text(data.get("countryCode"), 3),
        usage=text(data.get("usageType")),
        isp=text(data.get("isp")),
        tor=data.get("isTor") if type(data.get("isTor")) is bool else None,
        last_report=timestamp(data.get("lastReportedAt")),
        window_days=30,
    )


def tf_details(row):
    return compact(
        schema=SCHEMA,
        malware=text(row.get("malware_printable")) or text(row.get("malware")),
        threat=text(row.get("threat_type_desc")) or text(row.get("threat_type")),
        confidence=integer(row.get("confidence_level"), 0, 100),
        first_seen=timestamp(row.get("first_seen")),
        last_seen=timestamp(row.get("last_seen")),
        ioc_type=text(row.get("ioc_type"), 20),
    )
