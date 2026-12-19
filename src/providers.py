"""Read-only reputation lookups. No submissions, DNS probes or URL visits."""

import base64
import os
import time
from datetime import datetime, timezone
from urllib.parse import quote

import requests

from .details import ab_details, tf_details, vt_details
from .inputs import SAMPLES, candidate, utc

VT, AB, TF = "VirusTotal", "AbuseIPDB", "ThreatFox"
KEYS = {VT: "VT_API_KEY", AB: "ABUSEIPDB_KEY", TF: "THREATFOX_KEY"}
LIMIT = {VT: 500, AB: 1000, TF: 100}


def result(status, **kw):
    return {"status": status, **kw}


def error(code, http=None, delay=0):
    return result("unavailable", error=code, http=http, delay=delay)


def match(points, signal, observed=None, indirect=False):
    return result(
        "matched", points=points, signal=signal, observed=observed, indirect=indirect
    )


def parse_time(v):
    if not v:
        return None
    if isinstance(v, int):
        return datetime.fromtimestamp(v, timezone.utc).isoformat()
    if isinstance(v, str) and v.endswith(" UTC"):
        v = v[:-4] + "+00:00"
    t = datetime.fromisoformat(v)
    return t.astimezone(timezone.utc).isoformat() if t.tzinfo else None


def number(n):
    if type(n) != int or n < 0:
        raise ValueError
    return n


def decode(source, kind, value, payload):
    if source == VT:
        obj = payload["data"]
        a = obj["attributes"]
        expected = {
            "ipv4": "ip_address",
            "domain": "domain",
            "md5": "file",
            "sha256": "file",
            "url": "url",
        }[kind]
        actual = a.get(kind) if kind in ("url", "md5", "sha256") else obj.get("id")
        if obj.get("type") != expected or actual != value:
            return error("identity")
        stats = a["last_analysis_stats"]
        n = number(stats["malicious"])
        s = number(stats["suspicious"])
        if not any(
            number(stats.get(k, 0))
            for k in ("malicious", "suspicious", "harmless", "undetected")
        ):
            return result("no_match")
        score = 60 if n >= 10 else 45 if n >= 3 else 20 if n else 10 if s else 0
        return dict(
            match(
                score,
                f"{n} độc hại, {s} nghi vấn",
                parse_time(a.get("last_analysis_date")),
            ),
            details=vt_details(kind, a),
        )
    if source == AB:
        data = payload["data"]
        if data["ipAddress"] != value:
            return error("identity")
        n = number(data["abuseConfidenceScore"])
        if n > 100:
            raise ValueError
        return dict(
            match(
                50 if n >= 75 else 30 if n >= 25 else 10 if n else 0,
                f"AbuseIPDB {n}/100 · 30 ngày",
                parse_time(data.get("lastReportedAt")),
            ),
            details=ab_details(data),
        )
    if payload["query_status"] == "no_result":
        return result("no_match")
    if payload["query_status"] != "ok":
        return error("query_error")
    indirect = kind in ("md5", "sha256")
    for row in payload["data"]:
        if not indirect and (row.get("ioc_type") != kind or row.get("ioc") != value):
            continue
        if indirect and not row.get("ioc"):
            continue
        seen = parse_time(row.get("last_seen") or row.get("first_seen"))
        return dict(
            match(
                20 if indirect else 55,
                "Liên hệ qua mã băm" if indirect else "Trùng khớp trực tiếp",
                seen,
                indirect,
            ),
            details=tf_details(row),
        )
    return result("no_match")


def fixture(source, kind, value):
    # Explicit deterministic dataset, never invent a match for user-supplied values.
    sample = SAMPLES / "ioc30.txt"
    keys = [
        candidate(line, synthetic=True)["value"]
        for line in sample.read_text(encoding="utf8").splitlines()[:20]
    ]
    if value not in keys:
        return result("no_match")
    i = keys.index(value)
    case = i % 4
    now = utc()
    if case == 3:
        return result("no_match")
    if source == VT:
        malicious = [4, 1, 0][case]
        if i in (8, 16):
            malicious = 10
        return decode(
            source,
            kind,
            value,
            dict(
                data=dict(
                    type={"ipv4": "ip_address", "domain": "domain", "url": "url"}.get(
                        kind, "file"
                    ),
                    id=value,
                    attributes={
                        kind: value,
                        "last_analysis_stats": dict(
                            malicious=malicious, suspicious=0, harmless=6
                        ),
                        "last_analysis_date": now,
                    },
                )
            ),
        )
    if source == AB:
        return decode(
            source,
            kind,
            value,
            dict(
                data=dict(
                    ipAddress=value,
                    abuseConfidenceScore=[80, 32, 0][case],
                    lastReportedAt=now,
                )
            ),
        )
    if case == 0 or i == 5:
        return decode(
            source,
            kind,
            value,
            dict(
                query_status="ok", data=[dict(ioc=value, ioc_type=kind, first_seen=now)]
            ),
        )
    return result("no_match")


def lookup(source, kind, value):
    key = os.getenv(KEYS[source])
    if not key:
        return error("missing_key")
    if candidate(value, kind)["value"] != value:
        return error("not_public")
    method = "GET"
    params = None
    body = None
    if source == VT:
        path = {
            "ipv4": "ip_addresses",
            "domain": "domains",
            "url": "urls",
            "md5": "files",
            "sha256": "files",
        }[kind]
        ident = (
            base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
            if kind == "url"
            else value
        )
        endpoint = (
            "https://www.virustotal.com/api/v3/" + path + "/" + quote(ident, safe="")
        )
        headers = {"x-apikey": key}
    elif source == AB:
        endpoint = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": key, "Accept": "application/json"}
        params = {"ipAddress": value, "maxAgeInDays": 30}
    elif source == TF:
        endpoint = "https://threatfox-api.abuse.ch/api/v1/"
        method = "POST"
        headers = {"Auth-Key": key}
        body = (
            {"query": "search_hash", "hash": value}
            if kind in ("sha256", "md5")
            else {"query": "search_ioc", "exact_match": True, "search_term": value}
        )
    else:
        return error("invalid_provider")
    try:
        with requests.Session() as s:
            s.trust_env = False
            start = time.monotonic()
            with s.request(
                method,
                endpoint,
                headers=headers,
                params=params,
                json=body,
                stream=True,
                timeout=(3, 7),
                allow_redirects=False,
            ) as r:
                code = r.status_code
                if code == 429:
                    after = r.headers.get("Retry-After", "")
                    return error(
                        "rate_limit",
                        429,
                        max(1, int(after))
                        if after.isdigit() and len(after) < 9
                        else 60,
                    )
                if code in (401, 403):
                    return error("key_denied", code)
                if code == 404 and source == VT:
                    return result("no_match", http=404)
                if code != 200:
                    return error("server" if 500 <= code < 600 else "http_error", code)
                data = bytearray()
                for part in r.iter_content(16384):
                    if time.monotonic() - start > 15:
                        return error("timeout")
                    if len(data) + len(part) > 1048576:
                        return error("size")
                    data.extend(part)
                import json

                return dict(decode(source, kind, value, json.loads(data)), http=200)
    except requests.Timeout:
        return error("timeout")
    except requests.RequestException:
        return error("network")
    except (
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        OverflowError,
        RecursionError,
        OSError,
    ):
        return error("invalid_response")
