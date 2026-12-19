"""Validate source envelopes without following links or retaining confidential fields."""

import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import idna
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "data/samples"
SCHEMA = json.loads((ROOT / "config/alerts.schema.json").read_text(encoding="utf8"))
CHECK = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
LEVELS = ["informational", "low", "medium", "high", "critical"]
PROVIDERS = ["VirusTotal", "AbuseIPDB", "ThreatFox"]
KINDS = ["ipv4", "domain", "url", "md5", "sha256"]
XML_HOST = "schemas.microsoft.com"


def digest(obj):
    return hashlib.sha256(
        json.dumps(obj, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def clean(text):
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", " ", text).strip()


def label(text):
    if any(
        c in text for c in ["@", "?", "=", ":/", "\\", "[", "]", "<", ">"]
    ) or re.search(r"(?i)password|secret|token|api.key|bearer", text):
        return "Đã ẩn nội dung"
    return clean(text)[:180]


def defang(s):
    return (
        s.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def normal_host(value):
    host = idna.encode(
        value.removesuffix(".").lower(), uts46=True, std3_rules=True
    ).decode()
    if (
        len(host) > 253
        or host.endswith(".")
        or not host
        or re.fullmatch(r"[0-9.]+", host)
    ):
        raise ValueError
    return host


def limited(host):
    private = [
        "local",
        "internal",
        "localhost",
        "home",
        "arpa",
        "corp",
        "intranet",
        "lan",
        "invalid",
        "test",
        "example",
        "example.com",
        "example.net",
        "example.org",
        "onion",
    ]
    private += [
        v.strip().lower().strip(".")
        for v in os.getenv("INTERNAL_DOMAINS", "").split(",")
        if v.strip()
    ]
    return (
        "." not in host
        or any(host == p or host.endswith("." + p) for p in private)
        or not re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]+", host.split(".")[-1])
    )


def guess(s):
    if "://" in s:
        return "url"
    if "." in s and re.fullmatch("[0-9.]+", s):
        return "ipv4"
    if re.fullmatch("[a-fA-F0-9]{32}", s):
        return "md5"
    if re.fullmatch("[a-fA-F0-9]{64}", s):
        return "sha256"
    return "domain"


def candidate(raw, kind=None, scope="unclassified", synthetic=False):
    value = raw.strip()
    kind = kind or guess(value)

    def hidden(why, state="restricted"):
        return dict(
            kind=kind,
            scope=scope,
            handling=state,
            reason=why,
            display="[đã ẩn]",
            value=None,
        )

    if not value or len(value) > 2048 or clean(value) != value:
        return hidden("invalid_value", "invalid")
    host = None
    try:
        if kind in ("sha256", "md5"):
            if not re.fullmatch(
                "[a-fA-F0-9]{%d}" % (64 if kind == "sha256" else 32), value
            ):
                raise ValueError
            val = value.lower()
        elif kind == "ipv4":
            addr = ipaddress.IPv4Address(value)
            val = str(addr)
            if not (addr.is_global and not addr.is_multicast) and not (
                synthetic and val.startswith("192.0.2.")
            ):
                return hidden("non_public")
        elif kind == "url":
            u = urlsplit(value)
            if u.scheme not in ("http", "https") or not u.hostname:
                raise ValueError
            if (
                any(x in value for x in ["@", "?", "#", "\\", "%", " "])
                or u.username is not None
            ):
                return hidden("sensitive_url")
            if not re.fullmatch(r"[/A-Za-z0-9._~-]*", u.path) or re.search(
                r"(?i)token|auth|secret|password|session|login|users?|reset|key|[0-9]{6}|[a-z0-9_-]{20}",
                u.path,
            ):
                return hidden("sensitive_path")
            try:
                addr = ipaddress.ip_address(u.hostname)
                if addr.version != 4 or not addr.is_global or addr.is_multicast:
                    return hidden("non_public")
                host = str(addr)
            except ValueError:
                host = normal_host(u.hostname)
            if u.netloc.endswith(":") or u.port == 0:
                raise ValueError
            port = (
                ""
                if u.port in (None, 443 if u.scheme == "https" else 80)
                else f":{u.port}"
            )
            val = urlunsplit((u.scheme, host + port, u.path or "/", "", ""))
        else:
            if "." not in value and not re.fullmatch(r"[a-zA-Z0-9-]+", value):
                raise ValueError
            if "@" in value:
                return hidden("personal_data")
            val = host = normal_host(value)
        if scope == "non_public":
            return hidden("non_public")
        if host:
            if host == XML_HOST:
                return dict(
                    kind=kind,
                    scope=scope,
                    handling="restricted",
                    reason="xml_context",
                    display=defang(val),
                    value=None,
                )
            if (
                not host.replace(".", "").isdigit()
                and limited(host)
                and not (synthetic and host.endswith(".example"))
            ):
                return hidden("private_domain")
            if re.search(r"(?i)(?:token|secret|session|api-key)|[0-9]{8}", host):
                return hidden("sensitive_host")
        return dict(
            kind=kind,
            scope=scope,
            handling="eligible",
            reason="review_required",
            display=defang(val),
            value=val,
        )
    except (ValueError, UnicodeError, idna.IDNAError):
        return hidden("invalid_value", "invalid")


def parse(data, manual=False, demo=False):
    if len(data) > 10 * 1024 * 1024:
        raise ValueError("Tệp vượt quá 10 MiB.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("Cần tệp UTF-8.") from None
    if manual:
        rows = [(i, v.strip()) for i, v in enumerate(text.splitlines(), 1) if v.strip()]
        if not 1 <= len(rows) <= 100:
            raise ValueError("Cần từ 1 đến 100 dòng có dữ liệu.")
        if (
            demo
            and text.splitlines()
            != (SAMPLES / "ioc30.txt").read_text(encoding="utf8").splitlines()
        ):
            raise ValueError("Sai bộ mẫu.")
        alerts = [
            dict(
                alert_id=f"M-{i:03}",
                rule_title="Tra cứu thủ công",
                level=None,
                synthetic=demo,
                evidence_ids=[],
                iocs=[dict(value=v)],
            )
            for i, v in rows
        ]
        info = dict(
            origin="manual",
            source_run_id=None,
            sources=[],
            generated_at=None,
            schema_version=None,
        )
    else:
        try:
            env = json.loads(text)
        except (ValueError, RecursionError):
            raise ValueError("JSON không hợp lệ.") from None
        if (
            isinstance(env, dict)
            and isinstance(env.get("alerts"), list)
            and len(env["alerts"]) > 1000
        ):
            raise ValueError("Tối đa 1.000 cảnh báo.")
        if (
            isinstance(env, dict)
            and isinstance(env.get("alerts"), list)
            and sum(
                len(a["iocs"])
                for a in env["alerts"]
                if isinstance(a, dict) and isinstance(a.get("iocs"), list)
            )
            > 10000
        ):
            raise ValueError("Tối đa 10.000 vị trí IOC.")
        err = next(CHECK.iter_errors(env), None)
        if err:
            raise ValueError(
                "Sai schema 1.0 tại "
                + ".".join(map(str, err.path))
                + " ("
                + err.validator
                + ")"
            )
        alerts = env["alerts"]
        if len({a["alert_id"] for a in alerts}) != len(alerts):
            raise ValueError("Trùng alert_id.")
        if len({s["source_id"] for s in env["sources"]}) != len(env["sources"]):
            raise ValueError("Trùng source_id.")
        if any(
            not re.fullmatch(
                r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", a["rule_id"]
            )
            for a in alerts
        ):
            raise ValueError("rule_id không đúng định dạng UUID.")
        for stamp in [env["generated_at"]] + [a["timestamp"] for a in alerts]:
            try:
                if not datetime.fromisoformat(stamp).tzinfo:
                    raise ValueError
            except ValueError:
                raise ValueError(
                    "Thời điểm thiếu múi giờ hoặc sai định dạng."
                ) from None
        info = dict(
            origin="project1",
            source_run_id=label(env["run_id"]),
            schema_version="1.0",
            generated_at=env["generated_at"],
            sources=[
                {k: s[k] for k in ("source_id", "sha256", "synthetic")}
                for s in env["sources"]
            ],
        )
    info["synthetic"] = (
        demo
        or any(a["synthetic"] for a in alerts)
        or any(s["synthetic"] for s in info["sources"])
    )
    safe = []
    deny = set()
    for a in alerts:
        item = {
            k: v
            for k, v in a.items()
            if k not in ("user", "host", "iocs", "rule_title", "rule_status")
        }
        item["rule_title"] = label(a["rule_title"])
        if not manual:
            item["rule_status"] = label(a["rule_status"])
        for field in ("user", "host"):
            item[field + "_ref"] = (
                digest([info["source_run_id"], field, a[field]])[:16]
                if a.get(field)
                else None
            )
        item["items"] = []
        for obj in a["iocs"]:
            x = candidate(
                obj["value"], obj.get("type"), obj.get("scope", "unclassified"), demo
            )
            if x["reason"] == "non_public":
                key = candidate(obj["value"], obj.get("type")).get("value")
                if key:
                    deny.add(key)
            if x["kind"] == "url" and x["value"] is None:
                try:
                    deny.add(normal_host(urlsplit(obj["value"]).hostname or ""))
                except (ValueError, UnicodeError, idna.IDNAError):
                    pass
            item["items"].append(x)
        safe.append(item)
    for a in safe:
        for x in a["items"]:
            if x["value"] and (
                x["value"] in deny
                or (x["kind"] == "url" and urlsplit(x["value"]).hostname in deny)
            ):
                x.update(
                    value=None,
                    display="[đã ẩn]",
                    handling="restricted",
                    reason="restricted_context",
                )
    info["alerts"] = safe
    info["digest"] = digest(info)
    return info


def sources(kind):
    return ["VirusTotal", "AbuseIPDB" if kind == "ipv4" else "ThreatFox"]


def unique(doc):
    return {
        (x["kind"], x["value"]): x
        for a in doc["alerts"]
        for x in a["items"]
        if x["value"]
    }
