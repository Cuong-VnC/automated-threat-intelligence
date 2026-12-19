"""Exact, type-separated IOC lookup. Only fingerprints are persisted in the feed index."""

import csv
import hashlib
import io
import json
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from urllib.parse import urlsplit

import requests

from .inputs import ROOT, candidate, utc

LOCAL = "IOC local"
PATH = ROOT / "local" / "intel-v12.json"
GH = "https://raw.githubusercontent.com/"
HASH = GH + "romainmarcoux/malicious-hash/main/full-hash-"
SOURCES = {
    "IPsum": [GH + "stamparm/ipsum/master/levels/3.txt"],
    "Marcoux MD5": [HASH + "md5-aa.txt"],
    "Marcoux SHA256": [HASH + "sha256-aa.txt", HASH + "sha256-ab.txt"],
    "PhishTank": [GH + "Sky-ey/mirror-phishtank/main/hosts.csv"],
}
SOURCE = {
    "ipv4": "IPsum",
    "md5": "Marcoux MD5",
    "sha256": "Marcoux SHA256",
    "url": "PhishTank",
    "domain": "PhishTank",
}
WEIGHT = {"ipv4": 55, "md5": 60, "sha256": 60, "url": 55, "domain": 50}


def fingerprint(kind, value):
    return hashlib.sha256((kind + "\0" + value).encode()).hexdigest()


def fetch(session, url):
    if url not in [u for group in SOURCES.values() for u in group]:
        raise ValueError("URL nguồn không hợp lệ.")
    with session.get(url, allow_redirects=False, stream=True, timeout=(5, 25)) as r:
        if r.status_code != 200:
            raise ValueError("Nguồn trả HTTP " + str(r.status_code))
        payload = bytearray()
        for block in r.iter_content(65536):
            payload.extend(block)
            if len(payload) > 12 * 1024**2:
                raise ValueError("Tệp quá lớn.")
    return bytes(payload)


def extract(source, blob):
    if source == "PhishTank":
        for row in csv.DictReader(io.StringIO(blob.decode("utf-8-sig"))):
            if row.get("online") != "yes" or row.get("verified") != "yes":
                continue
            if not row.get("url"):
                continue
            v = candidate(row["url"], "url")["value"]
            if not v:
                continue
            yield "url", v
            u = urlsplit(v)
            if (
                u.path == "/"
                and not u.port
                and not re.fullmatch(r"[0-9.]+", u.hostname)
            ):
                yield "domain", u.hostname
    else:
        kind = {"IPsum": "ipv4", "Marcoux MD5": "md5", "Marcoux SHA256": "sha256"}[
            source
        ]
        for line in blob.decode("utf-8-sig").splitlines():
            value = candidate(line, kind)["value"]
            if value:
                yield kind, value


def refresh(path=PATH):
    records = {k: set() for k in SOURCE}
    files = []
    with requests.Session() as s:
        s.trust_env = False
        for provider, urls in SOURCES.items():
            for url in urls:
                blob = fetch(s, url)
                count = 0
                for k, v in extract(provider, blob):
                    records[k].add(fingerprint(k, v))
                    count += 1
                if count < 50:
                    raise ValueError("Danh sách thiếu dữ liệu: " + provider)
                files.append(
                    {
                        "source": provider,
                        "url": url,
                        "sha256": hashlib.sha256(blob).hexdigest(),
                        "count": count,
                    }
                )
    if not all(records.values()):
        raise ValueError("Thiếu loại chỉ dấu.")
    meta = {
        "fetched": utc(),
        "expires": (datetime.now(UTC) + timedelta(hours=48)).isoformat(),
        "files": files,
        "counts": {k: len(v) for k, v in records.items()},
    }
    path.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(
            json.dumps(
                {"meta": meta, "index": {k: sorted(v) for k, v in records.items()}},
                sort_keys=True,
            ).encode()
        )
    os.replace(f.name, path)
    return meta


@lru_cache(2)
def _load(path, stamp, size):
    if not 0 < size < 50 * 1024**2:
        raise ValueError("Kích thước dữ liệu không hợp lệ.")
    blob = path.read_bytes()
    data = json.loads(blob)
    meta = data["meta"]
    if set(data["index"]) != set(SOURCE) or set(meta["counts"]) != set(SOURCE):
        raise ValueError("Sai cấu trúc chỉ mục.")
    table = {k: frozenset(values) for k, values in data["index"].items()}
    if any(
        len(v) != meta["counts"][k]
        or not v
        or any(not re.fullmatch("[0-9a-f]{64}", key) for key in v)
        for k, v in table.items()
    ):
        raise ValueError("Chỉ mục không đầy đủ.")
    return meta, table, hashlib.sha256(blob).hexdigest()


def current(path=None):
    path = path or PATH
    try:
        st = path.stat()
        meta, index, version = _load(path, st.st_mtime_ns, st.st_size)
        now = datetime.now(UTC)
        fetched = datetime.fromisoformat(meta["fetched"])
        expires = datetime.fromisoformat(meta["expires"])
        if not (fetched <= now < expires <= fetched + timedelta(hours=48, seconds=1)):
            return None
        return meta, index, version
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return None


def lookup(snapshot, kind, value):
    meta, index, version = snapshot
    source = SOURCE[kind]
    match = fingerprint(kind, value) in index[kind]
    result = {
        "status": "matched" if match else "no_match",
        "list_source": source,
        "snapshot": version,
    }
    if match:
        reason = "Tên miền của URL gốc" if kind == "domain" else "Khớp chính xác"
        result.update(
            signal=source + " · " + reason,
            points=WEIGHT[kind],
            observed=meta["fetched"],
            indirect=False,
        )
    return result


if __name__ == "__main__":
    print(refresh()["counts"])
