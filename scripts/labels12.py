"""Collect reference metadata only. No crawling, binary samples or vendor API keys."""

import csv
import hashlib
import io
import json
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.inputs import ROOT, candidate

raw = ROOT / "local" / "labels12"
raw.mkdir(exist_ok=True, parents=True)
session = requests.Session()
session.trust_env = False


def get(name, url):
    path = raw / name
    meta = raw / (name + ".meta")
    if not path.exists():
        with session.get(url, timeout=(6, 30), allow_redirects=False, stream=True) as r:
            if r.status_code != 200:
                raise ValueError((name, r.status_code))
            data = bytearray()
            for part in r.iter_content(65536):
                data.extend(part)
                if len(data) > 16_000_000:
                    raise ValueError(name)
        data.decode("utf-8-sig")
        meta.write_text(
            json.dumps(
                {
                    "url": url,
                    "fetched": datetime.now(UTC).isoformat(),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            ),
            encoding="utf8",
        )
        path.write_bytes(data)
    data = path.read_bytes()
    info = json.loads(meta.read_text(encoding="utf8"))
    assert info["url"] == url and hashlib.sha256(data).hexdigest() == info["sha256"]
    return data.decode("utf-8-sig")


def collect():
    get("ip.txt", "https://lists.blocklist.de/lists/all.txt")
    get("github.json", "https://api.github.com/meta")
    get(
        "phish.txt",
        "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt",
    )
    for pkg in ["requests", "urllib3", "certifi", "idna", "packaging", "pip"]:
        get(pkg + ".json", "https://pypi.org/pypi/" + pkg + "/json")
    data = json.loads(
        get(
            "bitdefender.json",
            "https://api.github.com/repos/bitdefender/malware-ioc/contents",
        )
    )
    for row in data:
        name = row["name"]
        if not re.fullmatch(r"20\d\d_[A-Za-z0-9_.-]+\.csv", name):
            continue
        text = get(
            name,
            "https://raw.githubusercontent.com/bitdefender/malware-ioc/master/" + name,
        )
        assert (
            hashlib.sha1(
                b"blob " + str(len(text.encode())).encode() + b"\0" + text.encode()
            ).hexdigest()
            == row["sha"]
            or hashlib.sha1(
                b"blob "
                + str(len((raw / name).read_bytes())).encode()
                + b"\0"
                + (raw / name).read_bytes()
            ).hexdigest()
            == row["sha"]
        )
        rd = csv.DictReader(io.StringIO(text))
        print(
            name,
            rd.fieldnames[:4],
            Counter(
                r.get("hash_type") or r.get("indicator_type")
                for r in rd
                if r.get("nature", "malicious") == "malicious"
            ).most_common(4),
        )
    print(
        "phish eligible",
        sum(
            bool(candidate(x)["value"])
            for x in (raw / "phish.txt").read_text(encoding="utf8").splitlines()
        ),
    )


if __name__ == "__main__":
    collect()
