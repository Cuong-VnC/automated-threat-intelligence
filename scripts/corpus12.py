"""Freeze a stratified 300-row reference set before accessing the detector."""

import csv
import hashlib
import json
import re
from collections import Counter
from urllib.parse import urlsplit

from labels12 import ROOT, candidate, raw

SEED = "dauvet-v12-first"


def rank(v):
    return hashlib.sha256((SEED + "|" + v).encode()).hexdigest()


def build():
    rows = []
    used = set((ROOT / "data/samples/online30.txt").read_text().splitlines())
    groups = set()

    def pick(kind, y, entries):
        n = 0
        for v, source, group in sorted(entries, key=lambda t: (rank(t[0]), t[1])):
            val = candidate(v, kind)["value"]
            if not val or val in used or (group and group in groups):
                continue
            used.add(val)
            if group:
                groups.add(group)
            rows.append({"kind": kind, "label": y, "value": val, "source": source})
            n += 1
            if n == 30:
                return
        raise ValueError((kind, y, n))

    def lines(name):
        return (raw / name).read_text(encoding="utf-8-sig").splitlines()

    def obj(name):
        return json.loads((raw / name).read_text(encoding="utf8"))

    pick("ipv4", 1, [(u.strip(), "Blocklist.de", "") for u in lines("ip.txt")])
    pick(
        "ipv4",
        0,
        [
            (v[:-3], "GitHub Meta", "")
            for k in ("api", "web", "pages", "git")
            for v in obj("github.json")[k]
            if v.endswith("/32") and ":" not in v
        ],
    )
    phish = []
    for line in lines("phish.txt"):
        v = candidate(line, "url")["value"]
        if v:
            host = urlsplit(v).hostname
            if not re.fullmatch("[0-9.]+", host):
                phish.append((v, "OpenPhish", host))
    # Domain labels restricted to phishing URLs at the root. No URL from the same host in the URL split.
    pick(
        "domain",
        1,
        [
            (host, s, host)
            for v, s, host in phish
            if urlsplit(v).path == "/" and host.count(".") <= 2
        ],
    )
    pick("url", 1, phish)
    domains = "gnu.org rust-lang.org golang.org apache.org openssl.org debian.org ubuntu.com fedoraProject.org linuxfoundation.org postgresql.org mariadb.org docker.com kubernetes.io git-scm.com gitlab.com github.com nodejs.org ruby-lang.org php.net java.com swift.org kotlinlang.org sqlite.org r-project.org libreoffice.org blender.org inkscape.org videolan.org gimp.org audacityteam.org".lower().split()
    urls = [
        "https://docs.python.org/3/library/",
        "https://developer.mozilla.org/en-US/",
        "https://www.w3.org/TR/",
        "https://www.ietf.org/standards/",
        "https://www.icann.org/",
        "https://www.iana.org/domains",
        "https://www.rfc-editor.org/",
        "https://www.nasa.gov/",
        "https://www.esa.int/",
        "https://www.cern.ch/",
        "https://www.who.int/",
        "https://www.un.org/en/",
        "https://www.unesco.org/",
        "https://www.unicef.org/",
        "https://www.imf.org/",
        "https://www.worldbank.org/",
        "https://www.nist.gov/",
        "https://www.cisa.gov/",
        "https://owasp.org/",
        "https://www.eff.org/",
        "https://www.w3schools.com/",
        "https://www.khanacademy.org/",
        "https://www.mit.edu/",
        "https://www.stanford.edu/",
        "https://www.harvard.edu/",
        "https://www.cam.ac.uk/",
        "https://www.ox.ac.uk/",
        "https://www.ed.ac.uk/",
        "https://www.berkeley.edu/",
        "https://www.cornell.edu/",
    ]
    pick("domain", 0, [(h, "Public project", h) for h in domains])
    pick("url", 0, [(u, "Public website", urlsplit(u).hostname) for u in urls])
    for k in ("md5", "sha256"):
        bad = []
        for file in sorted(raw.glob("2026_*.csv")):
            for r in csv.DictReader(file.open(encoding="utf-8-sig")):
                if (
                    r.get("nature") == "malicious"
                    and r["indicator_type"] == "file"
                    and r["hash_type"] == k
                ):
                    bad.append(
                        (
                            r["data"],
                            "Bitdefender/" + file.name,
                            file.name + "/" + (r["additional_data"] or r["data"]),
                        )
                    )
        pick(k, 1, bad)
        good = []
        for pkg in ("requests", "urllib3", "certifi", "idna", "packaging", "pip"):
            for release, info in obj(pkg + ".json")["releases"].items():
                for file in info:
                    if (
                        not file["yanked"]
                        and file["packagetype"] == "bdist_wheel"
                        and file["upload_time"][:4] >= "2022"
                    ):
                        good.append(
                            (
                                file["digests"][k],
                                "PyPI/" + pkg + "/" + release,
                                file["filename"],
                            )
                        )
        pick(k, 0, good)
    assert len({x["value"] for x in rows}) == 300
    content = json.dumps(
        sorted(rows, key=lambda r: rank(r["value"])), sort_keys=True
    ).encode()
    out = raw / "frozen.json"
    if out.exists() and out.read_bytes() != content:
        raise ValueError("Reference set already frozen")
    out.write_bytes(content)
    print(
        "sha256",
        hashlib.sha256(content).hexdigest(),
        Counter((r["kind"], r["label"]) for r in rows),
    )


if __name__ == "__main__":
    build()
