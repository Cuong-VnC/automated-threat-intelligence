"""Offline, one-time projection of existing local evidence. Never publish raw indicators."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reports/v14"


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    folder = ROOT / "local/online-v13"
    raw = ROOT / "local/labels12/frozen.json"
    ref = ROOT / "reports/v13/online150.json"
    snapshot = read(ref)
    assert sha(raw) == snapshot["corpus"]
    catalog = read(raw)
    by_run = {
        p.read_text().strip()[:6]: read(p.with_suffix(".json"))
        for p in folder.glob("*.id")
    }
    evidence = {}
    for row in snapshot["rows"]:
        k = row["kind"]
        record = catalog[int(row["id"][1:]) - 1]
        v = record["value"]
        assert hashlib.sha256((k + "\0" + v).encode()).hexdigest() == row["fingerprint"]
        display = (
            v.replace("https://", "hxxps://")
            .replace("http://", "hxxp://")
            .replace(".", "[.]")
        )
        batch = by_run[row["batch"]]
        matches = [a for a in batch["alerts"] if a["iocs"][0]["display"] == display]
        assert len(matches) == 1 and matches[0]["assessment"]["score"] == row["score"]
        item = {}
        for p in matches[0]["iocs"][0]["providers"]:
            if p["status"] == "not_applicable":
                continue
            s = p["provider"]
            assert p["status"] == row["providers"][s]["status"] and not p["cache"]
            d = p.get("details", {})
            facts = {
                key: d[key]
                for key in (
                    "stats",
                    "size",
                    "file_type",
                    "threat_label",
                    "abuse_score",
                    "reporters",
                    "reports",
                    "usage",
                )
                if key in d
            }
            if p.get("observed"):
                facts["observed"] = p["observed"]
            if s == "VirusTotal":
                assert len(d.get("detections", [])) == row["flags"]
                if row["id"] == "D035":
                    assert d["md5"] == "7c245595bc97373754cc5b453b3fed2b"
                    facts["examples"] = [
                        f"{i['engine']} · {i['result']}" for i in d["detections"][:4]
                    ]
            item[s] = facts
        evidence[row["id"]] = item
    p1 = ROOT.parent / "windows-threat-hunting/reports/runs/portfolio-release-demo"
    assert sha(p1 / "alerts.json") == sha(ROOT / "data/samples/alerts.json")
    events = {e["evidence_id"]: e for e in read(p1 / "events.json")["events"]}
    alerts = read(ROOT / "data/samples/alerts.json")["alerts"]
    logs = []
    for n in (1102, 4698, 4104):
        a = next(a for a in alerts if a["event_id"] == n)
        e = events[a["evidence_ids"][0]]
        assert (
            e["synthetic"]
            and a["synthetic"]
            and all(e[k] == a[k] for k in ("timestamp", "event_id", "host", "user"))
        )
        logs.append(e)
    assert all(
        len({e[k] for e in logs}) == 1 and logs[0][k]
        for k in ("user", "host", "user_sid", "logon_id")
    )
    assert all(
        t in logs[1]["data"]["TaskContent"].lower()
        for t in ("<hidden>true", "tasklist", "s-1-5-18")
    )
    assert all(
        t in logs[2]["data"]["ScriptBlockText"].lower()
        for t in ("training", "minidump", "lsass")
    )
    records = {
        e["evidence_id"]: {
            k: e[k]
            for k in ("record_id", "channel", "event_id", "timestamp", "provider")
        }
        for e in logs
    }
    OUT.mkdir(exist_ok=True)
    output = {
        "events_sha256": sha(p1 / "events.json"),
        "snapshot_sha256": sha(ref),
        "records": records,
        "common": ["host", "user_sid", "logon_id"],
        "ioc": evidence,
    }
    (OUT / "evidence.json").write_text(
        json.dumps(output, ensure_ascii=False, indent=2), encoding="utf8"
    )
    print(len(records), len(evidence))


if __name__ == "__main__":
    main()
