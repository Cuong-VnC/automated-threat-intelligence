"""Read-only UI replay of the 150 saved profiles, five studies and three event views."""

import logging
import sys
from pathlib import Path
from unittest.mock import patch

import dotenv
import requests
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src import engine
from src.analysis14 import PUB, dataset, interpret
from src.eval12 import measures
from src.investigate14 import GUIDE, logs


def isolated():
    return connect(":memory:")


connect = engine.connect


def verify():
    logging.getLogger(
        "streamlit.runtime.scriptrunner_utils.script_run_context"
    ).setLevel(logging.ERROR)
    with (
        patch.object(engine, "connect", isolated),
        patch.object(dotenv, "load_dotenv", return_value=False),
        patch.object(
            requests.Session,
            "request",
            side_effect=AssertionError("Unexpected network"),
        ),
    ):
        app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15)

        def render(page):
            app.session_state["page"] = page
            app.session_state["offset"] = 0
            app.run()
            assert not app.exception and not app.error
            return "\n".join(x.value for x in app.markdown)

        data = dataset()
        rows = data["rows"]
        assert len(rows) == len({row["fingerprint"] for row in rows}) == 150
        assert data["stats"] == measures(rows)
        for r in rows:
            app.session_state["jump14"] = r["id"]
            body = render(5)
            assert app.session_state["ioc14"] == r["id"]
            assert interpret(r)["title"] in body
            assert all(source in body for source in r["providers"])
        print("150 profiles verified", flush=True)
        for i, v in enumerate(
            (PUB / "Nghien-cuu-IOC.md").read_text(encoding="utf8").split("\n## ")[1:]
        ):
            app.session_state["study14"] = i
            body = render(7)
            assert v.splitlines()[3].strip() in body and "Hành động đề xuất" in body
        render(8)
        for a in logs():
            app.radio[0].set_value(a["event_id"]).run()
            assert not app.exception
            assert any(GUIDE[a["event_id"]][1] in x.value for x in app.markdown)
        render(9)
        app.multiselect[0].set_value([1102]).run()
        assert not app.get("download_button")
        print("5 studies, 3 events and report selection verified")


if __name__ == "__main__":
    verify()
