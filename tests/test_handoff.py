"""Commission a synthetic site and drive the LangChain client against loopback."""

import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from watchtower.__main__ import mock
from watchtower.agents import worker
from watchtower.collect import cycle
from watchtower.core import connect, digest, now
from watchtower.notify import deliver
from watchtower.setup import SourceError, activate, build
from watchtower.web import metrics


class Handoff(unittest.TestCase):
    def test_handoff(self):
        tenant = "10000000-0000-0000-0000-000000000001"
        workspace = "10000000-0000-0000-0000-000000000002"
        cfg = {"tenant": tenant, "binding": "1" * 64}

        def relay(req):
            op = req["op"]
            if op == "discover":
                return dict(
                    approved=[workspace],
                    visible=[{"workspace": workspace}],
                    edr=False,
                    binding="1" * 64,
                )
            if op == "probe":
                if req["table"] != "SigninLogs":
                    raise SourceError("403")
                return [{"records": 11, "latest": None}]
            if op == "logs":
                t = req["hi"] - 200
                return [
                    dict(
                        ts=t + i,
                        actor="employee",
                        device="usual" if i < 10 else "other",
                        country="PL" if i < 10 else "DE",
                        result="0",
                        eid=str(i),
                    )
                    for i in range(11)
                ]
            return []

        class Echo(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/tokenize":
                    obj = {"count": 1950}
                else:
                    p = json.loads(req["messages"][-1]["content"])
                    data = mock("installer" if "tables" in p else "identity", p)
                    obj = dict(
                        id="chatcmpl-demo",
                        object="chat.completion",
                        created=now(),
                        model="qwen4",
                        choices=[
                            dict(
                                index=0,
                                finish_reason="stop",
                                message=dict(
                                    role="assistant", content=json.dumps(data)
                                ),
                            )
                        ],
                    )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(obj).encode())

        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(
                os.environ,
                {"WT_MODEL": "http://127.0.0.1:18080", "LANGSMITH_TRACING": "false"},
                clear=True,
            ),
        ):
            path = Path(d)
            db = connect(path, tenant)
            server = http.server.HTTPServer(("127.0.0.1", 18080), Echo)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                plan = build(cfg, relay)
                activate(path, plan, digest(plan), cfg)
                for src in json.loads((path / "active.json").read_text())["plan"][
                    "sources"
                ]:
                    cycle(db, src, relay)
                cards = []
                self.assertTrue(deliver(db, path, "mock", lambda u, p: cards.append(p)))
                self.assertEqual(len(cards), 1)
                while worker(db):
                    pass
                self.assertTrue(deliver(db, path, "mock", lambda u, p: cards.append(p)))
                self.assertEqual(len(cards), 2)
                self.assertEqual(
                    db.execute(
                        "select count(*) from jobs where state='done'"
                    ).fetchone()[0],
                    6,
                )
                self.assertIn("wt_urgent 1", list(metrics(db)))
            finally:
                db.close()
                server.shutdown()
                server.server_close()
