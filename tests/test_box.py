import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from azure.direct import TABLES, Direct, query
from watchtower.__main__ import demo, mock
from watchtower.agents import Setup, claim, invoke, worker
from watchtower.collect import cycle, fetch
from watchtower.core import connect, digest, now, prune
from watchtower.detect import observe, snapshot
from watchtower.notify import deliver, send
from watchtower.setup import SourceError, activate, build
from watchtower.web import console

TENANT = "00000000-0000-0000-0000-000000000001"
WS = "00000000-0000-0000-0000-000000000002"
CFG = dict(tenant=TENANT, binding="1" * 64)


class Box(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        self.db = connect(self.path, TENANT)
        self.t = now() - 300

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def trigger(self):
        with self.db:
            return observe(
                self.db, "waf", dict(ts=self.t, target="gateway", blocked=201)
            )

    def n(self, t):
        return self.db.execute("select count(*) from " + t).fetchone()[0]

    def test_isolation(self):
        with self.assertRaises(ValueError):
            connect(self.path, "other")

    def test_demo(self):
        demo(self.db, self.path)
        self.assertEqual(self.n("cases"), 3)
        self.assertEqual(self.n("jobs where state='done'"), 19)
        self.assertIn("severity 3/4", (self.path / "cards.json").read_text())

    def test_dedup(self):
        self.trigger()
        self.trigger()
        self.assertEqual(self.n("outbox"), 1)

    def test_context_rotation(self):
        self.trigger()
        for i in range(5):
            observe(
                self.db, "waf", dict(ts=self.t + i + 1, target="gateway", blocked=222)
            )
        self.db.commit()

        def small(role, p):
            if len(p["evidence"]) > 2:
                raise OverflowError()
            return mock(role, p)

        worker(self.db, small)
        self.assertEqual(self.n("jobs where state='done'"), 1)
        self.assertEqual(self.n("evidence"), 6)

    def test_outage_and_delivery(self):
        self.trigger()

        def down(*a):
            raise ConnectionError()

        worker(self.db, down)
        deliver(self.db, self.path, "test", down)
        self.assertEqual(self.n("outbox where state='pending' and attempt=1"), 1)
        with self.db:
            self.db.execute("update outbox set due=0")
        sent = []
        deliver(self.db, self.path, "test", lambda u, p: sent.append(p))
        self.assertEqual(len(sent), 1)
        self.assertFalse(deliver(self.db, self.path))

    def test_bad_webhook(self):
        with self.assertRaises(ValueError):
            send("https://logic.azure.com.unknown.example", {})

    def test_stale_review(self):
        self.trigger()

        def changed(role, p):
            with self.db:
                observe(
                    self.db, "waf", dict(ts=self.t + 60, target="gateway", blocked=122)
                )
            return mock(role, p)

        worker(self.db, changed)
        self.assertEqual(self.n("jobs where state='done'"), 0)

    def test_lease(self):
        self.trigger()
        j = claim(self.db)
        self.db.close()
        self.db = connect(self.path, TENANT)
        self.assertIsNone(claim(self.db))
        with self.db:
            self.db.execute("update jobs set due=0")
        self.assertEqual(j["cid"], claim(self.db)["cid"])

    def test_probe(self):
        def fake(r):
            if r["op"] == "discover":
                return dict(
                    approved=[WS],
                    visible=[{"workspace": WS}],
                    edr=False,
                    binding="1" * 64,
                )
            if r["op"] == "probe":
                if r["table"] != "SigninLogs":
                    raise SourceError("403")
                return [{"records": 9, "latest": None}]
            return []

        plan = build(CFG, fake, mock)
        self.assertEqual(len(plan["gaps"]), len(TABLES) - 1)
        self.assertEqual(plan["sources"][0]["period"], 60)
        with self.assertRaises(ValueError):
            activate(self.path, plan, "wrong", CFG)
        activate(self.path, plan, digest(plan), CFG)
        self.assertTrue((self.path / "active.json").exists())
        plan["sources"][0]["query_example"] = "bad"
        with self.assertRaises(ValueError):
            activate(self.path, plan, digest(plan), CFG)

    def test_relay_scope(self):
        r = Direct(
            dict(
                tenant=TENANT,
                subscriptions=[WS],
                apps={},
                sentinel=[],
                graph_events=False,
                workspaces=[],
                mcp_workspace="",
            ),
            None,
        )
        with self.assertRaises(SourceError):
            r.run({"tenant": WS, "op": "discover"})
        with self.assertRaises(ValueError):
            r.logs(WS, "")
        with self.assertRaises(KeyError):
            query("Unknown", 0, 15)
        for t in TABLES:
            self.assertIn("take 5001", query(t, 1, 2))

    def test_atomic(self):
        s = dict(key="x", op="logs", table="SigninLogs", workspace=WS, period=60)
        cycle(
            self.db,
            s,
            lambda q: [
                dict(ts=self.t, actor="b", result="0"),
                dict(ts=self.t + 1, actor="a", result="0", x="Y" * 16000),
            ],
        )
        self.assertEqual(self.n("events"), 0)
        self.assertEqual(self.n("feeds where cursor=0 and err!=''"), 1)
        cycle(self.db, s, lambda q: [dict(ts=self.t, actor="b", result="0")])
        self.assertEqual(self.n("events"), 1)

    def test_split(self):
        def remote(r):
            if r["hi"] - r["lo"] > 60:
                raise SourceError("split")
            return [r["lo"]]

        self.assertEqual(fetch(remote, dict(op="logs"), 0, 240), [0, 60, 120, 180])

    def test_edr(self):
        observe(self.db, "edr", dict(eid="x", ts=self.t, severity="critical"))
        self.assertEqual(self.n("cases"), 0)

    def test_baseline(self):
        for i in range(10):
            observe(
                self.db,
                "managed",
                dict(
                    ts=self.t + i, target="a", actor="svc", eid=str(i), result="Success"
                ),
            )
        observe(
            self.db,
            "managed",
            dict(ts=self.t + 11, target="b", actor="svc", eid="new", result="0"),
        )
        self.assertEqual(self.n("cases"), 1)
        self.assertEqual(self.n("baseline where val='b'"), 0)

    def test_only_baselines_expire_without_archive(self):
        self.trigger()
        tables = ["cases", "jobs", "events", "outbox", "evidence"]
        before = [self.n(t) for t in tables]
        self.db.execute("insert into baseline values('x','a','test',1,1)")
        prune(self.db, now() + 181 * 86400)
        self.assertEqual(self.n("baseline"), 0)
        self.assertEqual([self.n(t) for t in tables], before)

    def test_html(self):
        with self.db:
            cid = observe(self.db, "pim", dict(ts=self.t, operation="PIM <script>"))
        self.assertNotIn("<script>", console(self.db, "/case/" + cid)[1])
        self.assertIn("wt_urgent", console(self.db, "/metrics")[1])

    def test_no_invented_citation(self):
        self.trigger()
        worker(self.db, lambda r, p: dict(mock(r, p), evidence_ids=["unknown"]))
        self.assertEqual(self.n("jobs where result='ValueError'"), 1)

    def test_two_step(self):
        self.trigger()

        def nextstep(r, p):
            return dict(
                mock(r, p),
                request="none" if p.get("last_lookup") else "recent_activity",
            )

        worker(self.db, nextstep)
        self.assertEqual(self.n("jobs where state='done'"), 1)

    def test_scope_and_inventory(self):
        with self.db:
            snapshot(
                self.db,
                "rbac",
                [dict(id="r1", principal="alice", scope="/subscriptions/s1", role="r")],
                self.t,
            )
            snapshot(
                self.db,
                "assets",
                [
                    dict(id="/subscriptions/s1/sites/a", access="Enabled"),
                    dict(id="/subscriptions/s10/sites/b", access="Enabled"),
                ],
                self.t,
            )
            cid = observe(
                self.db,
                "pim",
                dict(ts=self.t, actor="alice", operation="PIM role activation"),
            )
        info = json.loads(
            self.db.execute("select scope from cases where id=?", (cid,)).fetchone()[0]
        )
        self.assertEqual(info["candidate_resource_count"], 1)
        self.assertEqual(self.n("asset_history"), 3)

    def test_late_waf(self):
        with self.db:
            for n in [2, 3, 111, 118]:
                observe(self.db, "waf", dict(ts=self.t, target="gateway", blocked=n))
        self.assertEqual(self.n("cases"), 1)
        self.assertEqual(self.n("events"), 1)
        self.assertEqual(self.n("outbox"), 1)

    def test_failure_success(self):
        with self.db:
            for x in range(8):
                observe(
                    self.db,
                    "user",
                    dict(ts=self.t + x, actor="a", result="50126", eid=str(x)),
                )
            observe(
                self.db, "user", dict(ts=self.t + 10, actor="a", result="0", eid="ok")
            )
        self.assertEqual(self.n("cases where level=3"), 1)
        self.assertEqual(self.n("outbox"), 1)


class Endpoint(unittest.TestCase):
    def test_langchain_wire(self):
        paths = []

        class Local(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                paths.append(self.path)
                if self.path == "/tokenize":
                    response = dict(count=300)
                else:
                    schema = data["structured_outputs"]["json"]
                    answer = (
                        mock("installer", {})
                        if "fast_tables" in schema["properties"]
                        else mock("identity", {"evidence": [{"id": "abc"}]})
                    )
                    response = dict(
                        id="chatcmpl-demo",
                        object="chat.completion",
                        created=now(),
                        model="qwen4",
                        choices=[
                            dict(
                                index=0,
                                finish_reason="stop",
                                message=dict(
                                    role="assistant", content=json.dumps(answer)
                                ),
                            )
                        ],
                    )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(response).encode())

        with patch.dict(
            os.environ,
            {"WT_MODEL": "http://127.0.0.1:18080", "LANGSMITH_TRACING": "false"},
            clear=True,
        ):
            srv = http.server.HTTPServer(("127.0.0.1", 18080), Local)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                self.assertEqual(invoke("identity", {})["evidence_ids"], ["abc"])
                self.assertEqual(
                    invoke("installer", {}, Setup)["fast_tables"], ["SigninLogs"]
                )
                with self.assertRaises(OverflowError):
                    invoke("identity", {}, limit=2048)
                self.assertEqual(paths.count("/v1/chat/completions"), 2)
            finally:
                srv.shutdown()
                srv.server_close()
