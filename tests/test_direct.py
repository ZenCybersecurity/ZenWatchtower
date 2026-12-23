"""No Microsoft credentials or live tenant are needed."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from azure.direct import ARM, GRAPH, LOG, WORKSPACES, Direct, public, stamp
from watchtower import enrol, migrate, mswire, msworker, sentinel, vault
from watchtower.__main__ import mock
from watchtower.agents import worker
from watchtower.collect import cycle
from watchtower.core import ROOT, connect, digest, now
from watchtower.detect import observe
from watchtower.setup import activate, build


def example(name="full"):
    cfg = enrol.validate(json.loads((ROOT / f"azure/{name}.example.json").read_text()))
    for app in cfg["apps"].values():
        app.update(expires=now() + 3600, secret="not-a-secret")
    return cfg


class DirectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.cfg = example()
        self.w = self.cfg["workspaces"][0]
        self.sub = self.cfg["subscriptions"][0]
        self.t = self.cfg["tenant"]
        self.db = connect(self.dir, self.t)
        self.addCleanup(self.db.close)
        self.start = now() // 60 * 60 - 240
        self.end = self.start + 180
        self.calls = []
        self.provider = Direct(self.cfg, self.fake)
        self.safe = public(self.cfg)
        self.resource = f"/subscriptions/{self.sub}/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/site"

    def fake(self, api, url, p, role):
        self.calls.append((api, url, p, role))
        if api == ARM and "/incidents?" in url:
            return {
                "value": [
                    dict(
                        name="id",
                        id=self.resource + "/incident",
                        properties=dict(
                            lastModifiedTimeUtc=stamp(self.start),
                            status="Active",
                            severity="High",
                            incidentNumber=2,
                        ),
                    )
                ]
            }
        if api == GRAPH:
            if "/signIns?" in url:
                return {
                    "value": [
                        dict(
                            id="login",
                            userId=self.t,
                            status={"errorCode": 0},
                            createdDateTime=self.start,
                        )
                    ]
                }
            if "/directoryAudits?" in url:
                return {
                    "value": [
                        dict(
                            id="role",
                            initiatedBy={"user": {"id": self.t}},
                            activityDisplayName="Role activated",
                            activityDateTime=self.start,
                        )
                    ]
                }
            if "/alerts_v2?" in url:
                return {
                    "value": [
                        dict(
                            id="alert",
                            lastUpdateDateTime=stamp(self.start),
                            evidence=[dict(userAccount={"azureAdUserId": self.t})],
                        )
                    ]
                }
            return {"value": []}
        if api == LOG:
            if "summarize records=" in p["query"]:
                return {
                    "tables": [
                        dict(
                            columns=[{"name": "records"}, {"name": "latest"}],
                            rows=[[1, None]],
                        )
                    ]
                }
            return {"tables": [dict(columns=[{"name": "ts"}], rows=[])]}
        if "/subscriptions/" in url:
            return {"tenantId": self.t}
        return dict(
            data=[dict(id=self.resource, name="site", workspace=self.w)]
            if p["query"] == WORKSPACES
            else []
        )

    def remote(self, r):
        return self.provider.run(dict(r, tenant=self.t, binding=self.safe["binding"]))

    def test_no_secrets_in_metadata(self):
        self.assertNotIn(
            "not-a-secret", json.dumps(self.provider.run(dict(op="profile")))
        )
        self.cfg["apps"]["identity"]["expires"] += 60
        self.assertEqual(self.safe["binding"], public(self.cfg)["binding"])
        self.cfg["apps"]["identity"]["id"] = self.sub
        self.assertNotEqual(self.safe["binding"], public(self.cfg)["binding"])

    def test_duplicate_application(self):
        c = json.loads((ROOT / "azure/full.example.json").read_text())
        c["apps"]["security"] = c["apps"]["azure"]
        with self.assertRaises(ValueError):
            enrol.validate(c)

    def test_approved_workspace(self):
        with self.assertRaises(mswire.SourceError):
            self.remote(dict(op="probe", workspace=self.t, table="SigninLogs"))
        self.assertFalse(self.calls)

    def test_direct_commission_sentinel(self):
        plan = build(self.safe, self.remote, mock)
        activate(self.dir, plan, digest(plan), self.safe)
        self.assertFalse(plan["gaps"])
        self.assertNotIn("not-a-secret", str(plan))
        self.assertTrue(
            any(role == "security" and api == GRAPH for api, _, _, role in self.calls)
        )
        self.assertTrue(
            any(role == "azure" and api == LOG for api, _, _, role in self.calls)
        )
        self.assertTrue(
            any(role == "identity" and api == GRAPH for api, _, _, role in self.calls)
        )
        src = next(s for s in plan["sources"] if s["op"] == "sentinel")
        cycle(self.db, src, self.remote)
        self.assertEqual(
            tuple(self.db.execute("select level,status from cases").fetchone()),
            (3, "open"),
        )
        while worker(self.db, mock):
            pass
        self.assertEqual(
            self.db.execute("select count(*) from jobs where state='done'").fetchone()[
                0
            ],
            6,
        )
        cycle(self.db, src, self.remote, t=now() + 65)
        self.assertEqual(self.db.execute("select count(*) from cases").fetchone()[0], 1)

    def test_graph_only(self):
        c = example("graph-only")
        self.safe = public(c)
        self.provider = Direct(c, self.fake)
        plan = build(self.safe, self.remote, mock)
        self.assertEqual(
            {s["op"] for s in plan["sources"]}, {"signins", "audits", "roles"}
        )
        for s in plan["sources"]:
            cycle(self.db, s, self.remote)
        self.assertEqual(
            {r[0] for r in self.db.execute("select kind from events")}, {"user", "pim"}
        )
        self.assertTrue(all(call[0] == GRAPH for call in self.calls))

    def test_no_duplicate_source(self):
        self.cfg["graph_events"] = True
        self.safe = public(self.cfg)
        self.provider = Direct(self.cfg, self.fake)
        plan = build(
            self.safe,
            self.remote,
            lambda *a: dict(fast_tables=[], coverage_notes="test"),
        )
        self.assertFalse(
            {"SigninLogs", "AuditLogs"} & {s.get("table") for s in plan["sources"]}
        )
        self.assertTrue({"signins", "audits"} <= {s["op"] for s in plan["sources"]})

    def test_external_next_link(self):
        with patch.object(
            self.provider,
            "send",
            return_value={
                "value": [],
                "@odata.nextLink": "https://other.invalid/example",
            },
        ) as send:
            with self.assertRaises(ValueError):
                self.remote({"op": "roles"})
            self.assertEqual(send.call_count, 1)

    def test_window(self):
        with self.assertRaises(mswire.SourceError):
            self.remote(
                dict(
                    op="logs",
                    table="SigninLogs",
                    workspace=self.w,
                    lo=now() - 3700,
                    hi=now(),
                )
            )
        self.assertFalse(self.calls)

    def test_backoff(self):
        pool = msworker.Pool(self.cfg)
        with patch.object(
            msworker.Worker, "exchange", side_effect=mswire.SourceError("429")
        ) as issue:
            for msg in ("429", "backoff"):
                with self.assertRaisesRegex(mswire.SourceError, msg):
                    pool.call(GRAPH, GRAPH + "/x", None, "identity")
            self.assertEqual(issue.call_count, 1)

    def test_mcp_scope_and_result(self):
        with self.db:
            cid = observe(
                self.db, "pim", dict(ts=now(), actor=self.t, operation="Activate role")
            )
        rev, actor, q = sentinel.request_for(self.db, cid)
        self.assertIn(self.t, q)
        a = sentinel.counts(
            dict(
                tables=[
                    dict(
                        columns=["successes", "failures", "countries"],
                        rows=[[80, 2, 4]],
                    )
                ]
            )
        )
        sentinel.attach(self.db, cid, rev, actor, self.w, dict(a, token="forbidden"))
        self.assertNotIn(
            "forbidden",
            str([r[0] for r in self.db.execute("select body from evidence")]),
        )
        with self.assertRaises(ValueError):
            sentinel.attach(self.db, cid, rev, actor, self.w, a)
        with self.assertRaises(ValueError):
            sentinel.counts(dict(a, failures="unknown"))

    def test_mcp_rejects_non_user(self):
        with self.db:
            cid = observe(self.db, "waf", dict(ts=now(), target=self.t, blocked=1000))
        with self.assertRaises(ValueError):
            sentinel.request_for(self.db, cid)

    def test_offline_migration(self):
        v = vault
        pw = "long enough old password"
        dest = self.dir / "new"
        with patch.multiple(v, DATA=self.dir, RUN=self.dir / "tmp"):
            v.unlock(pw, True)
            with v.vault(True) as db:
                v.put(
                    db, "settings", dict(tenant=self.t, relay="old.example", teams=True)
                )
                v.put(db, "ssh", "old-test")
            oldkey = v.load("archivekey")
            with self.db:
                observe(self.db, "waf", dict(ts=now(), target=self.t, blocked=1000))
            with self.assertRaises(ValueError):
                migrate.migrate(self.dir, dest, self.sub, pw)
            self.assertFalse(dest.exists())
            self.assertEqual(migrate.migrate(self.dir, dest, self.t, pw)["cases"], 1)
            self.assertEqual(v.load("ssh"), "old-test")
            with self.assertRaises(FileExistsError):
                migrate.migrate(self.dir, dest, self.t, pw)
        with patch.multiple(v, DATA=dest, RUN=dest / "run"):
            v.unlock(pw)
            self.assertEqual(v.load("archivekey"), oldkey)
            self.assertFalse(v.load("ssh"))
            self.assertFalse(v.config()["teams"])
            self.assertFalse(v.config()["binding"])

    def test_handler_framing(self):
        import io
        import types

        class Memory:
            def __init__(self, line):
                self.line = line
                self.data = b""

            def settimeout(self, t):
                pass

            def makefile(self, *args):
                return io.BytesIO(self.line)

            def sendall(self, b):
                self.data += bytes(b)

        link = Memory(b'{"op":"profile"}\n')
        msworker.Handler(link, None, types.SimpleNamespace(provider=self.provider))
        self.assertEqual(json.loads(link.data)["data"], self.safe)
        self.assertNotIn(b"not-a-secret", link.data)
        link = Memory(b'{"op":"roles","tenant":"other"}\n')
        msworker.Handler(link, None, types.SimpleNamespace(provider=self.provider))
        self.assertIn("error", json.loads(link.data))

    def test_unix_transport(self):
        import threading

        sock = str(self.dir / "collector.sock")
        try:
            server = msworker.Service(sock, msworker.Handler)
        except PermissionError:
            self.skipTest("AF_UNIX blocked by host policy. Run on DGX.")
        server.provider = self.provider
        with server, patch.object(mswire, "SOCKET", sock):
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                self.assertEqual(
                    mswire.transport(self.safe, {"op": "profile"}), self.safe
                )
                self.assertEqual(
                    mswire.transport(self.safe, {"op": "discover"})["approved"],
                    [self.w],
                )
            finally:
                server.shutdown()
                t.join()

    def test_graph_time_window(self):
        with patch.object(
            self.provider, "graph", return_value=[dict(createdDateTime=stamp(self.end))]
        ) as req:
            self.assertEqual(self.provider.events("signins", self.start, self.end), [])
            self.assertIn("+le+", req.call_args[0][0])

    def test_no_query_injection(self):
        self.remote(
            dict(
                op="logs",
                workspace=self.w,
                table="SigninLogs",
                lo=self.start,
                hi=self.end,
                query="ignored",
                url="https://other.invalid",
            )
        )
        api, url, body, role = self.calls[-1]
        self.assertTrue(url.startswith(LOG + "/v1/workspaces/" + self.w))
        self.assertTrue(body["query"].startswith("SigninLogs | where"))
        self.assertNotIn("ignored", body["query"])

    def test_no_events_after_denial(self):
        src = dict(key="signins", op="signins", period=60)

        def denied(req):
            raise mswire.SourceError("403")

        cycle(self.db, src, denied)
        self.assertEqual(
            tuple(self.db.execute("select cursor,err from feeds").fetchone()),
            (0, "403"),
        )

    def test_profile_rotation_and_stale_activation(self):
        plan = build(self.safe, self.remote, mock)
        with self.assertRaises(ValueError):
            activate(self.dir, plan, digest(plan), dict(self.safe, binding="0" * 64))
