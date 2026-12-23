import os
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pyotp
from cryptography.fernet import InvalidToken

from azure.direct import Direct
from watchtower import admin, archive, fortigate, jira
from watchtower import vault as v
from watchtower.__main__ import demo
from watchtower.core import connect, now, rows
from watchtower.detect import observe
from watchtower.mswire import SourceError

T = "10000000-0000-0000-0000-000000000022"
HOST = "https://wt.example"
DEVICE = "a" * 40


class Box(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.p = patch.multiple(v, DATA=self.path, RUN=self.path / "run")
        self.p.start()
        self.master = "A test only unlock phrase."
        v.unlock(self.master, True)
        self.seed = pyotp.random_base32()
        self.pw = "test credential " + os.urandom(8).hex()
        with v.vault(True) as db:
            v.put(db, "settings", {"tenant": T})
            v.user(db, "alice", "admin", self.pw, self.seed, 0)
        self.app = admin.create_app("wt.example", ["f.example"])
        self.app.testing = True
        self.client = self.app.test_client()
        self.db = connect(self.path, T)

    def tearDown(self):
        self.db.close()
        self.p.stop()
        self.temp.cleanup()

    def req(self, path, form=None, dev=DEVICE, origin=HOST):
        return self.client.open(
            path,
            method="POST" if form is not None else "GET",
            base_url=HOST,
            headers={"X-Device": dev, "Origin": origin},
            data=form,
        )

    def signin(self, code=None):
        return self.req(
            "/login",
            dict(
                username="alice",
                password=self.pw,
                code=code or pyotp.TOTP(self.seed).now(),
            ),
        )

    def form(self, path):
        page = self.req(path).text
        return dict(re.findall('name="(csrf|revision)" value="(.*?)"', page))

    def test_auth(self):
        self.assertEqual(self.req("/authorise").status_code, 401)
        self.assertEqual(self.req("/login", dev="").status_code, 403)
        self.assertEqual(self.signin("wrong").status_code, 200)
        r = self.signin()
        self.assertEqual(r.status_code, 303)
        for flag in ("HttpOnly", "Secure", "SameSite=Strict"):
            self.assertIn(flag, r.headers["Set-Cookie"])
        self.assertEqual(self.req("/authorise").headers["X-WT-User"], "wt-alice")
        self.assertEqual(self.req("/authorise", dev="b" * 40).status_code, 401)
        self.assertEqual(self.req("/logout", {}).status_code, 403)
        self.assertEqual(
            self.req(
                "/logout", self.form("/"), origin="https://external.example"
            ).status_code,
            403,
        )
        self.assertEqual(self.req("/logout", self.form("/")).status_code, 303)
        self.assertEqual(self.req("/authorise").status_code, 401)

    def test_replay(self):
        code = pyotp.TOTP(self.seed).now()
        self.signin(code)
        self.assertEqual(self.signin(code).status_code, 200)
        with v.vault(True) as db:
            db.execute("update sessions set seen=0")
        self.assertEqual(self.req("/authorise").status_code, 401)

    def test_permissions(self):
        with v.vault(True) as db:
            db.execute("update people set role='viewer'")
        self.signin()
        self.assertEqual(self.req("/ui/agents").status_code, 403)
        self.assertEqual(self.req("/ui/cases").status_code, 200)
        self.assertEqual(
            self.req("/commission", dict(self.form("/"), action="plan")).status_code,
            403,
        )

    def test_pages(self):
        demo(self.db, self.path)
        self.signin()
        for tab in admin.PAGES:
            self.assertEqual(self.req("/ui/" + tab).status_code, 200)
        cid = self.db.execute("select id from cases limit 1").fetchone()[0]
        self.assertEqual(self.req("/ui/cases?id=" + cid).status_code, 200)

    @patch(
        "watchtower.admin.transport",
        return_value=dict(
            tenant=T,
            binding="1" * 64,
            apps={},
            subscriptions=[],
            workspaces=[],
            sentinel=[],
        ),
    )
    def test_microsoft(self, transport):
        self.signin()
        path = "/ui/microsoft"
        data = dict(
            self.form(path),
            tenant=T,
            binding="1" * 64,
        )
        self.assertIn("saved", self.req(path, data).location)
        self.assertEqual(v.config()["binding"], "1" * 64)
        data.update(self.form(path), tenant=T[:-1] + "1")
        self.assertIn("invalid", self.req(path, data).location)
        self.assertIn(
            "queued",
            self.req("/commission", dict(self.form(path), action="plan")).location,
        )
        self.assertTrue((self.path / "plan.request").exists())

    def test_write_only(self):
        self.signin()
        token = "dummy-token-" + os.urandom(16).hex()
        path = "/ui/connectors"
        data = dict(
            self.form(path),
            issue="Task",
            project="OPS",
            cloud=T,
            jira="on",
            jira_token=token,
        )
        self.assertIn("saved", self.req(path, data).location)
        self.assertNotIn(token, self.req(path).text)
        self.assertEqual(v.load("jira_token"), token)
        for marker in (self.seed, self.pw, token, "BEGIN OPENSSH PRIVATE KEY"):
            self.assertNotIn(marker.encode(), (self.path / "config.db").read_bytes())
        self.assertEqual(self.req(path, data).status_code, 409)
        with self.assertRaises(InvalidToken):
            v.unlock("wrong")
        v.unlock(self.master)
        self.assertEqual(v.load("jira_token"), token)

    def test_limits_and_prompts(self):
        self.signin()
        path = "/ui/schedule"
        f = dict(self.form(path), context="40960", workers="4")
        self.assertIn("invalid", self.req(path, f).location)
        self.assertIn(
            "saved", self.req(path, dict(f, context="8192", SigninLogs="120")).location
        )
        self.assertEqual(v.config()["periods"]["SigninLogs"], 120)
        path = "/ui/agents"
        f = dict(self.form(path), role="common", instructions="Override")
        self.assertIn("invalid", self.req(path, f).location)
        self.req(
            path,
            dict(f, role="web", instructions="</textarea><script>alert()</script>"),
        )
        self.assertNotIn("<script>", self.req(path + "?role=web").text)

    def test_forti_host_binding(self):
        self.signin()
        path = "/ui/fortigate"
        data = dict(
            self.form(path),
            forti="on",
            vdom="root",
            fortihost="bad.example",
            fortitype="traffic/forward",
            device="disk",
            fortiperiod="60",
            fortipages="4",
            fortitoken="secret",
        )
        self.assertIn("invalid", self.req(path, data).location)
        self.assertIn(
            "saved", self.req(path, dict(data, fortihost="f.example")).location
        )

    def test_readback(self):
        r = dict(ts=now() - 4 * 3600, actor="user", result="0", device="demo")
        with self.db:
            observe(self.db, "user", r)
        cfg = {"hot": 2, "tenant": T}
        key = v.load("archivekey").encode()
        with self.assertRaises(InvalidToken):
            archive.move(self.db, cfg, "events", key, lambda *a: b"broken")
        self.assertEqual(len(rows(self.db, "select * from events")), 1)
        result = []

        def store(cfg, k, b):
            result.append(b)
            return b

        self.assertEqual(archive.move(self.db, cfg, "events", key, store), 1)
        self.assertEqual(len(rows(self.db, "select * from events")), 0)
        self.assertNotIn(b"demo", result[0])
        with v.vault(True) as db:
            v.put(db, "settings", cfg)
        file = self.path / "batch"
        file.write_bytes(result[0])
        self.assertEqual(archive.read_object(file)["table"], "events")

    def test_archive_cas(self):
        with self.db:
            observe(self.db, "user", dict(ts=now() - 20000, actor="u", result="0"))

        def mutate(cfg, k, b):
            with self.db:
                self.db.execute("update events set body='{}'")
            return b

        archive.move(
            self.db,
            dict(hot=2, tenant=T),
            "events",
            v.load("archivekey").encode(),
            mutate,
        )
        self.assertEqual(len(rows(self.db, "select * from events")), 1)

    def test_case_archive(self):
        with self.db:
            observe(self.db, "waf", dict(ts=now() - 20000, target="x", blocked=1000))

        def move():
            return archive.move(
                self.db,
                dict(hot=2, tenant=T),
                "cases",
                v.load("archivekey").encode(),
                lambda c, n, b: b,
            )

        self.assertEqual(move(), 0)
        with self.db:
            self.db.execute("update cases set status='closed'")
        self.assertEqual(move(), 0)
        with self.db:
            self.db.execute("update outbox set state='accepted'")
        self.assertEqual(move(), 1)
        self.assertEqual(len(rows(self.db, "select * from evidence")), 0)

    def test_jira(self):
        with self.db:
            cid = observe(self.db, "waf", dict(ts=now(), target="x", blocked=1000))

        async def mock(cfg, tool, args):
            self.assertIn(tool, ["createJiraIssue", "getJiraIssue"])
            self.assertNotIn("blocked", str(args))
            return "SEC-1 " + cid

        cfg = dict(jira=True, project="SEC", issue="Task")
        jira.create(self.db, cfg, cid, mock)
        with self.assertRaises(sqlite3.IntegrityError):
            jira.create(self.db, cfg, cid, mock)
        jira.verify(self.db, cfg, cid, "SEC-1", mock)
        with self.assertRaises(ValueError):
            jira.verify(self.db, cfg, cid, "BAD-1", mock)

    def test_fortigate(self):
        cfg = dict(v.DEFAULT, fortihost="fg.example")
        t = now() // 60 * 60
        r = [
            dict(
                eventtime=(t + i % 60) * 1000000000,
                sessionid=i,
                action="deny",
                srcip="192.0.2.1",
                policyid=i % 7,
            )
            for i in range(799)
        ]
        r.append(r[-1])

        def read(p):
            return dict(results=r[p["start"] - 1 : p["start"] + 399], total_lines=800)

        counts = fortigate.aggregate(cfg, t, t + 60, read)
        self.assertEqual(counts[0]["errors"], 799)
        self.assertNotIn("192.0.2.1", str(counts))
        self.assertEqual(len(counts[0]["top_policy_counts"]), 5)
        with self.assertRaises(fortigate.Saturated):
            fortigate.aggregate(dict(cfg, fortipages=1), t, t + 60, read)
        with self.assertRaises(fortigate.Incomplete):
            fortigate.aggregate(cfg, t + 60, t + 120, read)

    def test_gap(self):
        def read(*a):
            raise fortigate.Saturated()

        t = now()
        fortigate.cycle(self.db, v.DEFAULT, t, read)
        fortigate.cycle(self.db, v.DEFAULT, t + 180, read)
        self.assertEqual(
            tuple(self.db.execute("select cursor,err from feeds").fetchone()),
            ((t - 30) // 60 * 60 - 180, "Saturated"),
        )

    def test_sas(self):
        with self.assertRaises(ValueError):
            archive.validate_sas("sp=rwd&sig=123")
        archive.validate_sas("sp=rc&sig=fake&sr=c&spr=https")

    def test_changed_profile(self):
        client = Direct(
            dict(
                tenant=T,
                subscriptions=[T],
                apps={},
                sentinel=[],
                graph_events=False,
                workspaces=[],
                mcp_workspace="",
            ),
            None,
        )
        with self.assertRaises(SourceError):
            client.run({"op": "roles", "tenant": T, "binding": "0" * 64})

    def test_legacy_plan(self):
        from watchtower.core import digest
        from watchtower.setup import validate_plan

        plan = dict(tenant=T, relay="old")
        with self.assertRaises(ValueError):
            validate_plan(plan, digest(plan), dict(tenant=T))

    def test_destination_change(self):
        with v.vault(True) as db:
            v.put(db, "settings", {"tenant": T, "fortihost": "new.test"})
            v.put(db, "fortitoken", "dummy")
        self.assertEqual(
            v.bound_secret({"fortihost": "new.test"}, "fortitoken", "fortihost"),
            "dummy",
        )
        with self.assertRaises(ValueError):
            v.bound_secret({"fortihost": "old.test"}, "fortitoken", "fortihost")

    def test_other_database(self):
        self.signin()
        with self.db:
            self.db.execute("update meta set v='other' where k='tenant'")
        self.assertEqual(self.req("/ui/cases").status_code, 409)

    def test_write_lifetime(self):
        self.signin()
        f = self.form("/")
        with v.vault(True) as db:
            db.execute("update sessions set born=born-601")
        self.assertEqual(
            self.req("/commission", dict(f, action="plan")).status_code, 403
        )
        self.assertEqual(self.req("/authorise").status_code, 204)
