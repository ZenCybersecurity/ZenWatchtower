"""Authenticated operator interface. Served only behind the mTLS gateway."""

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import uuid
from pathlib import Path

import pyotp
from flask import Flask, abort, g, redirect, render_template, request

from azure.direct import TABLES

from . import vault as v
from .archive import validate_sas
from .core import ROOT, digest, now, rows
from .jira import create, verify
from .mswire import SourceError, transport
from .notify import validate_url
from .web import report

COOKIE = "__Host-wt"
PAGES = {
    "overview": "Overview",
    "cases": "Investigations",
    "microsoft": "Microsoft tenant",
    "fortigate": "FortiGate",
    "connectors": "Jira & Teams",
    "storage": "Storage",
    "schedule": "Intervals",
    "agents": "Agent instructions",
    "audit": "Access history",
}
PERIODS = {
    **{t: 60 for t in TABLES},
    "assets": 900,
    "roles": 900,
    "rbac": 900,
    "edr": 60,
    "signins": 60,
    "audits": 60,
    "sentinel": 60,
}


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def login(cert, form):
    name = form.get("username", "")[:32].lower()
    password = form.get("password", "")[:512]
    code = form.get("code", "")
    at = now()
    with v.vault(True) as db:
        db.execute("delete from attempts where ts<?", (at - 600,))
        if (
            db.execute(
                "select count(*) from attempts where name=? or cert=?", (name, cert)
            ).fetchone()[0]
            >= 6
        ):
            return None
        row = db.execute("select * from people where name=?", (name,)).fetchone()
        valid = False
        if row:
            try:
                valid = v.PH.verify(row["pw"], password)
            except Exception:
                pass
        else:
            v.PH.hash(password)
        if valid and re.fullmatch("[0-9]{6}", code):
            totp = pyotp.TOTP(v.get(db, "mfa/" + name))
            for tick in (at // 30, at // 30 - 1, at // 30 + 1):
                if tick > row["tick"] and hmac.compare_digest(totp.at(tick * 30), code):
                    tok = secrets.token_urlsafe(48)
                    db.execute("update people set tick=? where name=?", (tick, name))
                    db.execute(
                        "delete from sessions where name=? or born<?",
                        (name, at - 28800),
                    )
                    db.execute(
                        "insert into sessions values(?,?,?,?,?)",
                        (sha(tok), name, at, at, cert),
                    )
                    db.execute(
                        "delete from attempts where name=? or cert=?", (name, cert)
                    )
                    v.log(db, name, "sign in")
                    return tok
        db.execute("insert into attempts values(?,?,?)", (at, name, cert))
        v.log(db, "unknown" if not row else name, "sign in denied")


def session(cert, token):
    with v.vault(True) as db:
        rec = db.execute(
            "select p.name,p.role,s.born,s.seen from sessions s join people p on p.name=s.name where hash=? and cert=?",
            (sha(token), cert),
        ).fetchone()
        if not rec or now() - rec["seen"] > 900 or now() - rec["born"] > 28800:
            return None
        if now() - rec["seen"] >= 20:
            db.execute("update sessions set seen=? where hash=?", (now(), sha(token)))
        return dict(rec)


def update(db, tab, form, approved):
    cfg = v.DEFAULT | v.get(db, "settings", {})

    def val(k):
        return form.get(k, "").strip()

    def number(k, a, b):
        x = int(val(k))
        if not a <= x <= b:
            raise ValueError(k)
        return x

    def field(k, pattern):
        s = val(k)
        if not re.fullmatch(pattern, s):
            raise ValueError(k)
        cfg[k] = s

    def credential(k, enabled, changed=False):
        if val("clear_" + k):
            db.execute("delete from vault where name=?", (k,))
        if val(k):
            if k == "teamsurl":
                validate_url(val(k))
            if k == "sas":
                validate_sas(val(k))
            if "\n" in val(k) or "\r" in val(k) or len(val(k)) > 4096:
                raise ValueError(k)
            v.put(db, k, val(k))
        elif changed:
            db.execute("delete from vault where name=?", (k,))
        if enabled and not v.get(db, k):
            raise ValueError("credential required")

    if tab == "microsoft":
        tenant = str(uuid.UUID(val("tenant")))
        if cfg["tenant"] and cfg["tenant"] != tenant:
            raise ValueError("tenant bound")
        if (v.DATA / "state.db").exists():
            bound = sqlite3.connect(v.DATA / "state.db")
            try:
                if bound.execute("select v from meta where k='tenant'").fetchone() != (
                    tenant,
                ):
                    raise ValueError("state tenant")
            finally:
                bound.close()
        cfg["tenant"] = tenant
        try:
            info = transport(cfg, {"op": "profile"})
        except SourceError:
            raise ValueError("collector unavailable") from None
        if info["tenant"] != tenant or val("binding") != info["binding"]:
            raise ValueError("profile mismatch")
        if (v.DATA / "active.json").exists() and cfg["binding"] != info["binding"]:
            raise ValueError("recommission")
        cfg["binding"] = info["binding"]
        cfg["mcp_enabled"] = bool(info.get("mcp_workspace"))
        for k in ("relay", "client_id", "hostkey"):
            cfg.pop(k, None)
    elif tab == "fortigate":
        old = cfg["fortihost"]
        cfg["forti"] = "forti" in form
        field("fortihost", r"[a-zA-Z0-9.-]+(:[0-9]{1,5})?|")
        if cfg["fortihost"] and cfg["fortihost"] not in approved:
            raise ValueError("Host not approved")
        if cfg["forti"] and not cfg["fortihost"]:
            raise ValueError()
        field("vdom", r"[A-Za-z0-9_.-]{1,64}")
        field("wan", r"[A-Za-z0-9_.-]{0,48}")
        field("device", "disk|memory")
        field("fortitype", "traffic/forward(/system)?")
        cfg.update(
            fortiperiod=number("fortiperiod", 30, 900),
            fortipages=number("fortipages", 1, 32),
            deny_only="deny_only" in form,
        )
        credential("fortitoken", cfg["forti"], old != cfg["fortihost"])
    elif tab == "connectors":
        old = cfg["cloud"]
        cfg.update(jira="jira" in form, teams="teams" in form)
        cfg["cloud"] = str(uuid.UUID(val("cloud"))) if val("cloud") else ""
        if cfg["jira"] and not cfg["cloud"]:
            raise ValueError()
        field("project", r"[A-Z][A-Z0-9_]{1,19}" if cfg["jira"] else r"[A-Z0-9_]{0,20}")
        field("issue", r"[A-Za-z0-9 _-]{1,48}")
        credential("jira_token", cfg["jira"], old != cfg["cloud"])
        credential("teamsurl", cfg["teams"])
    elif tab == "storage":
        old = (cfg["account"], cfg["container"])
        field("archive", "disabled|azure|mount")
        field(
            "account",
            r"[a-z0-9]{3,24}" if cfg["archive"] == "azure" else r"[a-z0-9]{0,24}",
        )
        field(
            "container",
            r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
            if cfg["archive"] == "azure"
            else r"[a-z0-9-]{0,63}",
        )
        credential(
            "sas", cfg["archive"] == "azure", old != (cfg["account"], cfg["container"])
        )
        cfg.update(hot=number("hot", 2, 168), reserve=number("reserve", 16, 512))
    elif tab == "schedule":
        cfg["periods"] = {
            k: number(k, 120 if k in ("assets", "roles", "rbac") else 60, 3600)
            for k in PERIODS
            if val(k)
        }
        cfg["context"] = number("context", 4096, 32768)
        cfg["workers"] = number("workers", 1, 10)
    elif tab == "agents":
        role = val("role")
        if role not in v.ROLES or len(val("instructions")) > 6000:
            raise ValueError()
        overrides = dict(cfg["instructions"])
        if val("instructions"):
            overrides[role] = val("instructions")
        else:
            overrides.pop(role, None)
        cfg["instructions"] = overrides
    else:
        raise ValueError("tab")
    v.put(db, "settings", cfg)


def create_app(host=None, approved=None):
    if host is None:
        host = Path("/etc/watchtower/fqdn").read_text().strip()
    app = Flask(__name__)
    app.url_map.redirect_defaults = False
    app.config.update(MAX_CONTENT_LENGTH=49152, TRUSTED_HOSTS=[host])
    if approved is None:
        approved = Path("/etc/watchtower/fortigate.allow").read_text().splitlines()

    @app.after_request
    def headers(r):
        r.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            }
        )
        return r

    @app.before_request
    def gate():
        cert = request.headers.get("X-Device", "")
        if request.host != host or not re.fullmatch(r"[a-fA-F0-9:]{32,100}", cert):
            abort(403)
        if (
            request.method == "POST"
            and request.headers.get("Origin") != "https://" + host
        ):
            abort(403)
        if request.endpoint in ("signin", "static"):
            return
        tok = request.cookies.get(COOKIE, "")
        g.account = session(cert, tok)
        if not g.account:
            if request.endpoint == "authorise":
                abort(401)
            return redirect("/login", 303)
        g.csrf = sha("csrf:" + tok)
        if request.method == "POST":
            if not secrets.compare_digest(g.csrf, request.form.get("csrf", "")):
                abort(403)
            if request.endpoint != "logout" and (
                g.account["role"] != "admin" or now() - g.account["born"] > 600
            ):
                abort(403)

    @app.route("/login", methods=["GET", "POST"])
    def signin():
        if request.method == "POST":
            tok = login(request.headers["X-Device"], request.form)
            if tok:
                r = redirect("/", 303)
                r.set_cookie(
                    COOKIE, tok, secure=True, httponly=True, samesite="Strict", path="/"
                )
                return r
        return render_template("login.html", error=request.method == "POST")

    @app.post("/logout")
    def logout():
        with v.vault(True) as db:
            db.execute(
                "delete from sessions where hash=?", (sha(request.cookies[COOKIE]),)
            )
            v.log(db, g.account["name"], "sign out")
        r = redirect("/login", 303)
        r.delete_cookie(COOKIE, secure=True, path="/")
        return r

    @app.get("/authorise")
    def authorise():
        return "", 204, {"X-WT-User": "wt-" + g.account["name"]}

    def database():
        db = sqlite3.connect(v.DATA / "state.db", timeout=8)
        if db.execute("select v from meta where k='tenant'").fetchone() != (
            v.config()["tenant"],
        ):
            db.close()
            abort(409)
        db.row_factory = sqlite3.Row
        return db

    @app.route("/", defaults={"tab": "overview"})
    @app.route("/ui/<tab>", methods=["GET", "POST"])
    def panel(tab):
        if tab not in PAGES:
            abort(404)
        admin = g.account["role"] == "admin"
        if not admin and tab not in ("overview", "cases"):
            abort(403)
        if request.method == "POST":
            if tab not in (
                "microsoft",
                "storage",
                "schedule",
                "agents",
                "fortigate",
                "connectors",
            ):
                abort(403)
            try:
                with v.vault(True) as db:
                    if request.form.get("revision") != digest(
                        v.DEFAULT | v.get(db, "settings", {})
                    ):
                        abort(409)
                    update(db, tab, request.form, approved)
                    v.log(
                        db,
                        g.account["name"],
                        "updated "
                        + tab
                        + (" " + request.form["role"] if tab == "agents" else ""),
                    )
            except (ValueError, TypeError):
                return redirect("/ui/" + tab + "?result=invalid", 303)
            return redirect(
                "/ui/"
                + tab
                + "?result=saved"
                + ("&role=" + request.form["role"] if tab == "agents" else ""),
                303,
            )
        role = request.args.get("role", "identity")
        if role not in v.ROLES:
            abort(404)
        cfg = v.config()
        with v.vault() as db:
            saved = {r[0] for r in db.execute("select name from vault")}

            history = rows(
                db,
                "select datetime(ts,'unixepoch') as ts,user,action from history order by rowid desc limit 100",
            )
        ctx = dict(cases=[], feeds=[], totals={}, status={}, detail=None, ticket=None)
        if (v.DATA / "state.db").exists() and tab in ("overview", "cases"):
            db = database()
            try:
                ctx.update(
                    cases=rows(
                        db,
                        "select id,level,reason,status,datetime(updated,'unixepoch') as stamp from cases order by updated desc limit 100",
                    ),
                    feeds=rows(
                        db,
                        "select name,datetime(nullif(ok,0),'unixepoch') as stamp,datetime(nullif(latest,0),'unixepoch') as latest,err from feeds order by name",
                    ),
                    status=dict(db.execute("select k,v from meta")),
                    totals={
                        k: db.execute(q).fetchone()[0]
                        for k, q in {
                            "Open cases": "select count(*) from cases where status='open'",
                            "Urgent": "select count(*) from cases where level>=3 and status='open'",
                            "Feed errors": "select count(*) from feeds where err!=''",
                            "Queued reviews": "select count(*) from jobs where state in ('ready','working')",
                        }.items()
                    },
                )
                if tab == "cases" and (cid := request.args.get("id")):
                    ctx["detail"] = report(db, cid)
                    ctx["ticket"] = db.execute(
                        "select status,issue from tickets where cid=?", (cid,)
                    ).fetchone()
                    if not ctx["detail"]["case"]:
                        abort(404)
            finally:
                db.close()
        cand = v.DATA / "candidate.json"
        candidate = (
            json.loads(cand.read_text())
            if cand.exists() and admin and tab == "microsoft"
            else None
        )
        planner = (
            json.loads((v.DATA / "plan.status").read_text())["state"]
            if (v.DATA / "plan.status").exists()
            else "No setup run recorded."
        )
        profile = None
        if tab == "microsoft":
            try:
                profile = transport(cfg, {"op": "profile"})
                for a in profile["apps"].values():
                    a["days"] = (a["expires"] - now()) // 86400
            except SourceError:
                pass
        return render_template(
            "panel.html",
            planner=planner,
            tab=tab,
            pages=PAGES,
            admin=admin,
            c=cfg,
            revision=digest(cfg),
            role=role,
            roles=v.ROLES,
            text=cfg["instructions"].get(
                role, (ROOT / f"agents/{role}.md").read_text()
            ),
            periods=PERIODS,
            profile=profile,
            saved=saved,
            approved=approved,
            history=history,
            candidate=candidate,
            checksum=digest(candidate),
            **ctx,
        )

    @app.post("/commission")
    def commission():
        from .setup import activate

        cfg = v.config()
        if not cfg["tenant"] or not cfg["binding"]:
            abort(400)
        if request.form.get("action") == "plan":
            (v.DATA / "plan.request").touch()
            outcome = "queued"
        elif request.form.get("action") == "activate" and request.form.get("reviewed"):
            candidate = json.loads((v.DATA / "candidate.json").read_text())
            try:
                try:
                    current = transport(cfg, {"op": "profile"})
                except SourceError:
                    abort(503)
                if (
                    current["tenant"] != cfg["tenant"]
                    or current["binding"] != cfg["binding"]
                ):
                    abort(409)
                activate(v.DATA, candidate, request.form.get("checksum"), cfg)
            except ValueError:
                abort(409)
            outcome = "activated"
        else:
            abort(400)
        with v.vault(True) as db:
            v.log(db, g.account["name"], outcome + " plan")
        return redirect("/ui/microsoft?result=" + outcome, 303)

    @app.post("/ticket/<cid>")
    def ticket(cid):
        if not re.fullmatch("WT-[a-f0-9]{16}", cid):
            abort(400)
        db = database()
        try:
            if request.form.get("action") == "verify":
                verify(db, v.config(), cid, request.form.get("key", ""))
            elif request.form.get("action") == "create":
                create(db, v.config(), cid)
            else:
                abort(400)
            status = "linked"
        except Exception:
            status = "verify"
        finally:
            db.close()
        with v.vault(True) as db:
            v.log(db, g.account["name"], "jira " + status + " " + cid[:19])
        return redirect("/ui/cases?id=" + cid + "&result=" + status, 303)

    @app.errorhandler(403)
    def denied(e):
        return (
            'Access denied. Changes require an administrator who signed in within 10 minutes. <a href="/login">Sign in</a>',
            403,
        )

    return app
