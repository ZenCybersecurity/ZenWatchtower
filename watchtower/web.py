"""Loopback-only metrics and read-only case console. Use an authenticated tunnel."""

import html
import http.server
import json
import re

from .core import now, rows


def metrics(db):
    yield "wt_clock " + str(now())
    from .mswire import SourceError, transport

    try:
        info = transport({"tenant": ""}, {"op": "profile"})
        yield "wt_ms_available 1"
        for k, v in info["apps"].items():
            if k in ("azure", "security", "identity"):
                yield (
                    'wt_ms_credential_seconds{role="'
                    + k
                    + '"} '
                    + str(v["expires"] - now())
                )
    except SourceError:
        yield "wt_ms_available 0"
    for name, q in {
        "archive_problem": "select case when exists(select 1 from meta where k='archive' and v='healthy') and exists(select 1 from meta where k='archive_check' and cast(v as integer)>unixepoch()-300) then 0 else 1 end",
        "forti_denies": "select coalesce(sum(json_extract(body,'$.errors')),0) from events where kind='forti' and ts>unixepoch()-900",
        "jira_pending": "select count(*) from tickets where status!='linked'",
        "open": "select count(*) from cases where status='open'",
        "urgent": "select count(*) from cases where status='open' and level>=3",
        "queued": "select count(*) from jobs where state in ('ready','working')",
        "review": "select count(*) from jobs where state='review'",
        "delivery_errors": "select count(*) from outbox where state='dead'",
        "teams_preview": "select count(*) from outbox where state='preview'",
        "public_candidates": "select count(*) from inventory where feed='assets' and json_extract(body,'$.potential_public')=1",
        "assignments": "select count(*) from inventory where feed in ('roles','rbac')",
        "gaps": "select coalesce((select v from meta where k='gaps'),0)",
        "failed_feeds": "select count(*) from feeds where err!=''",
        "waf_blocks": "select coalesce(sum(json_extract(body,'$.blocked')),0) from events where kind='waf' and ts>unixepoch()-900",
        "last_model_success": "select coalesce(max(ts),0) from audit where action like '%-done'",
    }.items():
        yield "wt_" + name + " " + str(db.execute(q).fetchone()[0])
    for i, r in enumerate(rows(db, "select * from feeds order by name")):
        label = '{source="' + r["name"].split("/")[-1] + '",slot="' + str(i) + '"}'
        yield "wt_last_poll" + label + " " + str(r["ok"])
        yield "wt_latest_event" + label + " " + str(r["latest"])
        yield "wt_feed_error" + label + " " + str(int(bool(r["err"])))
    for kind in [
        "user",
        "noninteractive",
        "managed",
        "service",
        "waf",
        "forti",
        "access",
        "pim",
        "control",
        "graph",
        "edr",
        "sentinel",
    ]:
        yield (
            'wt_rows_15m{kind="'
            + kind
            + '"} '
            + str(
                db.execute(
                    "select count(*) from events where kind=? and ts>?",
                    (kind, now() - 900),
                ).fetchone()[0]
            )
        )
    for role in ["identity", "workload", "exposure", "web", "privilege", "sentinel"]:
        yield (
            'wt_cases_24h{domain="'
            + role
            + '"} '
            + str(
                db.execute(
                    "select count(*) from jobs j join cases c on c.id=j.cid where j.role=? and c.created>?",
                    (role, now() - 86400),
                ).fetchone()[0]
            )
        )


def report(db, cid):
    return {
        "case": rows(db, "select * from cases where id=?", (cid,)),
        "evidence": [
            json.loads(x[0])
            for x in db.execute(
                "select body from evidence where cid=? order by rowid desc limit 100",
                (cid,),
            )
        ],
        "reviews": rows(
            db,
            "select role,state,result,attempt from jobs where cid=? order by stage",
            (cid,),
        ),
        "notifications": rows(db, "select * from outbox where cid=?", (cid,)),
    }


def console(db, path):
    esc = html.escape
    if path == "/metrics":
        return "text/plain; version=0.0.4", "\n".join(metrics(db)) + "\n"
    body = """<!doctype html><meta charset="utf-8"><title>Watchtower | Review</title>
    <style>body{background:#0b1524;color:#dfebfa;font:16px system-ui;max-width:1180px;margin:3rem auto}a{color:#62ddca}td,th{padding:.8rem;text-align:left;border-bottom:1px solid #314663}pre{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55;background:#13243b;padding:1.3rem}table{width:100%}h1{font-size:1.6rem}</style><a href="/">WATCHTOWER / CASES</a>"""
    if path == "/":
        body += "<h1>Analyst review</h1><p>Latest 200 cases · times in UTC · 4 is highest severity</p><table><tr><th>Case</th><th>Level</th><th>Last event</th><th>Signal</th><th>Status</th></tr>"
        for c in rows(
            db,
            "select *,datetime(updated,'unixepoch') as utc from cases order by updated desc limit 200",
        ):
            body += f"""<tr><td><a href="/case/{c["id"]}">{c["id"]}</a></td><td>{c["level"]}</td><td>{c["utc"]}</td><td>{esc(c["reason"])}</td><td>{esc(c["status"])}</td></tr>"""
        body += (
            "</table><h2>Sources</h2><pre>"
            + esc(
                json.dumps(
                    rows(
                        db,
                        "select name,datetime(ok,'unixepoch') last_poll,datetime(latest,'unixepoch') last_event,err from feeds",
                    ),
                    indent=2,
                )
            )
            + "</pre>"
        )
    elif re.fullmatch(r"/case/WT-[a-f0-9]{16}", path):
        data = report(db, path.split("/")[-1])
        for obj in data["case"]:
            obj["scope"] = json.loads(obj["scope"])
        for obj in data["reviews"]:
            if obj["state"] == "done":
                obj["result"] = json.loads(obj["result"])
        body += (
            "<h1>Evidence and advisory findings</h1><pre>"
            + esc(json.dumps(data, indent=2, ensure_ascii=False))
            + "</pre>"
        )
    else:
        return None, None
    return "text/html; charset=utf-8", body


def serve(open_db, metrics_only=False):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if metrics_only and self.path != "/metrics":
                return self.send_error(404)
            if self.headers.get("Host", "").split(":")[0] not in (
                "127.0.0.1",
                "localhost",
            ):
                return self.send_error(403)
            db = open_db()
            try:
                typ, body = console(db, self.path)
            finally:
                db.close()
            if typ is None:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", typ)
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *a):
            pass

    http.server.ThreadingHTTPServer(("127.0.0.1", 9184), Handler).serve_forever()
