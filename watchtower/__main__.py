import argparse
import json
import os
import threading
import time
import traceback
from pathlib import Path

from azure.direct import uid

from . import archive, fortigate, vault
from .agents import invoke, worker
from .collect import poll_loop
from .core import audit, connect, digest, now, rows, save
from .detect import observe, snapshot
from .notify import card, deliver, send
from .setup import activate, build, transport
from .web import report, serve


def mock(role, p, *a):
    if role == "installer":
        return {
            "fast_tables": ["SigninLogs"],
            "coverage_notes": "Synthetic walkthrough only.",
        }
    return dict(
        assessment="Simulation only. " + role + " inspected the supplied signal.",
        confidence="low",
        next_action="Verify with asset owner.",
        evidence_ids=[p["evidence"][0]["id"]],
        request="none",
    )


def demo(db, directory):
    t = now()
    with db:
        snapshot(
            db,
            "roles",
            [
                dict(
                    id="r1",
                    principalId="alice",
                    roleDefinitionId="test-role",
                    directoryScopeId="/",
                )
            ],
            t - 3600,
        )
        snapshot(db, "assets", [], t - 3600)
        for i in range(12):
            observe(
                db,
                "user",
                dict(
                    ts=t - 3500 + i * 120,
                    actor="alice",
                    device="d1",
                    country="PL",
                    result="0",
                    eid=str(i),
                ),
            )
        observe(
            db,
            "user",
            dict(
                ts=t - 180,
                actor="alice",
                device="d2",
                country="NZ",
                result="0",
                eid="new",
            ),
        )
        observe(
            db,
            "pim",
            dict(
                ts=t - 150,
                actor="alice",
                operation="PIM role activation",
                target="r1",
                eid="pim",
            ),
        )
        observe(
            db, "edr", dict(ts=t - 100, actor="alice", severity="medium", eid="edr")
        )
        observe(db, "waf", dict(ts=t - 60, target="edge-test", blocked=151))
        snapshot(
            db,
            "assets",
            [dict(id="web-test", access="Enabled", kind="microsoft.web/sites")],
            t,
        )
        db.execute("insert into feeds values('demo',?,?,?,'')", (t, t, t))
    while worker(db, mock):
        pass
    while deliver(db, directory):
        pass
    cases = rows(db, "select * from cases")
    save(directory / "walkthrough.json", [report(db, c["id"]) for c in cases])
    save(
        directory / "cards.json",
        [
            card(x)
            for x in rows(db, "select * from outbox o join cases c on c.id=o.cid")
        ],
    )
    print(
        "SYNTHETIC |",
        len(cases),
        "cases |",
        db.execute("select count(*) from jobs where state='done'").fetchone()[0],
        "simulated reviews |",
        directory,
    )


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "action",
        choices=[
            "demo",
            "discover",
            "plan",
            "activate",
            "status",
            "run",
            "preview",
            "close",
            "requeue",
            "teams-test",
            "model-test",
            "mcp",
            "read-archive",
        ],
    )
    ap.add_argument("value", nargs="?")

    ap.add_argument("--data", type=Path)
    a = ap.parse_args()
    sim = a.action in ("demo", "preview")
    directory = a.data or (Path("./demo-state") if sim else Path("/var/lib/watchtower"))
    directory.mkdir(parents=True, exist_ok=True)
    if a.action == "demo" and (directory / "state.db").exists():
        raise SystemExit("Use a fresh --data for each demo.")
    cfg = {"tenant": "demo"} if sim else vault.config()
    if a.action == "read-archive":
        print(json.dumps(archive.read_object(a.value), indent=2))
        return
    if a.action == "model-test":
        print(
            invoke(
                "identity",
                {
                    "case": {"reason": "unfamiliar device"},
                    "evidence": [{"id": "test1", "device": "unverified"}],
                },
            )
        )
        return
    if not sim:
        cfg["tenant"] = uid(cfg["tenant"])

    def remote(req):
        return transport(cfg, req)

    def open_db():
        return connect(directory, cfg["tenant"])

    db = open_db()
    if a.action == "demo":
        return demo(db, directory)
    if a.action == "mcp":
        from .sentinel import console

        return console(db, cfg, a.value or "")
    if a.action == "preview":
        return serve(open_db)

    def secret():
        return vault.load("teamsurl", "") if vault.config()["teams"] else ""

    if a.action == "teams-test":
        if not secret():
            raise SystemExit("Teams disabled")
        try:
            send(
                secret(),
                card(
                    dict(
                        cid="TEST",
                        stage="commissioning",
                        level=1,
                        reason="Operator-requested delivery test",
                    )
                ),
            )
        except Exception:
            raise SystemExit(
                "Delivery failed. Check the workflow and TLS configuration."
            ) from None
        print("Accepted by workflow. Check channel delivery.")
        return
    if a.action == "discover":
        print(json.dumps(remote({"op": "discover"}), indent=2))
        return
    if a.action == "plan":
        plan = build(cfg, remote)
        save(directory / "candidate.json", plan)
        print("Review candidate.json, then activate with", digest(plan))
        return
    if a.action == "activate":
        candidate = json.loads((directory / "candidate.json").read_text())
        if remote({"op": "profile"})["binding"] != cfg["binding"]:
            raise ValueError("profile changed")
        activate(directory, candidate, a.value, cfg)
        with db:
            audit(db, "activated", a.value)
        print("Active plan written. Start or restart watchtower.service.")
        return
    if a.action == "status":
        for table in ["feeds", "jobs", "cases", "outbox"]:
            print(
                table,
                rows(
                    db,
                    "select * from feeds"
                    if table == "feeds"
                    else "select "
                    + ("status" if table == "cases" else "state")
                    + ",count(*) total from "
                    + table
                    + " group by 1",
                ),
            )
        return
    if a.action in ("close", "requeue"):
        with db:
            if not db.execute("select 1 from cases where id=?", (a.value,)).fetchone():
                raise ValueError("case")
            if a.action == "close":
                db.execute("update cases set status='closed' where id=?", (a.value,))
            else:
                db.execute(
                    "update cases set status='open',rev=rev+1 where id=?", (a.value,)
                )
                db.execute(
                    "update jobs set state='ready',rev=rev+1,due=0,result=null,attempt=0 where cid=?",
                    (a.value,),
                )
                db.execute(
                    "update outbox set state='pending',due=0,attempt=0 where cid=? and state='dead'",
                    (a.value,),
                )
            audit(db, a.action, a.value)
        return
    active = json.loads((directory / "active.json").read_text())
    plan = active["plan"]
    from .setup import validate_plan

    validate_plan(plan, active["checksum"], cfg)
    with db:
        db.execute(
            "insert or replace into meta values('gaps',?)",
            (str(len(plan["gaps"]) + len(plan["missing_tables"])),),
        )
        for r in rows(db, "select name from feeds"):
            if r["name"].startswith("forti-") and cfg["forti"]:
                continue
            if r["name"] not in {s["key"] for s in plan["sources"]}:
                db.execute("delete from feeds where name=?", (r["name"],))

    def loop(fn, pause):
        conn = open_db()
        while True:
            if not fn(conn):
                time.sleep(pause)

    def delivery(conn):
        url = ""
        if vault.config()["teams"]:
            try:
                url = secret()
                if not url:
                    raise ValueError()
            except (OSError, ValueError):
                print("Missing Teams secret, notifications queued", flush=True)
                time.sleep(30)
                return False
        return deliver(conn, directory, url)

    # Fail fast on unexpected thread exit. systemd restarts, persisted jobs recover by lease.
    def crash(args):
        traceback.print_exception(args.exc_type, args.exc_value, args.exc_traceback)
        os._exit(1)

    threading.excepthook = crash
    targets = [
        (poll_loop, (open_db, plan["sources"], remote)),
        (loop, (delivery, 1)),
        (archive.maintain, (open_db,)),
        (fortigate.run, (open_db,)),
    ]
    targets.extend([(loop, (worker, 2))] * max(1, min(10, int(cfg["workers"]))))
    for fn, args in targets:
        threading.Thread(target=fn, args=args, daemon=True).start()
    serve(open_db, metrics_only=True)


if __name__ == "__main__":
    main()
