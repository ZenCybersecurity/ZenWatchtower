"""Minute-aligned windows. Atomic cursor + observations. Failures stay visible."""

import concurrent.futures
import time

from azure.direct import TABLES

from .core import audit, now
from .detect import observe, snapshot
from .setup import SourceError


def fetch(remote, src, lo, end):
    req = {k: src[k] for k in ("op", "workspace", "table") if k in src}
    try:
        return remote(dict(req, lo=lo, hi=end))
    except SourceError as exc:
        if str(exc) != "split" or end - lo <= 60:
            raise
        mid = lo + ((end - lo) // 120) * 60
        return fetch(remote, src, lo, mid) + fetch(remote, src, mid, end)


def cycle(db, src, remote, t=None):
    t = t or now()
    key = src["key"]
    op = src["op"]
    db.execute("insert or ignore into feeds values(?,0,0,0,'starting')", (key,))
    db.commit()
    s = db.execute("select * from feeds where name=?", (key,)).fetchone()
    if s["ok"] and t - s["ok"] < src["period"] and not s["err"]:
        return
    hi = t // 60 * 60
    try:
        if op in ("edr", "logs", "sentinel", "signins", "audits"):
            cursor = s["cursor"] or hi - 1800
            lo = cursor - 1200
            end = min(hi, cursor + 2400)
            batch = fetch(remote, src, lo, end)
            kind = (
                TABLES[src["table"]]
                if op == "logs"
                else {"signins": "user", "audits": "pim"}.get(op, op)
            )
            from .core import epoch

            batch.sort(key=lambda r: epoch(r["ts"]))
            latest = max([s["latest"]] + [epoch(r["ts"]) for r in batch])
            with db:
                for r in batch:
                    observe(db, kind, r, key)
                db.execute(
                    "update feeds set cursor=?,ok=?,latest=?,err=? where name=?",
                    (end, t, latest, "" if end == hi else "catching_up", key),
                )
        else:
            batch = remote({"op": op})
            with db:
                snapshot(db, op, batch, t)
                db.execute(
                    "update feeds set cursor=?,ok=?,latest=?,err='' where name=?",
                    (t, t, t, key),
                )
    except Exception as exc:
        code = str(exc) if isinstance(exc, SourceError) else type(exc).__name__
        with db:
            db.execute("update feeds set err=? where name=?", (code, key))
            audit(db, "feed-error-" + code, key)


def poll_loop(open_db, sources, remote):
    def one(src):
        conn = open_db()
        try:
            from .archive import pause
            from .vault import config

            cfg = config()
            if pause(conn, cfg):
                with conn:
                    conn.execute(
                        "insert into feeds values(?,0,0,0,'low-space') on conflict(name) do update set err='low-space'",
                        (src["key"],),
                    )
                return
            period = cfg["periods"].get(src.get("table", src["op"]), src["period"])
            cycle(conn, dict(src, period=period), remote)
            code = conn.execute(
                "select err from feeds where name=?", (src["key"],)
            ).fetchone()[0]
            return code not in ("", "catching_up")
        finally:
            conn.close()

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        running = {}
        retry = {}
        while True:
            for src in sources:
                key = src["key"]
                if time.monotonic() < retry.get(key, 0):
                    continue
                if key in running and not running[key].done():
                    continue
                if key in running:
                    if running.pop(key).result():
                        retry[key] = time.monotonic() + 60
                        continue
                running[key] = pool.submit(one, src)
            time.sleep(10)
