"""Move sealed, verified batches off the appliance. Never evict after failed I/O."""

import gzip
import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
from cryptography.fernet import Fernet

from .core import encode, now, prune, rows
from .vault import bound_secret, config, load

MOUNT = Path("/mnt/watchtower-history")


def validate_sas(token):
    params = parse_qs(token.lstrip("?"))
    if (
        params.get("sr") != ["c"]
        or not params.get("sig")
        or params.get("sp") != ["rc"]
        or params.get("spr") != ["https"]
    ):
        raise ValueError("Use HTTPS-only read/create container SAS")


def store(cfg, name, body, client=httpx.Client):
    if cfg["archive"] == "mount":
        if not MOUNT.is_mount():
            raise OSError("history mount missing")
        path = MOUNT / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not path.exists():
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as t:
                t.write(body)
                t.flush()
                os.fsync(t.fileno())
            os.replace(t.name, path)
            fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        with path.open("rb") as f:
            return f.read(len(body) + 1)
    if cfg["archive"] != "azure":
        raise ValueError("External storage required")
    token = bound_secret(cfg, "sas", "account", "container", "archive")
    validate_sas(token)
    url = (
        f"https://{cfg['account']}.blob.core.windows.net/{cfg['container']}/{name}?"
        + token.lstrip("?")
    )
    with client(trust_env=False, timeout=40, follow_redirects=False) as c:
        headers = {
            "x-ms-blob-type": "BlockBlob",
            "x-ms-version": "2023-11-03",
            "If-None-Match": "*",
            "Content-Type": "application/octet-stream",
        }
        res = c.put(url, headers=headers, content=body)
        if res.status_code not in (201, 409, 412):
            raise OSError("Upload failed")
        with c.stream("GET", url, headers={"x-ms-version": "2023-11-03"}) as r:
            if r.status_code != 200:
                raise OSError("Readback failed")
            out = bytearray()
            for chunk in r.iter_bytes():
                out += chunk
                if len(out) > len(body) + 512:
                    raise OSError("Remote size mismatch")
            return bytes(out)


def ship(cfg, table, records, key, send=store):
    plain = encode(
        {"schema": 1, "tenant": cfg["tenant"], "table": table, "records": records}
    ).encode()
    h = hashlib.sha256(plain).hexdigest()
    from datetime import datetime, timezone

    day = datetime.fromtimestamp(
        records[0].get("ts", records[0].get("updated", now())), timezone.utc
    ).strftime("%Y/%m/%d")
    name = f"{cfg['tenant']}/{table}/{day}/{h}.wt"
    packet = gzip.compress(plain, mtime=0)
    cipher = Fernet(key)
    back = send(cfg, name, cipher.encrypt(packet))
    if cipher.decrypt(back) != packet:
        raise OSError("Remote verification failed")
    return name


def move(db, cfg, table, key, send=store):
    cutoff = now() - cfg["hot"] * 3600
    if table == "cases":
        q = """select * from cases c where status='closed' and updated<? and not exists
          (select 1 from outbox o where o.cid=c.id and o.state not in ('preview','accepted'))
          and not exists(select 1 from tickets t where t.cid=c.id and t.status!='linked')
          and not exists(select 1 from jobs j where j.cid=c.id and j.state='working' and j.due>unixepoch())
          order by updated,id limit 1"""
    else:
        if table not in ("events", "snapshots", "asset_history", "audit"):
            raise ValueError("table")
        q = f"select rowid as _row,* from {table} where ts<? order by ts,rowid limit 1000"
    batch = rows(db, q, (cutoff,))
    if not batch:
        return 0

    def expand():
        if table != "cases":
            return batch
        c = batch[0]
        return [
            dict(
                c,
                **{
                    t: rows(
                        db, f"select * from {t} where cid=? order by rowid", (c["id"],)
                    )
                    for t in ["jobs", "outbox", "evidence", "tickets"]
                },
            )
        ]

    records = expand()
    obj = ship(cfg, table, records, key, send)
    with db:
        db.execute("begin immediate")
        if table == "cases":
            if rows(db, q, (cutoff,)) != batch or records != expand():
                return 0
            for t in ("jobs", "outbox", "evidence", "tickets"):
                db.execute(f"delete from {t} where cid=?", (batch[0]["id"],))
            db.execute("delete from cases where id=?", (batch[0]["id"],))
        else:
            for r in records:
                if rows(
                    db,
                    f"select rowid as _row,* from {table} where rowid=?",
                    (r["_row"],),
                ) == [r]:
                    db.execute(f"delete from {table} where rowid=?", (r["_row"],))
        db.execute("insert or replace into meta values('last_batch',?)", (obj,))
    return len(batch)


def pause(db, cfg):
    free = shutil.disk_usage(db.execute("pragma database_list").fetchone()[2]).free
    return free < cfg["reserve"] * 1024**3


def maintain(open_db):
    db = open_db()
    checked = None
    while True:
        status = "healthy"
        moved = 0
        try:
            cfg = config()
            with db:
                prune(db, now())
            if cfg["archive"] == "disabled":
                status = "unconfigured"
            else:
                if cfg["archive"] == "mount" and not MOUNT.is_mount():
                    raise OSError("history mount missing")
                key = load("archivekey").encode()
                target = (
                    cfg["archive"],
                    cfg["account"],
                    cfg["container"],
                    now() // 86400,
                    hashlib.sha256(load("sas", "").encode()).digest(),
                )
                if target != checked:
                    ship(cfg, "readiness", [{"ts": now() // 86400 * 86400}], key)
                    checked = target
                for table in ("cases", "snapshots", "asset_history", "audit", "events"):
                    for _ in range(10):
                        n = move(db, cfg, table, key)
                        moved += n
                        if not n:
                            break
            if pause(db, cfg):
                status = "low-space"
        except Exception as exc:
            status = type(exc).__name__
        with db:
            db.execute("insert or replace into meta values('archive',?)", (status,))
            db.execute(
                "insert or replace into meta values('archive_check',?)", (str(now()),)
            )
        time.sleep(2 if moved and status == "healthy" else 60)


def read_object(path):
    body = Fernet(load("archivekey").encode()).decrypt(Path(path).read_bytes())
    doc = json.loads(gzip.decompress(body))
    if doc["tenant"] != config()["tenant"]:
        raise ValueError("different tenant")
    return doc
