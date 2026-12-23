"""Offline copy only. Neither unlocks the daemon nor mutates the old databases."""

import getpass
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet

from azure.direct import uid

from .core import encode, now
from .vault import wrap


def copy_db(source, dest):
    old = sqlite3.connect(source.absolute().as_uri() + "?mode=ro", uri=True)
    new = sqlite3.connect(dest)
    try:
        old.backup(new)
        if new.execute("pragma integrity_check").fetchall() != [("ok",)]:
            raise ValueError("integrity")
    finally:
        old.close()
        new.close()


def migrate(source, dest, tenant, password):
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("New directory required")
    tenant = uid(tenant)
    buf = (source / "master.wrap").read_bytes()
    key = Fernet(wrap(password, buf[:16]).decrypt(buf[16:]))
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp) / "migrated"
        stage.mkdir(mode=0o700)
        for name in ["config.db", "state.db"]:
            copy_db(source / name, stage / name)
        db = sqlite3.connect(stage / "state.db")
        try:
            if db.execute("select v from meta where k='tenant'").fetchone() != (
                tenant,
            ):
                raise ValueError("state tenant")
            counts = {
                t: db.execute(f"select count(*) from {t}").fetchone()[0]
                for t in (
                    "events",
                    "cases",
                    "jobs",
                    "evidence",
                    "tickets",
                    "outbox",
                    "baseline",
                )
            }
        finally:
            db.close()
        db = sqlite3.connect(stage / "config.db")
        try:
            db.execute("pragma secure_delete=ON")

            def read(k):
                name, value = json.loads(
                    key.decrypt(
                        db.execute(
                            "select ciphertext from vault where name=?", (k,)
                        ).fetchone()[0]
                    )
                )
                if name != k:
                    raise ValueError("record")
                return value

            cfg = read("settings")
            if cfg["tenant"] != tenant or not read("archivekey"):
                raise ValueError("tenant/key mismatch")
            for k in ("hostkey", "client_id", "relay"):
                cfg.pop(k, None)
            cfg.update(binding="", teams=False, jira=False, forti=False)
            with db:
                db.execute("delete from vault where name in ('ssh','public')")
                db.execute("delete from sessions")
                db.execute(
                    "update vault set ciphertext=? where name='settings'",
                    (key.encrypt(encode(["settings", cfg]).encode()),),
                )
                db.execute(
                    "insert into history values(?,?,?)",
                    (now(), "console", "0.2.0 offline import"),
                )
        finally:
            db.close()
        (stage / "master.wrap").write_bytes(buf)
        if dest.exists() or dest.is_symlink():
            raise FileExistsError("destination")
        stage.rename(dest)
    return counts


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 4 or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Use private console: SOURCE NEW_DEST TENANT")
    print(
        migrate(
            Path(sys.argv[1]),
            Path(sys.argv[2]),
            sys.argv[3],
            getpass.getpass("Previous vault passphrase: "),
        )
    )
