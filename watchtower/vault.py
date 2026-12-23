"""Small encrypted configuration database. The key is unlocked in /run only."""

import base64
import getpass
import json
import os
import re
import secrets
import sqlite3
import sys
from contextlib import contextmanager
from pathlib import Path

import pyotp
from argon2 import PasswordHasher
from argon2.low_level import Type, hash_secret_raw
from cryptography.fernet import Fernet

from .core import ROOT, encode, now

DATA = Path("/var/lib/watchtower")
RUN = Path("/run/wt-unlock")
DEFAULT = {
    "tenant": "",
    "binding": "",
    "mcp_enabled": False,
    "workers": 4,
    "context": 16384,
    "periods": {},
    "instructions": {},
    "forti": False,
    "fortihost": "",
    "vdom": "root",
    "device": "disk",
    "fortiperiod": 60,
    "fortipages": 8,
    "wan": "",
    "fortitype": "traffic/forward/system",
    "jira": False,
    "cloud": "",
    "project": "",
    "issue": "Task",
    "teams": False,
    "archive": "disabled",
    "account": "",
    "container": "",
    "hot": 48,
    "reserve": 64,
}
ROLES = sorted(p.stem for p in (ROOT / "agents").glob("*.md") if p.stem != "common")
PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def schema(db):
    db.executescript("""
    create table if not exists vault(name text primary key, ciphertext blob not null);
    create table if not exists people(name text primary key, role text, pw text, tick int);
    create table if not exists sessions(hash text primary key,name text,born int,seen int,cert text);
    create table if not exists attempts(ts int,name text,cert text);
    create table if not exists history(ts int,user text,action text);
    """)


def cipher():
    return Fernet((RUN / "master").read_bytes())


@contextmanager
def vault(write=False):
    db = sqlite3.connect(DATA / "config.db", timeout=10)
    db.row_factory = sqlite3.Row
    try:
        if write:
            db.execute("begin immediate")
        yield db
        db.commit()
    finally:
        db.close()


def log(db, name, action):
    db.execute("insert into history values(?,?,?)", (now(), name, action))
    db.execute("delete from history where ts<?", (now() - 86400 * 30,))


def put(db, name, value):
    b = cipher().encrypt(encode([name, value]).encode())
    db.execute("insert or replace into vault values(?,?)", (name, b))


def get(db, name, default=None):
    row = db.execute("select ciphertext from vault where name=?", (name,)).fetchone()
    if not row:
        return default
    k, v = json.loads(cipher().decrypt(row[0]))
    if k != name:
        raise ValueError("vault mismatch")
    return v


def load(name="settings", default=None):
    with vault() as db:
        return get(db, name, default)


def config():
    return DEFAULT | load("settings", {})


def bound_secret(cfg, name, *keys):
    with vault() as db:
        db.execute("begin")
        current = DEFAULT | get(db, "settings", {})
        if any(current[k] != cfg[k] for k in keys):
            raise ValueError("Destination changed during the request")
        value = get(db, name)
        if not value:
            raise ValueError("Missing credential")
        return value


def wrap(password, salt):
    return Fernet(
        base64.urlsafe_b64encode(
            hash_secret_raw(password.encode(), salt, 3, 131072, 2, 32, Type.ID)
        )
    )


def unlock(password, first=False):
    path = DATA / "master.wrap"
    if first:
        if len(password) < 18 or path.exists() or (DATA / "config.db").exists():
            raise ValueError("Use a new site and 18+ character passphrase")
        salt = secrets.token_bytes(16)
        with path.open("xb") as f:
            f.write(salt + wrap(password, salt).encrypt(Fernet.generate_key()))
    buf = path.read_bytes()
    key = wrap(password, buf[:16]).decrypt(buf[16:])
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = RUN / "master.new"
    file.write_bytes(key)
    file.chmod(0o600)
    file.replace(RUN / "master")
    with vault(True) as db:
        schema(db)
        if not get(db, "archivekey"):
            if not first:
                raise ValueError("Missing history key. Restore the original vault.")
            put(db, "archivekey", Fernet.generate_key().decode())
        db.execute("delete from sessions")


def user(db, name, role, password, seed, tick):
    if (
        not re.fullmatch("[a-z][a-z0-9._-]{2,31}", name)
        or role not in ("admin", "viewer")
        or len(password) < 15
    ):
        raise ValueError("Invalid user, role or password length")
    db.execute(
        "insert or replace into people values(?,?,?,?)",
        (name, role, PH.hash(password), tick),
    )
    put(db, "mfa/" + name, seed)
    db.execute("delete from sessions where name=?", (name,))
    log(db, "console", "enrol " + name)


if __name__ == "__main__":
    os.umask(0o077)
    op = sys.argv[1]
    if op in ("init", "unlock"):
        pw = getpass.getpass("Vault passphrase: ")
        if op == "init" and getpass.getpass("Repeat: ") != pw:
            raise SystemExit("Mismatch")
        unlock(pw, op == "init")
        print("Vault unlocked")
    elif op == "user":
        name, role = sys.argv[2:]
        pw = getpass.getpass("New password (15+ characters): ")
        if getpass.getpass("Repeat: ") != pw:
            raise SystemExit("Mismatch")
        seed = pyotp.random_base32()
        print("Enter this key in your authenticator on a private console:", seed)
        code = getpass.getpass("One-time code: ")
        tick = now() // 30
        if not pyotp.TOTP(seed).verify(code, for_time=tick * 30):
            raise SystemExit("Mismatch")
        with vault(True) as db:
            user(db, name, role, pw, seed, tick)
    elif op == "revoke":
        name = sys.argv[2]
        with vault(True) as db:
            db.execute("delete from people where name=?", (name,))
            db.execute("delete from sessions where name=?", (name,))
            db.execute("delete from vault where name=?", ("mfa/" + name,))
            log(db, "console", "revoke " + name)
    else:
        raise SystemExit("init | unlock | user NAME admin|viewer | revoke NAME")
