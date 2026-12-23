"""One tenant per data directory. All timestamps are UTC Unix seconds."""

import datetime as dt
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def encode(x):
    return json.dumps(
        x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def digest(x):
    return hashlib.sha256(encode(x).encode()).hexdigest()


def now():
    return int(time.time())


def epoch(s):
    if isinstance(s, int):
        return s
    d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("timezone")
    return int(d.timestamp())


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.replace(temp, path)


def connect(directory, tenant):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    db = sqlite3.connect(directory / "state.db", timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("pragma journal_mode=WAL")
    db.execute("pragma secure_delete=ON")
    db.executescript("""
    create table if not exists tickets(cid text primary key,ts int,status text,issue text);
    create table if not exists meta(k text primary key,v text);
    create table if not exists feeds(name text primary key,cursor int,ok int,latest int,err text);
    create table if not exists snapshots(feed text,ts int,total int,changed int,primary key(feed,ts));
    create table if not exists inventory(feed text,id text,body text,primary key(feed,id));
    create index if not exists grant_lookup on inventory(lower(json_extract(body,'$.principal')));
    create table if not exists asset_history(feed text,id text,ts int,body text,primary key(feed,id,ts));
    create table if not exists events(id text primary key,ts int,kind text,actor text,target text,body text);
    create index if not exists evt on events(actor,ts);
    create index if not exists tgt on events(target,ts);
    create index if not exists by_kind on events(kind,ts);
    create index if not exists exp on events(ts);
    create table if not exists baseline(entity text,feature text,val text,day int,n int,primary key(entity,feature,val,day));
    create table if not exists cases(id text primary key,entity text,created int,updated int,level int,rev int,status text,reason text,scope text);
    create index if not exists bycase on cases(entity,status,updated);
    create table if not exists evidence(cid text,id text,body text,primary key(cid,id));
    create index if not exists ev_by_id on evidence(id);
    create table if not exists jobs(cid text,role text,rev int,stage int,state text,attempt int,due int,result text,primary key(cid,role));
    create table if not exists outbox(id text primary key,cid text,stage text,state text,attempt int,due int);
    create table if not exists audit(ts int,action text,ref text);
    """)
    with db:
        db.execute("insert or ignore into meta values('tenant',?)", (tenant,))
        if db.execute("select v from meta where k='tenant'").fetchone()[0] != tenant:
            raise ValueError("tenant mismatch")
    return db


def rows(db, q, args=()):
    return [dict(x) for x in db.execute(q, args)]


def audit(db, action, ref):
    db.execute("insert into audit values(?,?,?)", (now(), action, ref))


def prune(db, t):
    """Only derived features expire by age. Historical rows need a verified archive."""
    db.execute("delete from baseline where day<?", (t // 86400 - 90,))
