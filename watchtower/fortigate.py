"""Bounded pull from one approved FortiOS VDOM, no syslog listener."""

import hashlib
import json
import ssl
import time
from collections import Counter

import httpx

from .archive import pause
from .core import digest, now
from .detect import observe
from .vault import bound_secret, config


class Saturated(Exception):
    pass


class Incomplete(Exception):
    pass


def seconds(row):
    t = int(row.get("eventtime") or row.get("_metadata", {}).get("timestamp") or 0)
    while t >= 10**11:
        t //= 1000
    return t


def page(client, url, params):
    for attempt in range(5):
        with client.stream("GET", url, params=params) as r:
            if r.status_code != 200:
                raise Incomplete("HTTP failure")
            raw = bytearray()
            for chunk in r.iter_bytes(65536):
                raw.extend(chunk)
                if len(raw) > 6_000_000:
                    raise Saturated()
            body = json.loads(raw)
        if body.get("status") != "success" or not isinstance(body.get("results"), list):
            raise Incomplete("FortiOS reply")
        if (
            body.get("ready") is not False
            and int(body.get("percent_logs_processed", 100)) >= 100
        ):
            return body
        if not body.get("session_id"):
            raise Incomplete("Async search")
        params = dict(params, session_id=int(body["session_id"]))
        time.sleep(0.5 * (attempt + 1))
    raise Incomplete("Timeout")


def aggregate(cfg, lo, hi, read):
    # Exclusive upper boundary and overlapping replays make the bucket key stable.
    query = f"_metadata.timestamp>={lo * 1000} and _metadata.timestamp<{hi * 1000}"
    if cfg["wan"]:
        query += " and srcintf==" + cfg["wan"]
    if cfg.get("deny_only", True):
        query += " and action==deny"
    counts = {}
    seen = set()
    start = 1
    pages = cfg["fortipages"]
    for _ in range(pages):
        body = read({"filter": query, "vdom": cfg["vdom"], "rows": 400, "start": start})
        data = body["results"]
        if len(data) > 400 or body.get("vdom", cfg["vdom"]) != cfg["vdom"]:
            raise Incomplete()
        if int(body.get("total_lines", 0)) > 400 * pages:
            raise Saturated()
        prior = len(seen)
        for row in data:
            t = seconds(row)
            if not lo <= t < hi:
                raise Incomplete("Device ignored time filter")
            if cfg["wan"] and row.get("srcintf") != cfg["wan"]:
                raise Incomplete("Interface filter")
            if cfg.get("deny_only", True) and row.get("action") != "deny":
                raise Incomplete("Action filter")
            key = digest(
                [
                    row.get(k)
                    for k in (
                        "eventtime",
                        "logid",
                        "sessionid",
                        "srcip",
                        "srcport",
                        "dstip",
                        "dstport",
                        "policyid",
                        "action",
                        "_metadata",
                    )
                ]
            )
            if key in seen:
                continue
            seen.add(key)
            slot = t // 60 * 60
            if slot not in counts:
                counts[slot] = (Counter(), Counter(), set())
            n, pol, clients = counts[slot]
            n["requests"] += 1
            if str(row.get("action", "")).lower() in (
                "deny",
                "block",
                "blocked",
                "drop",
                "dropped",
            ):
                n["errors"] += 1
            pol[str(row.get("policyid", "unknown"))[:24]] += 1
            clients.add(hashlib.sha256(str(row.get("srcip", "")).encode()).digest())
        total = int(body.get("total_lines", 0))
        start += len(data)
        if len(seen) == prior and data:
            raise Incomplete("Duplicate page")
        if total and start > total:
            break
        if not total and len(data) < 400:
            break
        if len(seen) == prior:
            raise Incomplete("Pagination stalled")
    else:
        raise Saturated()
    return [
        dict(
            ts=t,
            target=cfg["fortihost"] + "/" + cfg["vdom"],
            requests=n["requests"],
            errors=n["errors"],
            distinct_sources=len(clients),
            top_policy_counts=pol.most_common(5),
        )
        for t, (n, pol, clients) in sorted(counts.items())
    ]


def fetch(cfg, lo, hi):
    url = (
        "https://"
        + cfg["fortihost"]
        + "/api/v2/log/"
        + cfg["device"]
        + "/"
        + cfg["fortitype"]
    )
    from pathlib import Path

    if (
        cfg["fortihost"]
        not in Path("/etc/watchtower/fortigate.allow").read_text().splitlines()
    ):
        raise ValueError("Unapproved endpoint")
    with httpx.Client(
        verify=ssl.create_default_context(),
        headers={
            "Authorization": "Bearer "
            + bound_secret(cfg, "fortitoken", "fortihost", "forti")
        },
        trust_env=False,
        follow_redirects=False,
        timeout=12,
    ) as client:
        return aggregate(cfg, lo, hi, lambda p: page(client, url, p))


def cycle(db, cfg, t, reader=fetch):
    profile = digest(
        [cfg[k] for k in ("fortihost", "vdom", "device", "wan", "fortitype")]
        + [cfg.get("deny_only", True)]
    )[:12]
    name = "forti-" + profile
    stop = (t - 30) // 60 * 60
    with db:
        db.execute("delete from feeds where name like 'forti-%' and name!=?", (name,))
        db.execute(
            "insert or ignore into feeds values(?,?,0,0,'starting')", (name, stop - 180)
        )
    prev = db.execute("select * from feeds where name=?", (name,)).fetchone()
    cursor = prev["cursor"] or stop - 180
    if cursor >= stop:
        return cfg["fortiperiod"]
    # Large backlogs shrink to one minute. Never advance on a partial minute.
    lo = cursor - 60 if cursor + 120 >= stop and prev["ok"] else cursor
    hi = min(lo + 300, stop)
    try:
        try:
            batch = reader(cfg, lo, hi)
        except Saturated:
            lo = cursor
            hi = lo + 60
            batch = reader(cfg, lo, hi)
        latest = max([prev["latest"]] + [r["ts"] for r in batch])
        with db:
            for r in batch:
                observe(db, "forti", r, name)
            db.execute(
                "update feeds set cursor=?,ok=?,latest=?,err=? where name=?",
                (hi, t, latest, "" if hi == stop else "backlog", name),
            )
        return 5 if hi < stop else cfg["fortiperiod"]
    except Exception as exc:
        with db:
            db.execute(
                "update feeds set err=? where name=?", (type(exc).__name__, name)
            )
        return min(600, max(60, cfg["fortiperiod"] * 2))


def run(open_db):
    db = open_db()
    while True:
        cfg = config()
        if cfg["forti"] and not pause(db, cfg):
            time.sleep(cycle(db, cfg, now()))
        else:
            if not cfg["forti"]:
                with db:
                    db.execute("delete from feeds where name like 'forti-%'")
            time.sleep(15)
