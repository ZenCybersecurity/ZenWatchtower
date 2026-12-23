import json

from .core import audit, digest, encode, epoch, now, rows

BASIC = {
    "user": "identity",
    "noninteractive": "identity",
    "service": "workload",
    "managed": "workload",
    "pim": "privilege",
    "control": "privilege",
    "graph": "workload",
    "access": "web",
    "waf": "web",
    "forti": "web",
    "assets": "exposure",
    "roles": "privilege",
    "rbac": "privilege",
    "sentinel": "sentinel",
}
FOLLOW = ["correlation", "blast", "investigator", "advisory", "supervisor"]


def scope(db, actor, target):
    # Direct assignments only. A scope is an upper bound, not effective access.
    matches = (
        rows(
            db,
            """select feed,body from inventory where feed in ('roles','rbac')
    and lower(json_extract(body,'$.principal'))=? limit 51""",
            (actor,),
        )
        if actor
        else []
    )
    assets = (
        rows(db, "select id from inventory where feed='assets' limit 10001")
        if matches
        else []
    )
    prefixes = {
        json.loads(m["body"])["scope"].lower().rstrip("/")
        for m in matches[:50]
        if m["feed"] == "rbac" and json.loads(m["body"]).get("scope")
    }
    candidates = [
        a["id"]
        for a in assets[:10000]
        if any(a["id"] == p or a["id"].startswith(p + "/") for p in prefixes)
    ]
    return {
        "candidate_resource_count": len(candidates),
        "scope_sample": candidates[:5],
        "inventory_capped": len(assets) > 10000,
        "direct_assignments": [json.loads(m["body"]) for m in matches[:50]],
        "truncated": len(matches) > 50,
        "observed_target": target,
        "assessment": "Direct grants only. Effective access and impact unverified.",
    }


def notify(db, cid, stage):
    db.execute(
        "insert or ignore into outbox values(?,?,?,'pending',0,0)",
        (cid + ":" + stage, cid, stage),
    )


def incident(db, e, reason, level):
    actor = e["actor"]
    target = e["target"]
    t = e["ts"]
    entity = actor or target or e["id"]
    existing = db.execute(
        "select * from cases where entity=? and status='open' and updated between ? and ? and created>? order by updated desc limit 1",
        (entity, t - 900, t + 900, t - 3600),
    ).fetchone()
    cid = existing["id"] if existing else "WT-" + e["id"][:16]
    prev = existing["level"] if existing else 0
    rev = existing["rev"] + 1 if existing else 1
    roles = {BASIC[e["kind"]]}
    if existing:
        roles.update(
            x[0]
            for x in db.execute("select role from jobs where cid=? and stage=0", (cid,))
        )
        if BASIC[e["kind"]] not in [
            x[0]
            for x in db.execute("select role from jobs where cid=? and stage=0", (cid,))
        ]:
            level = min(4, max(level, prev) + 1)
        level = max(level, prev)
    db.execute(
        "insert into cases values(?,?,?,?,?,?,'open',?,?) on conflict(id) do update set updated=max(updated,excluded.updated),level=excluded.level,rev=excluded.rev,reason=excluded.reason,scope=excluded.scope",
        (cid, entity, t, t, level, rev, reason, encode(scope(db, actor, target))),
    )
    db.execute(
        "insert or ignore into evidence values(?,?,?)",
        (cid, e["id"], encode(dict(e, reason=reason))),
    )
    for role in sorted(roles) + FOLLOW:
        stage = (
            0
            if role in roles
            else (1 if role in ["correlation", "blast"] else FOLLOW.index(role))
        )
        db.execute(
            "insert or replace into jobs values(?,?,?,?,'ready',0,0,null)",
            (cid, role, rev, stage),
        )
    if level > prev and level >= 3:
        notify(db, cid, "urgent-" + str(level))
    audit(db, "detected", cid)
    return cid


def observe(db, kind, r, source="local"):
    t = epoch(r["ts"])
    actor = str(r.get("actor") or "").lower()[:300]
    target = str(r.get("target") or "").lower()[:900]
    if t > now() + 180:
        raise ValueError("future event")
    if kind in ("waf", "access", "graph", "forti"):
        identity = [source, kind, t, actor, target, r.get("operation", "")]
    else:
        identity = [kind, r.get("eid") or digest(r), actor, target]
    eid = digest(identity)
    e = dict(r, kind=kind, id=eid, actor=actor, target=target, ts=t)
    if len(encode(e)) > 10000:
        raise ValueError("event too large")
    if not db.execute(
        "insert or ignore into events values(?,?,?,?,?,?)",
        (eid, t, kind, actor, target, encode(e)),
    ).rowcount:
        if kind not in ("waf", "access", "graph", "forti"):
            return
        previous = json.loads(
            db.execute("select body from events where id=?", (eid,)).fetchone()[0]
        )
        key = "blocked" if kind == "waf" else "errors"
        if int(e.get(key, 0)) <= int(previous.get(key, 0)):
            return
        db.execute("update events set body=? where id=?", (encode(e), eid))
        if db.execute("select 1 from evidence where id=?", (eid,)).fetchone():
            if int(previous[key]) >= 100 or int(e[key]) < 100:
                return
            e["id"] = digest([eid, "escalation"])
        elif int(e[key]) < 15:
            return
        e["revised"] = True
    if kind == "sentinel":
        if r["status"].lower() in ("new", "active") and r["severity"].lower() in (
            "high",
            "medium",
        ):
            return incident(
                db,
                e,
                "Active Microsoft Sentinel incident",
                3 if r["severity"].lower() == "high" else 2,
            )
        return
    if kind == "edr":
        return
    entity = kind + ":" + (actor or target)
    day = t // 86400

    def history(feature, val=None):
        sql = "select val,sum(n) n from baseline where entity=? and feature=? and day between ? and ?"
        args = [entity, feature, day - 30, day]
        if val is not None:
            sql += " and val=?"
            args.append(val)
        return rows(db, sql + " group by val", args)

    def learn(feature, val):
        db.execute(
            "insert into baseline values(?,?,?,?,1) on conflict do update set n=n+1",
            (entity, feature, str(val), day),
        )

    if kind in ("user", "noninteractive", "managed", "service"):
        if not actor:
            return
        success = str(r.get("result")).lower() in ("0", "success")
        failures = db.execute(
            """select count(*) from events where actor=? and kind=? and ts between ? and ?
         and lower(cast(json_extract(body,'$.result') as text)) not in ('0','success')""",
            (actor, kind, t - 300, t),
        ).fetchone()[0]
        if not success:
            if failures in (8, 25, 100):
                return incident(
                    db,
                    e,
                    "Repeated authentication failures",
                    3 if failures >= 25 else 2,
                )
            return
        keys = (
            ["country", "device"] if kind in ("user", "noninteractive") else ["target"]
        )
        features = {k: str(e[k])[:900] for k in keys if e.get(k)}
        ready = sum(x["n"] for x in history("ok")) >= 10
        new = [k for k, v in features.items() if ready and not history(k, v)]
        if failures >= 8:
            return incident(db, e, "Successful sign-in after repeated failures", 3)
        if new:
            privileged = bool(scope(db, actor, target)["direct_assignments"])
            return incident(
                db,
                e,
                "Previously unseen " + ", ".join(new),
                3 if privileged or len(new) > 1 else 2,
            )
        learn("ok", 1)
        for k, v in features.items():
            learn(k, v)
    elif kind in ("waf", "access", "graph", "forti"):
        count = int(r.get("blocked" if kind == "waf" else "errors", 0) or 0)
        hist = history("count")
        total = sum(x["n"] for x in hist)
        ordered = sorted((int(x["val"]), x["n"]) for x in hist)
        cumulative = 0
        normal = 0
        for val, n in ordered:
            cumulative += n
            if cumulative > total // 2:
                normal = val
                break
        if count >= 100 or (total >= 20 and count >= max(15, 5 * normal)):
            return incident(
                db,
                dict(e, median=normal, samples=total),
                "Elevated blocked or failed requests",
                3 if count >= 100 else 2,
            )
        if not e.get("revised"):
            learn("count", min(count, 100))
    elif kind == "pim":
        op = str(e.get("operation", "")).lower()
        if "role" in op or "activat" in op or "pim" in op:
            return incident(db, e, "Privilege activity requiring verification", 2)
    elif kind == "control":
        op = str(e.get("operation", "")).lower()
        if any(
            s in op
            for s in [
                "roleassignments/write",
                "diagnosticsettings/delete",
                "networksecuritygroups/securityrules/write",
                "publicipaddresses/write",
            ]
        ):
            return incident(db, e, "Sensitive control-plane operation", 3)
    elif kind in ("assets", "rbac", "roles"):
        return incident(
            db,
            e,
            "Potential exposure changed"
            if kind == "assets"
            else "Direct role assignment changed",
            2,
        )


def snapshot(db, feed, records, t):
    old = {
        x["id"]: x["body"]
        for x in db.execute("select * from inventory where feed=?", (feed,))
    }
    initial = not db.execute("select 1 from snapshots where feed=?", (feed,)).fetchone()
    new = {}
    for x in records:
        x = dict(x)
        if feed == "roles":
            x = dict(
                id=x["id"],
                principal=x["principalId"],
                role=x["roleDefinitionId"],
                scope=x["directoryScopeId"],
            )
        if feed == "assets":
            x["potential_public"] = bool(
                x.get("ip")
                or x.get("access", "").lower() == "enabled"
                or x.get("kind", "").lower()
                in [
                    "microsoft.network/frontdoors",
                    "microsoft.cdn/profiles/afdendpoints",
                ]
            )
        new[x["id"].lower()] = encode(x)
    if len(old) > 10 and len(new) < len(old) * 0.5:
        raise ValueError("unexpected inventory loss")
    diff = [k for k in old.keys() | new.keys() if old.get(k) != new.get(k)]
    for k in diff:
        db.execute("delete from inventory where feed=? and id=?", (feed, k))
        if k in new:
            db.execute("insert into inventory values(?,?,?)", (feed, k, new[k]))
        db.execute(
            "insert or replace into asset_history values(?,?,?,?)",
            (feed, k, t, new.get(k)),
        )
        if not initial:
            after = json.loads(new.get(k, "null"))
            before = json.loads(old.get(k, "null"))
            if feed == "assets" and not any(
                (x or {}).get("potential_public") for x in (before, after)
            ):
                continue
            observe(
                db,
                feed,
                {
                    "ts": t,
                    "target": k,
                    "actor": (after or before).get("principal"),
                    "before": before,
                    "after": after,
                },
            )
    db.execute(
        "insert or replace into snapshots values(?,?,?,?)",
        (feed, t, len(new), len(diff)),
    )
