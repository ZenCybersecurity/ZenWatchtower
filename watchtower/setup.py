"""One-off planner and tenant-specific allowlisted query compiler."""

from azure.direct import INVENTORY, RBAC, ROLES, TABLES, query, uid

from .agents import Setup, invoke
from .core import digest, now, save
from .mswire import SourceError as SourceError
from .mswire import transport as transport


def fingerprint(cfg):
    value = cfg.get("binding")
    if not value or len(value) != 64:
        raise ValueError("Bind the local Microsoft profile first")
    return value


def build(cfg, remote, call=invoke):
    inventory = remote({"op": "discover"})
    if inventory["binding"] != fingerprint(cfg):
        raise ValueError("profile changed")
    available = {
        uid(x["workspace"]): x for x in inventory["visible"] if x.get("workspace")
    }
    checks = [
        [w, "workspace", "not visible"]
        for w in sorted(set(inventory["approved"]) - set(available))
    ]
    sources = []
    probes = []
    for w in sorted(set(inventory["approved"]) & set(available)):
        for table in TABLES:
            if inventory.get("graph_events") and table in ("SigninLogs", "AuditLogs"):
                continue
            try:
                meta = remote({"op": "probe", "workspace": w, "table": table})[0]
                probes.append(
                    {
                        "workspace": w,
                        "table": table,
                        "volume24": int(meta["records"]),
                        "latest": meta["latest"],
                    }
                )
            except Exception as exc:
                checks.append(
                    [
                        w,
                        table,
                        str(exc)
                        if isinstance(exc, SourceError)
                        else type(exc).__name__,
                    ]
                )
    summary = [
        {
            "table": t,
            "workspaces": sum(p["table"] == t for p in probes),
            "records24": sum(p["volume24"] for p in probes if p["table"] == t),
        }
        for t in TABLES
    ]
    try:
        proposal = (
            call("installer", {"tables": summary, "probe_failures": len(checks)}, Setup)
            if probes
            else dict(
                fast_tables=[],
                coverage_notes="Direct API plan. No table probes succeeded.",
            )
        )
    except Exception:
        proposal = dict(
            fast_tables=[],
            coverage_notes="Installer model unavailable. Review deterministic intervals and gaps manually.",
        )
    fast = set(proposal["fast_tables"])
    if not fast <= set(p["table"] for p in probes):
        raise ValueError("unknown table from agent")
    for p in probes:
        name = p["table"]
        w = p["workspace"]
        sources.append(
            {
                "key": w + "/" + name,
                "op": "logs",
                "workspace": w,
                "table": name,
                "period": 60 if name in fast else 120,
                "query_example": query(name, 1767225600, 1767225660),
            }
        )
    ops = []
    if inventory.get("subscriptions"):
        ops.extend([("assets", INVENTORY, 300), ("rbac", RBAC, 300)])
    if inventory.get("roles"):
        ops.append(("roles", ROLES, 300))
    if inventory.get("edr"):
        ops.append(("edr", "Graph security alerts_v2", 60))
    if inventory.get("graph_events"):
        ops.extend(
            [
                ("signins", "Graph interactive sign-ins", 60),
                ("audits", "Graph directory audits: RoleManagement", 60),
            ]
        )

    def probe(op, q, period, w=None):
        target = {"op": op}
        if w:
            target["workspace"] = w
        try:
            remote(dict(target, lo=now() - 300, hi=now()))
            sources.append(
                dict(
                    target,
                    key=(w + "/" if w else "") + op,
                    period=period,
                    query_example=q,
                )
            )
        except Exception as exc:
            checks.append(
                [
                    w or "tenant",
                    op,
                    str(exc) if isinstance(exc, SourceError) else type(exc).__name__,
                ]
            )

    for spec in ops:
        probe(*spec)
    for w in inventory.get("sentinel", []):
        if w in available:
            probe("sentinel", "Sentinel incidents by lastModifiedTimeUtc", 60, w)
        else:
            checks.append([w, "sentinel", "workspace missing"])
    if not any(
        s["op"] in ("edr", "logs", "signins", "audits", "sentinel") for s in sources
    ):
        raise ValueError(
            "No accessible event source. Check wt discover, permissions and diagnostics. "
            + str(checks[:20])
        )
    return {
        "tenant": uid(cfg["tenant"]),
        "binding": fingerprint(cfg),
        "built": now(),
        "sources": sources,
        "inventory": inventory,
        "probes": probes,
        "gaps": checks,
        "advisory": proposal["coverage_notes"],
        "missing_tables": sorted(
            set(TABLES)
            - {p["table"] for p in probes}
            - ({"SigninLogs", "AuditLogs"} if inventory.get("graph_events") else set())
        ),
    }


def validate_plan(plan, checksum, cfg):
    if (
        digest(plan) != checksum
        or plan["tenant"] != cfg["tenant"]
        or plan.get("binding") != fingerprint(cfg)
        or plan["inventory"]["binding"] != cfg["binding"]
    ):
        raise ValueError("stale plan or tenant")
    inv = plan["inventory"]
    seen = set()
    for src in plan["sources"]:
        op = src["op"]
        key = (src["workspace"] + "/" if op in ("logs", "sentinel") else "") + (
            src["table"] if op == "logs" else op
        )
        if key in seen or key != src["key"] or not 60 <= src["period"] <= 3600:
            raise ValueError("invalid feed")
        seen.add(key)
        if op == "sentinel" and src["workspace"] not in inv.get("sentinel", []):
            raise ValueError("sentinel")
        if op in ("signins", "audits") and not inv.get("graph_events"):
            raise ValueError("graph")
        if op == "edr" and not inv.get("edr"):
            raise ValueError("defender")
        if src["op"] == "logs":
            if inv.get("graph_events") and src["table"] in ("SigninLogs", "AuditLogs"):
                raise ValueError("duplicate")
            if (
                src["workspace"] not in plan["inventory"]["approved"]
                or src["table"] not in TABLES
            ):
                raise ValueError("scope")
            if src["query_example"] != query(src["table"], 1767225600, 1767225660):
                raise ValueError("changed template")
        elif src["op"] not in (
            "roles",
            "rbac",
            "assets",
            "edr",
            "sentinel",
            "signins",
            "audits",
        ):
            raise ValueError("operation")


def activate(directory, plan, checksum, cfg):
    validate_plan(plan, checksum, cfg)
    save(directory / "active.json", {"plan": plan, "checksum": checksum})
