"""One analyst-authorised Sentinel data lake read. No user/model-supplied query or endpoint."""

import asyncio
import getpass
import json
import logging
import re
import sys

from azure.direct import stamp, uid

from .core import audit, digest, encode, now
from .mswire import transport

URL = "https://sentinel.microsoft.com/mcp/data-exploration"


def request_for(db, cid):
    if not re.fullmatch("WT-[0-9a-f]{16}", cid):
        raise ValueError("case")
    c = db.execute(
        "select entity,rev,updated from cases where status='open' and id=?", (cid,)
    ).fetchone()
    if not c:
        raise ValueError("open case")
    actor = uid(c["entity"])
    if not db.execute(
        "select 1 from evidence where cid=? and json_extract(body,'$.actor')=? and json_extract(body,'$.kind') in ('user','noninteractive','pim')",
        (cid, actor),
    ).fetchone():
        raise ValueError("no user event")
    end = c["updated"] + 1
    kql = (
        f"SigninLogs | where TimeGenerated >= datetime({stamp(end - 30 * 86400)}) and TimeGenerated < datetime({stamp(end)}) "
        f"| where UserId =~ '{actor}' | summarize successes=countif(tostring(ResultType)=='0'), failures=countif(tostring(ResultType)!='0'), countries=dcount(Location)"
    )
    return c["rev"], actor, kql


def counts(obj):
    if isinstance(obj, dict):
        if set(obj) >= {"successes", "failures", "countries"}:
            result = {k: obj[k] for k in ("successes", "failures", "countries")}
            if all(type(x) is int and 0 <= x < 10**12 for x in result.values()):
                return result
        if "columns" in obj and "rows" in obj and len(obj["rows"]) == 1:
            return counts(
                dict(
                    zip(
                        [
                            x["name"] if isinstance(x, dict) else x
                            for x in obj["columns"]
                        ],
                        obj["rows"][0],
                        strict=True,
                    )
                )
            )
        for key in ("tables", "result", "data", "rows", "results", "value"):
            if key in obj:
                return counts(obj[key])
    if isinstance(obj, list) and len(obj) == 1:
        return counts(obj[0])
    raise ValueError("Unsupported result")


async def query(token, workspace, kql):
    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async with asyncio.timeout(45):
        async with httpx.AsyncClient(
            headers={"Authorization": "Bearer " + token},
            timeout=30,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            async with streamable_http_client(URL, http_client=client) as (rx, tx, _):
                async with ClientSession(rx, tx) as m:
                    await m.initialize()
                    names = {t.name for t in (await m.list_tools()).tools}
                    if not {"query_lake", "list_sentinel_workspaces"} <= names:
                        raise ValueError("tool")
                    sites = await m.call_tool("list_sentinel_workspaces", {})
                    if (
                        sites.isError
                        or workspace not in sites.model_dump_json().lower()
                    ):
                        raise ValueError("workspace")
                    response = await m.call_tool(
                        "query_lake", {"workspaceId": workspace, "query": kql}
                    )
                    if response.isError:
                        raise ValueError("MCP read")
                    if response.structuredContent:
                        return counts(response.structuredContent)
                    return counts(json.loads(response.content[0].text))


def attach(db, cid, rev, actor, workspace, result):
    with db:
        db.execute("begin immediate")
        if request_for(db, cid)[:2] != (rev, actor):
            raise ValueError("changed case")
        item = dict(
            kind="sentinel_history",
            actor=actor,
            workspace=workspace,
            ts=now(),
            days=30,
            counts=counts(result),
        )
        eid = digest([cid, item])
        item["id"] = eid
        db.execute("insert into evidence values(?,?,?)", (cid, eid, encode(item)))
        db.execute("update cases set rev=rev+1 where id=?", (cid,))
        db.execute(
            "update jobs set rev=rev+1,state='ready',due=0,attempt=0,result=null where cid=?",
            (cid,),
        )
        audit(db, "mcp-history", cid)


def console(db, cfg, cid):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Private terminal required")
    info = transport(cfg, {"op": "profile"})
    if (
        info["tenant"] != cfg["tenant"]
        or info["binding"] != cfg["binding"]
        or not info["mcp_workspace"]
    ):
        raise SystemExit("MCP off or profile changed")
    workspace = uid(info["mcp_workspace"])
    rev, actor, kql = request_for(db, cid)
    print("Approved workspace:", workspace, "\n", kql)
    if input("Type READ to authorise this single query: ") != "READ":
        raise SystemExit("Cancelled")
    token = getpass.getpass("Short-lived delegated Sentinel access token: ")
    if not re.fullmatch(r"[a-zA-Z0-9._~+/=-]{20,32000}", token):
        raise SystemExit("Invalid token format")
    logging.disable(logging.CRITICAL)
    try:
        result = asyncio.run(query(token, workspace, kql))
        attach(db, cid, rev, actor, workspace, result)
    except Exception:
        raise SystemExit(
            "MCP lookup failed. Check delegated access, workspace, case revision and response schema."
        ) from None
    print("Attached counts. Review queued.")
