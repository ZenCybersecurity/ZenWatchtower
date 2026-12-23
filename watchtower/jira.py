"""One fixed MCP destination. A human requests each write, never an agent."""

import asyncio
import re

import httpx

from .core import audit, now
from .vault import bound_secret

URL = "https://mcp.atlassian.com/v2/mcp"


async def rpc(cfg, tool, args):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    if tool not in ("getJiraIssue", "createJiraIssue"):
        raise ValueError("tool")
    async with asyncio.timeout(35):
        async with httpx.AsyncClient(
            headers={
                "Authorization": "Bearer "
                + bound_secret(cfg, "jira_token", "cloud", "project", "jira")
            },
            follow_redirects=False,
            trust_env=False,
            timeout=25,
        ) as client:
            async with streamable_http_client(URL, http_client=client) as (rx, tx, _):
                async with ClientSession(rx, tx) as m:
                    await m.initialize()
                    tools = await m.list_tools()
                    schema = next(t.inputSchema for t in tools.tools if t.name == tool)
                    from jsonschema import validate

                    args = dict(args, cloudId=cfg["cloud"])
                    validate(args, schema)
                    result = await m.call_tool(tool, args)
                    if result.isError:
                        raise ValueError("Tool error")
                    return result.model_dump_json()


def create(db, cfg, cid, caller=rpc):
    c = db.execute("select level,reason from cases where id=?", (cid,)).fetchone()
    if not cfg["jira"] or not c or not re.fullmatch("WT-[a-f0-9]{16}", cid):
        raise ValueError("Case")
    with db:
        db.execute("insert into tickets values(?,?,'pending','')", (cid, now()))
        audit(db, "jira-request", cid)
    args = {
        "projectKey": cfg["project"],
        "issueTypeName": cfg["issue"],
        "summary": f"Watchtower {cid} | Priority {c['level']}/4",
        "description": f"Review {cid} in the SOC console. This is a preliminary alert. No raw telemetry is attached.",
    }
    try:
        result = asyncio.run(caller(cfg, "createJiraIssue", args))
        found = re.search(r"\b" + re.escape(cfg["project"]) + r"-[0-9]+\b", result)
        if not found:
            raise ValueError("Unknown delivery")
        with db:
            db.execute(
                "update tickets set status='linked',issue=? where cid=?",
                (found[0], cid),
            )
    except Exception:
        with db:
            db.execute("update tickets set status='verify' where cid=?", (cid,))
        raise


def verify(db, cfg, cid, key, caller=rpc):
    if not cfg["jira"] or not re.fullmatch(re.escape(cfg["project"]) + r"-[0-9]+", key):
        raise ValueError("Project")
    if not db.execute("select 1 from cases where id=?", (cid,)).fetchone():
        raise ValueError("Case")
    response = asyncio.run(caller(cfg, "getJiraIssue", {"issueIdOrKey": key}))
    if cid not in response or key not in response:
        raise ValueError("No matching case ID")
    with db:
        db.execute(
            "insert or replace into tickets values(?,?,'linked',?)", (cid, now(), key)
        )
        audit(db, "jira-link", cid)
