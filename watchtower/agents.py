"""LangChain workers. One bounded prompt per step. Durable state lives in SQLite."""

import json
import os
import urllib.request
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .core import ROOT, audit, encode, now, rows
from .detect import notify


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment: str = Field(min_length=1, max_length=1500)
    confidence: Literal["low", "medium", "high"]
    next_action: str = Field(min_length=1, max_length=600)
    evidence_ids: list[str] = Field(max_length=8)
    request: Literal[
        "none", "recent_activity", "related_cases", "direct_roles", "sentinel_history"
    ] = "none"


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fast_tables: list[str] = Field(max_length=12)
    coverage_notes: str = Field(min_length=1, max_length=1500)


def endpoint():
    return os.getenv("WT_MODEL", "http://127.0.0.1:8000").rstrip("/")


def invoke(role, data, schema=Report, limit=16384):
    from langchain_core.output_parsers import PydanticOutputParser
    from langchain_core.prompts import ChatPromptTemplate
    from langchain_openai import ChatOpenAI

    from .vault import DATA, config

    cfg = config() if (DATA / "config.db").exists() else {}
    limit = min(limit if limit != 16384 else cfg.get("context", limit), 32768)
    parser = PydanticOutputParser(pydantic_object=schema)
    system = (
        (ROOT / "agents/common.md").read_text()
        + "\n"
        + cfg.get("instructions", {}).get(
            role, (ROOT / f"agents/{role}.md").read_text()
        )
        + "\n"
        + parser.get_format_instructions()
    )
    prompt = ChatPromptTemplate.from_messages(
        [("system", "{instructions}"), ("human", "{payload}")]
    )
    params = {"instructions": system, "payload": encode(data)}
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": params["payload"]},
    ]
    url = endpoint()
    if url not in ("http://127.0.0.1:8000", "http://127.0.0.1:18080"):
        raise ValueError("local model only")
    req = urllib.request.Request(
        url + "/tokenize",
        data=encode(
            dict(model="qwen4", messages=messages, add_generation_prompt=True)
        ).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        count = json.load(resp)["count"]
    if count + 2048 + 512 > limit:
        raise OverflowError("context budget")
    model = ChatOpenAI(
        base_url=url + "/v1",
        model="qwen4",
        api_key="local",
        max_retries=0,
        use_responses_api=False,
        max_tokens=2048,
        timeout=150,
        temperature=0.7,
        extra_body={
            "reasoning_effort": "none",
            "top_p": 0.8,
            "top_k": 20,
            "structured_outputs": {"json": schema.model_json_schema()},
        },
    )
    return (prompt | model | parser).invoke(params).model_dump()


def claim(db):
    with db:
        db.execute("begin immediate")
        job = db.execute(
            """select j.* from jobs j join cases c on j.cid=c.id
         where c.status='open' and j.state in ('ready','working') and j.due<=?
         and not exists(select 1 from jobs b where b.cid=j.cid and b.stage<j.stage and b.state not in ('done','review'))
         order by c.level desc,j.stage,c.created limit 1""",
            (now(),),
        ).fetchone()
        if job:
            db.execute(
                "update jobs set state='working',due=?,attempt=attempt+1 where cid=? and role=?",
                (now() + 420, job["cid"], job["role"]),
            )
            return dict(job)


def context(db, j, tool="none"):
    cid = j["cid"]
    c = dict(db.execute("select * from cases where id=?", (cid,)).fetchone())
    c["scope"] = json.loads(c["scope"])
    c["scope"]["direct_assignments"] = c["scope"]["direct_assignments"][:4]
    evidence = [
        json.loads(x[0])
        for x in db.execute(
            "select body from evidence where cid=? order by rowid desc limit 6", (cid,)
        )
    ]
    reports = rows(
        db,
        "select role,state,result from jobs where cid=? and stage<? order by stage desc limit 6",
        (cid, j["stage"]),
    )
    payload = {"case": c, "evidence": evidence, "prior": reports, "lookup": tool}
    if j["role"] == "investigator":
        from .vault import DATA, config

        payload["sentinel_history_available"] = bool(
            (DATA / "config.db").exists()
            and config().get("mcp_enabled")
            and any(
                e.get("actor") == c["entity"]
                and e.get("kind") in ("user", "noninteractive", "pim")
                for e in evidence
            )
            and not any(e.get("kind") == "sentinel_history" for e in evidence)
        )
    args = (c["entity"], c["entity"], c["updated"] - 86400, c["updated"] + 3600)
    if tool == "recent_activity" or j["role"] in ("investigator", "correlation"):
        payload["recent"] = rows(
            db,
            """select id,ts,kind,target,actor,json_extract(body,'$.result') result,json_extract(body,'$.severity') severity from events
           where (actor=? or target=?) and ts between ? and ? order by (kind='edr') desc,ts desc limit 10""",
            args,
        )
    if tool == "related_cases":
        payload["related"] = rows(
            db,
            "select id,updated,level,reason,status from cases where entity=? and id!=? order by updated desc limit 6",
            (c["entity"], cid),
        )
    if tool == "direct_roles":
        payload["current_roles"] = rows(
            db,
            "select feed,body from inventory where lower(json_extract(body,'$.principal'))=? limit 8",
            (c["entity"],),
        )
    return payload


def review(db, j, call=invoke):
    p = context(db, j)
    for step in range(2):
        while True:
            try:
                res = call(j["role"], p)
                break
            except OverflowError:
                seq = next(
                    (
                        p[k]
                        for k in (
                            "prior",
                            "recent",
                            "related",
                            "current_roles",
                            "evidence",
                        )
                        if len(p.get(k, [])) > (1 if k == "evidence" else 0)
                    ),
                    None,
                )
                if seq is None:
                    raise
                seq.pop()
                p["truncated"] = True
        ids = {e["id"] for e in p["evidence"] + p.get("recent", [])}
        if not res["evidence_ids"] or not set(res["evidence_ids"]) <= ids:
            raise ValueError("unsupported evidence")
        if res["request"] == "sentinel_history":
            if (
                j["role"] != "investigator"
                or step
                or not p.get("sentinel_history_available")
            ):
                raise ValueError("lookup not permitted")
            res["next_action"] = (
                "Operator approval required for Sentinel history. "
                + res["next_action"][:520]
            )
            return res
        if res["request"] == "none":
            return res
        if step:
            raise ValueError("lookup budget exceeded")
        p = context(db, j, res["request"])
        p["last_lookup"] = True


def worker(db, call=invoke):
    j = claim(db)
    if not j:
        return False
    try:
        result = encode(review(db, j, call))
        state = "done"
        due = 0
    except Exception as exc:
        result = type(exc).__name__
        state = "review" if j["attempt"] >= 2 else "ready"
        due = now() + 30 * (j["attempt"] + 1)
    with db:
        changed = db.execute(
            "update jobs set state=?,result=?,due=? where cid=? and role=? and rev=? and state='working' and attempt=?",
            (state, result, due, j["cid"], j["role"], j["rev"], j["attempt"] + 1),
        ).rowcount
        if changed:
            audit(db, j["role"] + "-" + state, j["cid"])
            if j["role"] == "supervisor" and state in ("done", "review"):
                notify(db, j["cid"], "review-ready")
    return True
