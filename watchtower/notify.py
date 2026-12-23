import json
import urllib.parse
import urllib.request

from azure.direct import NoRedirect

from .core import audit, now


def card(item):
    urgent = item["stage"].startswith("urgent-")
    level = item["stage"].split("-")[-1] if urgent else item["level"]
    text = f"{item['cid']} · severity {level}/4 · {item['stage']}"
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "type": "AdaptiveCard",
                    "version": "1.2",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": "Watchtower | " + text,
                            "weight": "Bolder",
                            "wrap": True,
                        },
                        {
                            "type": "TextBlock",
                            "text": (
                                "Priority threshold reached"
                                if urgent
                                else item["reason"]
                            )
                            + ". Verify in the SOC console. Assessment is preliminary.",
                            "wrap": True,
                        },
                    ],
                },
            }
        ],
    }


def validate_url(url):
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or not parsed.hostname.endswith(
            (
                ".environment.api.powerplatform.com",
                ".logic.azure.com",
                ".api.powerplatform.com",
            )
        )
    ):
        raise ValueError("Teams workflow URL")


def send(url, payload):
    validate_url(url)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=12) as res:
        if res.status not in (200, 202, 204):
            raise ValueError("delivery")


def deliver(db, directory, url="", post=send):
    with db:
        db.execute("begin immediate")
        item = db.execute(
            """select o.*,c.level,c.reason from outbox o join cases c on c.id=o.cid
           where o.state in ('pending','sending') and due<=? order by (stage like 'urgent%') desc,c.level desc,o.rowid limit 1""",
            (now(),),
        ).fetchone()
        if not item:
            return False
        db.execute(
            "update outbox set state='sending',due=? where id=?",
            (now() + 60, item["id"]),
        )
    payload = card(item)
    attempt = item["attempt"] + 1
    try:
        if url:
            post(url, payload)
            state = "accepted"
        else:
            state = "preview"
    except Exception:
        state = "dead" if attempt >= 6 else "pending"
    with db:
        db.execute(
            "update outbox set state=?,attempt=?,due=? where id=?",
            (state, attempt, now() + min(600, 2**attempt * 5), item["id"]),
        )
        audit(db, "teams-" + state, item["id"])
    return True
