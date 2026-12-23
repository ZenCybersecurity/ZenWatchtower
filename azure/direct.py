"""On-device query templates and validated read operations for Microsoft public cloud."""

import datetime as dt
import re
import time
import urllib.parse
import urllib.request
import uuid

from watchtower.core import digest, epoch
from watchtower.mswire import SourceError

ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"
LOG = "https://api.loganalytics.azure.com"
SIGNINS = {
    "SigninLogs": "user",
    "AADNonInteractiveUserSignInLogs": "noninteractive",
    "AADServicePrincipalSignInLogs": "service",
    "AADManagedIdentitySignInLogs": "managed",
}
TABLES = {
    **SIGNINS,
    "AuditLogs": "pim",
    "AGWFirewallLogs": "waf",
    "AGWAccessLogs": "access",
    "AzureActivity": "control",
    "MicrosoftGraphActivityLogs": "graph",
}
INVENTORY = """Resources
| where type in~ ('microsoft.network/publicipaddresses','microsoft.network/applicationgateways',
'microsoft.web/sites','microsoft.storage/storageaccounts','microsoft.keyvault/vaults',
'microsoft.sql/servers','microsoft.cdn/profiles/afdendpoints','microsoft.network/frontdoors')
| project id, kind=type, access=tostring(properties.publicNetworkAccess),
 ip=tostring(properties.ipAddress), principal=tostring(identity.principalId), defaultAction=tostring(properties.networkAcls.defaultAction)"""
RBAC = """AuthorizationResources
| where type =~ 'microsoft.authorization/roleassignments'
| project id, principal=tostring(properties.principalId), scope=tostring(properties.scope), role=tostring(properties.roleDefinitionId)"""
WORKSPACES = """Resources | where type =~ 'microsoft.operationalinsights/workspaces'
| project id, workspace=tostring(properties.customerId), name"""
ROLES = (
    GRAPH
    + "/v1.0/roleManagement/directory/roleAssignments?$select=id,principalId,roleDefinitionId,directoryScopeId"
)
ALERTS = GRAPH + "/v1.0/security/alerts_v2"


def stamp(sec):
    return dt.datetime.fromtimestamp(sec, dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def uid(s):
    return str(uuid.UUID(s))


def query(table, lo, hi):
    kind = TABLES[table]
    q = f"{table} | where TimeGenerated >= datetime({stamp(lo)}) and TimeGenerated < datetime({stamp(hi)})"
    if table in SIGNINS:
        actor = "ServicePrincipalId" if kind in ("service", "managed") else "UserId"
        fields = f"""eid=tostring(Id), actor=tostring({actor}), target=tostring(column_ifexists("ResourceIdentity","")), result=tostring(ResultType), country=tostring(column_ifexists("Location","")), device=tostring(parse_json(tostring(DeviceDetail)).deviceId), ip=tostring(IPAddress)"""
        if kind in ("managed", "service"):
            fields = fields.replace(
                'country=tostring(column_ifexists("Location","")), device=tostring(parse_json(tostring(DeviceDetail)).deviceId)',
                'country="", device=""',
            )
    elif kind == "pim":
        q += ' | where LoggedByService contains "PIM" or Category == "RoleManagement" or OperationName contains "PIM"'
        fields = "eid=tostring(Id), actor=tostring(InitiatedBy.user.id), target=tostring(TargetResources[0].id), operation=OperationName, result=Result, correlation=tostring(CorrelationId)"
    elif kind in ("waf", "access"):
        extra = (
            'blocked=countif(Action =~ "Blocked"), matched=count()'
            if kind == "waf"
            else "errors=countif(toint(HttpStatus)>=400), requests=count()"
        )
        return (
            q
            + f" | summarize {extra} by ts=bin(TimeGenerated,1m), target=tolower(_ResourceId) | order by ts asc | take 5001"
        )
    elif kind == "control":
        fields = 'eid=tostring(EventDataId), actor=tostring(Claims_d["http://schemas.microsoft.com/identity/claims/objectidentifier"]), target=tolower(_ResourceId), operation=OperationNameValue, result=ActivityStatusValue, correlation=tostring(CorrelationId)'
    elif kind == "graph":
        return (
            q
            + " | summarize requests=count(), errors=countif(toint(ResponseStatusCode)>=400) by ts=bin(TimeGenerated,1m), actor=coalesce(tostring(UserId),tostring(ServicePrincipalId),tostring(AppId)), operation=RequestMethod | order by ts asc | take 5001"
        )
    return (
        q + " | project ts=TimeGenerated, " + fields + " | order by ts asc | take 5001"
    )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def public(config):
    apps = {
        k: {field: v[field] for field in ("id", "mode", "expires")}
        for k, v in config["apps"].items()
    }
    info = {
        k: config[k]
        for k in (
            "tenant",
            "subscriptions",
            "workspaces",
            "sentinel",
            "graph_events",
            "mcp_workspace",
        )
    }
    info["apps"] = apps
    info["binding"] = digest({**info, "apps": {k: v["id"] for k, v in apps.items()}})
    return info


class Direct:
    def __init__(self, config, send):
        self.info = public(config)
        self.tenant = uid(config["tenant"])
        self.subs = [uid(x) for x in config["subscriptions"]]
        self.ws = {uid(x) for x in config["workspaces"]}
        self.edr = "security" in config["apps"]
        self.send = send
        self.resources = {}

    def call(self, api, url, p=None):
        if (
            api not in (ARM, GRAPH, LOG)
            or not url.startswith(api + "/")
            or any(c in url for c in ("#", "\\", "\r", "\n"))
        ):
            raise ValueError("origin")
        role = (
            "security"
            if url.startswith(ALERTS + "?")
            else "identity"
            if api == GRAPH
            else "azure"
        )
        if role not in self.info["apps"]:
            raise SourceError("disabled")
        return self.send(api, url, p, role)

    def arg(self, q):
        rows = []
        options = {"resultFormat": "objectArray", "$top": 1000}
        for _ in range(50):
            r = self.call(
                ARM,
                ARM
                + "/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01",
                {"subscriptions": self.subs, "query": q, "options": options},
            )
            rows.extend(r["data"])
            if not r.get("$skipToken"):
                if str(r.get("resultTruncated")).lower() == "true":
                    raise ValueError("truncated")
                return rows
            options["$skipToken"] = r["$skipToken"]
        raise ValueError("inventory too large")

    def graph(self, url):
        rows = []
        path = url.split("?")[0]
        for _ in range(50):
            if url.split("?")[0] != path:
                raise ValueError("next link")
            r = self.call(GRAPH, url)
            rows += r["value"]
            if len(rows) > 5000 and not path.startswith(ROLES.split("?")[0]):
                raise SourceError("split")
            if len(rows) > 50000:
                raise ValueError("too many rows")
            url = r.get("@odata.nextLink")
            if not url:
                return rows
        if not path.startswith(ROLES.split("?")[0]):
            raise SourceError("split")
        raise ValueError("graph pagination limit")

    def logs(self, w, q):
        if w not in self.ws:
            raise ValueError("workspace denied")
        r = self.call(LOG, LOG + "/v1/workspaces/" + w + "/query", {"query": q})
        t = r["tables"][0]
        cols = [c["name"] for c in t["columns"]]
        if len(r["tables"]) != 1 or len(cols) != len(set(cols)):
            raise ValueError("unexpected result")
        if len(t["rows"]) > 5000:
            raise SourceError("split")
        return [dict(zip(cols, row, strict=True)) for row in t["rows"]]

    def discover(self):
        for sub in self.subs:
            detail = self.call(
                ARM, ARM + "/subscriptions/" + sub + "?api-version=2022-12-01"
            )
            if uid(detail["tenantId"]) != self.tenant:
                raise ValueError("foreign subscription")
        found = self.arg(WORKSPACES) if self.subs else []
        resources = {}
        visible = []
        for item in found:
            w = uid(item["workspace"])
            if w not in self.ws:
                continue
            rid = item["id"]
            m = re.fullmatch(
                r"/subscriptions/([a-f0-9-]{36})/resourceGroups/([\w.()-]+)/providers/Microsoft\.OperationalInsights/workspaces/([\w-]+)",
                rid,
                re.I,
            )
            if not m or uid(m[1]) not in self.subs:
                raise ValueError("resource")
            resources[w] = rid
            visible.append(dict(workspace=w, name=item["name"], id=rid))
        self.resources = resources
        return dict(
            visible=visible,
            approved=sorted(self.ws),
            subscriptions=self.subs,
            edr=self.edr,
            graph_events=self.info["graph_events"],
            sentinel=self.info["sentinel"],
            binding=self.info["binding"],
            roles="identity" in self.info["apps"],
        )

    def incidents(self, w, lo, hi):
        if w not in self.info["sentinel"]:
            raise SourceError("disabled")
        if w not in self.resources:
            self.discover()
        path = (
            ARM + self.resources[w] + "/providers/Microsoft.SecurityInsights/incidents"
        )
        args = {
            "api-version": "2025-09-01",
            "$filter": f"properties/lastModifiedTimeUtc ge {stamp(lo)} and properties/lastModifiedTimeUtc lt {stamp(hi)}",
            "$top": 100,
        }
        url = path + "?" + urllib.parse.urlencode(args)
        result = []
        for _ in range(50):
            if url.split("?")[0].lower() != path.lower():
                raise ValueError("next link")
            r = self.call(ARM, url)
            for x in r["value"]:
                p = x["properties"]
                result.append(
                    dict(
                        ts=p["lastModifiedTimeUtc"],
                        eid=w + x["name"] + p["lastModifiedTimeUtc"],
                        target=x["id"],
                        severity=p["severity"],
                        status=p["status"],
                        number=p["incidentNumber"],
                    )
                )
            url = r.get("nextLink")
            if not url:
                return result
        raise SourceError("split")

    def events(self, op, lo, hi):
        if op == "edr":
            field = "lastUpdateDateTime"
            endpoint = ALERTS
        elif op == "signins":
            field = "createdDateTime"
            endpoint = GRAPH + "/v1.0/auditLogs/signIns"
        else:
            field = "activityDateTime"
            endpoint = GRAPH + "/v1.0/auditLogs/directoryAudits"
        args = {
            "$filter": f"{field} ge {stamp(lo)} and {field} le {stamp(hi)}",
            "$top": "100",
        }
        if op == "audits":
            args["$filter"] += " and category eq 'RoleManagement'"
        batch = self.graph(endpoint + "?" + urllib.parse.urlencode(args))
        out = []
        for x in batch:
            if not lo <= epoch(x[field]) < hi:
                continue
            if op == "edr":
                for i, e in enumerate(x.get("evidence") or [{}]):
                    out.append(
                        dict(
                            ts=x[field],
                            eid=x["id"] + x[field] + ":" + str(i),
                            severity=x.get("severity"),
                            actor=(e.get("userAccount") or {}).get("azureAdUserId", ""),
                            target=e.get("azureResourceId", ""),
                        )
                    )
            elif op == "signins":
                out.append(
                    dict(
                        ts=x[field],
                        eid=x["id"],
                        actor=x.get("userId"),
                        target=x.get("resourceId"),
                        country=(x.get("location") or {}).get("countryOrRegion"),
                        device=(x.get("deviceDetail") or {}).get("deviceId"),
                        result=str(x["status"]["errorCode"]),
                        ip=x.get("ipAddress"),
                    )
                )
            else:
                out.append(
                    dict(
                        ts=x[field],
                        eid=x["id"],
                        actor=((x.get("initiatedBy") or {}).get("user") or {}).get(
                            "id"
                        ),
                        target=(x.get("targetResources") or [{}])[0].get("id"),
                        operation=x["activityDisplayName"],
                        result=x.get("result"),
                    )
                )
        return out

    def run(self, req):
        op = req["op"]
        if op == "profile":
            return self.info
        if (
            uid(req["tenant"]) != self.tenant
            or req.get("binding") != self.info["binding"]
        ):
            raise SourceError("profile-changed")
        if op == "discover":
            return self.discover()
        if op in ("probe", "logs"):
            w = uid(req["workspace"])
            table = req["table"]
            if w not in self.ws or table not in TABLES:
                raise SourceError("scope")
            if self.info["graph_events"] and table in ("SigninLogs", "AuditLogs"):
                raise SourceError("disabled")
            if op == "probe":
                t = int(time.time())
                self.logs(w, query(table, t - 300, t) + " | take 1")
                return self.logs(
                    w,
                    table
                    + " | where TimeGenerated > ago(24h) | summarize records=count(), latest=max(TimeGenerated)",
                )
        if op in ("assets", "rbac") and self.subs:
            return self.arg(INVENTORY if op == "assets" else RBAC)
        if op == "roles":
            return self.graph(ROLES)
        lo, hi = int(req["lo"]), int(req["hi"])
        if not (
            time.time() - 7 * 86400 - 60 < lo < hi <= time.time() + 120
            and hi - lo <= 3600
        ):
            raise SourceError("window")
        if op == "logs":
            return self.logs(w, query(table, lo, hi))
        if op == "sentinel":
            return self.incidents(uid(req["workspace"]), lo, hi)
        if (op == "edr" and self.edr) or (
            op in ("signins", "audits") and self.info["graph_events"]
        ):
            return self.events(op, lo, hi)
        raise SourceError("disabled")
