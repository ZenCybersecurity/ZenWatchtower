# Collection on the DGX

[Home](../README.md) · [Architecture](ARCHITECTURE.md) · [Permissions and enrolment](02-TENANT.md) · [Detection rules](03-DESIGN.md)

## Choose a starting profile

The examples describe allowed resources and client IDs. Copy one to a protected location outside the checkout. An administrator grants the matching permissions in Microsoft Entra and Azure, then enters the credential separately during local enrolment.

| Template | Enabled in the example | Coverage to verify |
| --- | --- | --- |
| [Graph only](../azure/graph-only.example.json) | Identity app using a client secret, Graph events enabled | Interactive sign-ins, role-management audits and direct directory roles. No Azure resource or workspace coverage. |
| [Workspace pilot](../azure/site.example.json) | Certificate-based Azure and identity apps, one subscription and workspace | Diagnostics routed to the selected tables, directory grants, Azure RBAC and resource inventory. |
| [Extended pilot](../azure/full.example.json) | Adds the security app, Sentinel incidents and a workspace for delegated investigation | Defender alert enrichment, Sentinel incident revisions and separately approved history queries. |

**Managed identity sign-ins are a monitored event type.** The 0.3.0 collectors authenticate with app registrations using a certificate or client secret. This release has no managed identity login path, Azure Arc dependency, relay VM or cloud job runner. No general-purpose PowerShell, URL or KQL field is exposed to the model.

![Microsoft profile page with synthetic enrolment metadata](microsoft.png)

## From a scheduled poll to a stored event

```mermaid
sequenceDiagram
    participant S as Scheduler
    participant C as Local collector
    participant P as PowerShell
    participant M as Microsoft
    participant D as SQLite
    S->>D: Read feed cursor
    S->>C: Request approved operation and time window
    C->>C: Check tenant and compile request
    C->>P: Pass request over private pipe
    opt Token required
        P->>M: Authenticate enrolled application
        M-->>P: Return resource token
    end
    P->>M: Read API or run workspace query
    M-->>P: Return result or error
    P-->>C: Return response
    C-->>S: Return projected rows or failure
    alt Complete window
        S->>D: Commit observations, cases, jobs and cursor
    else Failed window
        S->>D: Record failure and retain cursor
    end
```

[collect.py](../watchtower/collect.py) schedules per-feed work. [mswire.py](../watchtower/mswire.py) frames messages for a local Unix socket. [msworker.py](../watchtower/msworker.py) dispatches typed operations to [direct.py](../azure/direct.py), which selects the resource, builds queries and projects returned rows. The [PowerShell entry point](../collectors/Direct.ps1) loads provider adapters. [Entra.ps1](../collectors/Entra.ps1) handles authentication and in-memory token reuse.

## Access by data path

| Source and adapter | Identity and scope | Output |
| --- | --- | --- |
| [Graph](../collectors/Graph.ps1) | `identity` app with `RoleManagement.Read.Directory`. Graph event mode also needs `AuditLog.Read.All` and suitable licensing. | Role assignments, optional interactive sign-ins and role-management audits |
| [Azure Resource Manager and Resource Graph](../collectors/Azure.ps1) | `azure` app with approved subscription and resource reads, including role assignment reads | Workspace discovery, direct Azure grants, assets and possible public exposure |
| [Log Analytics](../collectors/LogAnalytics.ps1) | `azure` app with query and table reads in approved workspaces | Projected identity, workload and control-plane records, minute aggregates for WAF, HTTP and Graph activity |
| [Sentinel REST](../collectors/Sentinel.ps1) | `azure` app with incident reads on the selected subset of workspaces | New or active high and medium incident revisions can create cases. Remote closure does not close a local case. |
| [Defender via Graph](../collectors/Graph.ps1) | Optional `security` app with `SecurityAlert.Read.All` | Supporting evidence for investigations |
| [Sentinel MCP](../watchtower/sentinel.py) | Human-approved delegated token for the configured lake workspace | A fixed 30-day user sign-in summary for a specific open case |
| [FortiGate](../watchtower/fortigate.py) | Read-only REST account for the configured VDOM, host allowlist and trusted TLS | Local Python adapter keeps minute totals, denies, distinct source counts and leading policy IDs |

Graph application permissions can cover the entire directory even when Azure RBAC is narrow. An approved workspace may contain records from multiple subscriptions. Verify both boundaries with the data owner. [Tenant commissioning](02-TENANT.md) contains the detailed permission matrix and supported table names.

## Coverage choices and failure handling

- **Graph event mode** replaces the `SigninLogs` and `AuditLogs` workspace paths with Graph operations. This is a configuration choice. A failed operation does not switch providers. Background sign-ins, service principals and managed identities still need their own workspace tables.
- **Discovery** selects from known operations and tables. A successful empty probe proves the request worked. Check actual event times, expected volume and missing sources before activation. A plan with only Defender alerts can pass the event-source check but provides enrichment alone.
- **Cadence** starts at 60 or 120 seconds for workspace tables and 300 seconds for snapshots. Four collection threads check for due work in a ten-second loop. The UI accepts 60–3,600 seconds for event feeds and 120–3,600 for inventories. Changing the AI worker count does not change Microsoft polling concurrency.
- **Windows** align to whole UTC minutes. The initial fetch covers about 50 minutes. Later requests overlap the cursor by 20 minutes and advance at most 40 minutes. Late arrivals outside the overlap can be missed. Reconcile outages approaching seven days with the source owner.
- **Large responses** use provider paging or smaller time windows. A split signal bisects a range down to one minute. Oversized minutes, denied reads and incomplete results leave the cursor in place. Check for throttling and upstream limits before increasing frequency.
- **Firewall volume** has a separate budget. Defaults are eight pages of 400 records, closed-minute windows and a one-minute overlap. A saturated minute needs operator attention. Counts describe filtered records and cannot establish successful access.

## Operator-controlled actions and outbound data

The scheduled Sentinel collector uses REST. For an eligible case, [the delegated procedure](02-TENANT.md#optional-delegated-sentinel-mcp) requires the operator to inspect the query, type `READ` and supply a short-lived user token. Only aggregate counts are attached if the case revision still matches. The worker cannot obtain that token.

[Teams delivery](../watchtower/notify.py) posts cards to the configured Workflow. Disabled delivery creates preview records that do not replay automatically. [Jira](../watchtower/jira.py) requires a separate administrator action through Rovo MCP. The payload uses the case ID, priority and fixed wording. Reconcile an ambiguous response by checking Jira and linking the existing issue before any retry.

The [archive worker](../watchtower/archive.py) needs its own destination access. Keep the read identities for telemetry separate from channels that can write notifications, tickets or history.
