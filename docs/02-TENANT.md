# 02 · Commission a tenant

## Direct access from the appliance

All scheduled Microsoft collection runs on the Spark. The wtbox scheduler sends a typed, tenant-bound operation to the local wtcollect service through a private Unix socket. It never supplies a URL or KQL. The service builds the fixed query, selects the enrolled identity, and passes the request to a warm PowerShell process through a private pipe. PowerShell performs client credentials authentication, caches tokens by tenant, client and resource in memory, and sends HTTPS requests. Online access to Microsoft public cloud is required.

The operator controls scope via a host file. The portal can bind a profile, schedule reads and review coverage. It cannot retrieve the Microsoft app secrets via the collector protocol. Keep the host, service accounts and systemd trusted. A compromised collector could use its credentials. The model container has no collector credentials or socket. The optional MCP read requires separate human approval.

## Prepare access and diagnostic routing

An authorised tenant administrator must enable the required diagnostics, approve data residency, assign read permissions and verify ingestion costs. The installer cannot configure Azure through a read-only identity. Start with a small pilot subscription. Use dedicated workspaces containing only this organisation's telemetry. Avoid sending the same stream to multiple monitored workspaces.

| Capability | Permission or input | When missing |
| --- | --- | --- |
| Subscription validation and Resource Graph | Subscription read and resource read at authorised scopes, e.g. Reader at the pilot subscription | Discovery or asset coverage fails |
| Azure direct role inventory | Microsoft.Authorization/roleAssignments/read on authorised scopes | Azure scope estimates incomplete |
| Log Analytics | Query and permitted table reads, e.g. Log Analytics Reader at selected workspaces or a narrower equivalent | Probes report missing or denied tables |
| Directory role inventory | Microsoft Graph **application** RoleManagement.Read.Directory on the identity app | Directory assignments unavailable |
| Optional Defender enrichment | Microsoft Graph application SecurityAlert.Read.All and appropriate service entitlement | Omit the security app |
| Graph event mode | AuditLog.Read.All application permission and appropriate Entra licences | Disable graph_events and use workspace tables |
| Sentinel REST | Microsoft.SecurityInsights/incidents/read at selected workspace scope plus workspace discovery | Leave sentinel empty |
| Teams publishing | Dedicated Teams Workflow URL on the Spark | Preview records only |

Azure RBAC grants and Graph application permissions are separate. See [app-only authentication](https://learn.microsoft.com/en-us/graph/auth-v2-service), [Resource Graph permissions](https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview), [Log Analytics scope](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/scope), [Graph role assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments) and [alerts](https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2). Verify role propagation. The app needs no Global Administrator role or resource write permission. Keep the tenant and subscriptions dedicated to the approved scope. Directory grants can cover the entire tenant.

Configure diagnostic settings to route the following to the selected Log Analytics workspaces. Confirm licensing, resource-specific mode and that the tables can be queried through the Logs API. A successful zero count means the query ran. It does not establish that diagnostics are enabled.

| Source | Supported table | Projection |
| --- | --- | --- |
| Interactive / background users | SigninLogs, AADNonInteractiveUserSignInLogs | ID, time, actor, app target, result, country, device, IP |
| Applications / managed identities | AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs | ID, time, actor, target, result, IP |
| Privilege management | AuditLogs | PIM or role activity, requester, target, result and correlation |
| Azure subscription activity | AzureActivity | Actor, operation, status, target and correlation |
| Application Gateway WAF | AGWFirewallLogs | Minute totals per gateway and blocked records |
| Application Gateway access | AGWAccessLogs | Minute totals and HTTP errors per gateway |
| Microsoft Graph activity | MicrosoftGraphActivityLogs | Minute totals by principal and HTTP verb |

Front Door inventory is included. Front Door traffic, generic AzureDiagnostics, NSG rule evaluation, AWS, GCP and other firewalls require additional adapters. Use examples/custom_source.py for a site-specific source. Verify [Entra categories](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-diagnostic-settings-logs-options), [Application Gateway logs](https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-diagnostics) and [Graph activity](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview).

## Enrol and commission

1. Use one single-tenant app registration per enabled role. Create azure for ARM, Resource Graph, workspace logs and optional Sentinel incidents, identity for directory roles and optional Graph event collection, and security only for optional Defender alerts. Use client IDs, not service principal object IDs. Grant admin consent for required Graph application permissions. Assign Azure RBAC separately. Use the minimum scope and revoke unused grants.
2. Copy azure/site.example.json to protected storage and substitute real IDs. Other examples are azure/graph-only.example.json and azure/full.example.json. The file is metadata only. Use workspace customer GUIDs and approved subscription IDs. An empty sentinel array disables incident reads. Each enabled Sentinel workspace must also be in workspaces. Omit unused app entries. The optional mcp_workspace is a Sentinel data lake workspace GUID. Use an empty string to disable it.
3. For each certificate app, register the public certificate in Entra. Stage a matching password-protected RSA PFX (2048 bits or greater, root-owned mode 0600) on secured storage. For secret mode, record expiry in UTC and use a private terminal. Never paste secrets into the JSON, a shell command or the portal.
4. From /opt/watchtower run sudo bin/enrol-ms /absolute/path/site.json. Review scope and type the tenant GUID. Enter PFX path and hidden password or the hidden client secret and UTC expiry. The enrolment command encrypts the resulting credential with systemd-creds using this host's key. Store recovery material outside this host. A replacement system requires fresh enrolment. Protect the entire system disk and remove temporary PFX files through local procedures.
5. On first commissioning finish chapter 01 and unlock. After same-client credential rotation restart watchtower-ms.service. Check the Microsoft tenant page and verify the identities, expiry dates, subscriptions, workspace IDs and optional integrations. Confirm the tenant and save. Use sudo wt discover, then inspect the candidate from Discover sources and plan. A changed scope requires stopping services with bin/lock, moving the old active.json, candidate.json and plan.request if present to a private backup, then unlocking, binding and reviewing a fresh plan. Never rebind to another tenant.
6. Verify observed tables, last event time, gaps, role snapshots and resource counts against the source. Planning uses deterministic defaults if the local model cannot be reached. A plan must contain a working event feed. A successful empty API response does not verify diagnostic coverage. Configure external storage before activation. Activate the reviewed plan and check sudo wt status plus sudo bin/check. Use Intervals to tune collection.
7. For the graph_events option the collector switches interactive user logins and role management audits from workspace tables to Graph v1.0. Other sign-in categories still require Log Analytics. Graph-only deployments have limited visibility. An absent inventory is not evidence that no access exists. Avoid duplicate workspace routing. Use dedicated workspaces, because queries can return all readable matching rows within each approved workspace.
8. The incident feed reads revisions by lastModifiedTimeUtc per workspace. Active/New high and medium revisions create priority 3 and 2 cases respectively. A subsequent closed status does not automatically close a local case. Defender alerts remain supporting evidence. Review all source filters, pagination and volume limits against the provider before operational use.

## Optional delegated Sentinel MCP

Keep mcp_workspace empty unless authorised. In an open user case the investigator can request a 30-day aggregate. An operator runs sudo wt mcp WT-... in a private console, checks the fixed query and workspace, types READ and provides a short-lived delegated access token for the Sentinel service via a hidden prompt. Obtain it through an approved organisational OAuth client for Sentinel Platform Services with delegated access. The service does not issue this user token or store a refresh token. The app-only collectors do not require it. Never supply the application secret or a Graph token here.

This command uses list_sentinel_workspaces and query_lake on the hosted data-exploration endpoint. It sends a user object ID, time range and fixed SigninLogs query. Only successful and failed counts plus distinct country count are retained as case evidence. Mismatched revisions, unavailable tools and unsupported result shapes abort the lookup. The operator should check the result against the source. Licensing, access and provider output have to be validated on the target tenant.

See [Graph logins](https://learn.microsoft.com/en-us/graph/api/signin-list), [Azure Monitor API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api), [Sentinel REST](https://learn.microsoft.com/en-us/rest/api/securityinsights/incidents/list), [Sentinel MCP](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-data-exploration-tool), and [certificate credentials](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials).

## FortiGate

Configure a dedicated REST API administrator with read access to the relevant logs in one VDOM. Restrict trusted hosts to the Spark address. Use HTTPS with a matching DNS name and trusted CA. Install a private CA in the Spark system trust store if needed. Review the [Fortinet administration guide](https://docs.fortinet.com/product/fortigate) for the installed firmware and its FortiOS REST reference. Confirm that local traffic logging is enabled and sized for the expected backlog.

1. A host administrator adds the exact hostname, optionally with port, as a line in /etc/watchtower/fortigate.allow. Keep this file root-owned, readable by wtbox. Run `sudo systemctl restart watchtower-ui` to refresh its choices.
2. Select **FortiGate**, enter the approved endpoint without the scheme, choose local disk or memory, select the supported forward log path, VDOM and actual WAN ingress interface. Paste a scoped API token. Enable the source. Never disable TLS verification.
3. Start with denied traffic only. Default polling is 60 seconds with eight pages of 400 records. The API request limits by UTC time, optional source interface and optionally action. Test the device's exact /api/v2/log path, timestamp units, filter language, one-based start, pagination and async result fields. The adapter assumes millisecond _metadata.timestamp filters and supports eventtime at common precisions. Compare against the device for quiet and busy minutes before accepting coverage.
4. The collector starts with three closed minutes, allows 30 seconds for arrival, overlaps a minute during normal operation and polls up to five minutes at once. It deduplicates within the query, retains counts of records, denied records, distinct sources and five busiest policy IDs per minute. IPs and raw packets are excluded from the persisted firewall summaries. Empty minutes generate no observations. The web specialist reviews qualifying events. Deny-only totals represent denied log records, never all traffic.
5. On overflow, the collector retries a single minute. A partial response, stalled page or saturated minute leaves the cursor in place and shows a feed error. Check Overview and Grafana. The maximum setting is 32 pages, 12,800 returned rows per attempt. Source retention expiry, an API that silently truncates results and late events can still cause loss. Reconcile independently. If peak filtered minutes do not fit, narrow the feed or preaggregate externally using an approved FortiAnalyzer or log pipeline. Continuous streaming is outside this adapter. No inbound syslog listener is opened.

## Jira and Teams

In the Atlassian organisation enable [Rovo MCP service account API-key access](https://developer.atlassian.com/cloud/rovo-mcp/guides/configuring-authentication-via-api-token/) if permitted. Scope the account to a dedicated Jira Cloud project and the read and create permissions required by getJiraIssue and createJiraIssue. Confirm MCP policy, tool availability and the project's required fields in a sandbox. Enter the cloud GUID, project key, issue type and service account key under **Jira & Teams**. This implementation uses a Bearer service key and a fixed HTTPS endpoint at mcp.atlassian.com/v2/mcp. A personal Basic token or Data Center URL will not work.

An administrator opens an investigation and clicks **Create Jira issue**. The client validates tool arguments against the advertised schema, sends the case ID and priority plus fixed wording, and stores the returned ticket key. It sends no evidence or model transcript. After a timeout, search Jira by exact Watchtower ID and use **Verify and link**. Pending or ambiguous deliveries block duplicate creation and case eviction. If no ticket exists, create it manually with that case ID and verify it. Agents cannot send MCP writes. Automated ticket creation and general-purpose tool execution are disabled.

For Teams use a channel-specific Workflow with **When a Teams webhook request is received** and an action posting incoming Adaptive Card attachment content to the channel. Have a second owner. The connector supports the Anyone trigger mode. Possession of this URL allows invocation. Where policy requires OAuth, keep the connector disabled. Store the complete signed URL in its dedicated secret field. Only approved Microsoft workflow host suffixes are accepted.

After authorising a real test, enable Teams and run `sudo wt teams-test`. Confirm actual receipt in the intended channel. HTTP acceptance alone does not confirm posting. When disabled, items handled by the delivery worker are recorded as previews and are not resent automatically. Rotate compromised URLs and check for duplicate posts after ambiguous timeouts. Review [Teams webhook workflows](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook).

## Storage configuration

Choose one destination under **Storage**. Start at 48 hours of hot rows and 64 GiB of free space. Set an external lifecycle policy of 180–365 days according to organisational requirements, including versions, soft deletion, immutable storage policies and recovery copies. A separate storage administrator controls expiration. The application cannot enforce the external retention policy.

| Destination | Site preparation |
| --- | --- |
| Azure Blob | Pre-create a private container in the public Azure cloud. Set the account and container names. Supply only the SAS query, optional leading question mark, with sr=c, sp=rc and spr=https. Prefer a short-lived user delegation SAS with narrow network restrictions. Rotate before expiry. No delete, overwrite or list permission is requested. See [SAS permissions](https://learn.microsoft.com/en-us/rest/api/storageservices/create-service-sas) and [Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob). |
| Network mount | Mount the external filesystem at /mnt/watchtower-history before service startup. Use authenticated encrypted transport such as site-managed NFSv4 with Kerberos privacy. No passwords in fstab or mount arguments. Keep mount credentials under OS-level encrypted storage or hardware protection. Verify wtbox can create, flush, rename and read files. Keep the bare mountpoint root-owned and unwritable by wtbox. The mount check detects absence, not the identity or durability of the underlying storage. |
| Unconfigured | For staging only. Keeps pending data until the destination is ready. Low disk space pauses new ingestion. Never leave a commissioned unit in this state. |

Verify storage status on Overview after activation. A small encrypted daily readiness object exercises write and readback after startup, date change or a destination credential change. Then verify a real eligible batch and run the recovery exercise. The portal displays only hot cases. Historical objects require separate retrieval using an authorised reader.

## Tuning and operating roles

Use **Intervals** to set log polls from 60 to 3,600 seconds, Graph events, alerts and incidents from 60 to 3,600 seconds and inventory from 120 to 3,600 seconds and shared workers from 1 to 10. Blank intervals use the approved plan. FortiGate has separate settings from 30 to 900 seconds. Worker changes restart the processing child. Other values apply to subsequent polls or model calls. Allow for outstanding requests during rotation.

Use **Agent instructions** to edit each specialist or the installer. Clear and save to restore the bundled file. The common policy is fixed. Never paste secrets into prompts. Use a test case and check the model budget before introducing longer instructions. The installer uses changes at the next discovery. The access history records who changed a role, without storing prompt text in the log.
