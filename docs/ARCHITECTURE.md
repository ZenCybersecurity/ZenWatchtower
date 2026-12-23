# System architecture

[Home](../README.md) · [Collection](COLLECTION.md) · [Review pipeline](AI-REVIEW.md) · [Operations](04-OPERATIONS.md)

ZenWatchtower runs one tenant on one dedicated DGX Spark. A second appliance needs its own credentials, keys, case database and source approval. The application has no distributed scheduler or automatic failover. Recovery depends on the operator and a tested backup.

## Runtime paths

The arrows show requests and the movement of evidence. All collection starts at the appliance. Microsoft and firewall endpoints have no inbound connection to the box.

```mermaid
flowchart TD
    subgraph Local["DGX Spark"]
        S["Python scheduler"] -->|typed request| P["Local PowerShell workers"]
        S -->|observations| R["Rules and baselines"]
        F["FortiGate adapter"] -->|minute totals| R
        R --> D[("SQLite state")]
        D --> O["Notification worker"]
        D --> A["Review workers"]
        A <--> Q["Local Qwen via vLLM"]
        A -->|reports| D
        D --> U["Analyst console"]
        D --> H["Archive worker"]
    end
    P <-->|HTTPS| M["Microsoft APIs"]
    P -->|projected results| S
    F <-->|HTTPS| G["FortiGate"]
    O -->|if enabled| T["Teams Workflow"]
    U -->|admin action| J["Jira via Rovo MCP"]
    H -->|encrypted batches| B["Blob or network mount"]
```

The optional Sentinel MCP investigation runs separately from a private operator terminal. [Collection and permissions](COLLECTION.md) explains how it differs from scheduled incident reads.

## Service and process map

| Execution boundary | Entry point | What it owns |
| --- | --- | --- |
| Root, installation | [install](../bin/install), [install-pwsh](../bin/install-pwsh), [perimeter](../bin/perimeter) | Creates local accounts and paths, installs units and enforces the selected management network. Perimeter application is a separate console step. |
| Root, boot | [unlock](../bin/unlock), [lock](../bin/lock), [firewall unit](../secure/watchtower-firewall.service) | Unlocks the vault and TLS key in volatile storage. Checks the firewall before normal startup. |
| Microsoft service, `wtcollect` | [unit](../secure/watchtower-ms.service), [msworker.py](../watchtower/msworker.py) | Opens the systemd credential, validates operations and manages the warm PowerShell pool. Has no need to open the case database. |
| Main service, `wtbox` | [unit](../bin/watchtower.service), [supervise.py](../watchtower/supervise.py), [CLI and runtime](../watchtower/__main__.py) | Supervises plan and run processes. The run process starts polling, archive, FortiGate, delivery and review threads and serves operational metrics. |
| Portal, `wtbox` | [UI unit](../secure/watchtower-ui.service), [admin.py](../watchtower/admin.py), [templates](../watchtower/templates), [static assets](../watchtower/static) | Gunicorn runs Flask. Administrators change settings, inspect discovery and activate a plan. The portal and engine share access to the application vault. |
| HTTPS gateway | [edge unit](../secure/watchtower-edge.service), [nginx.conf](../secure/nginx.conf) | Checks client certificates, proxies the portal and uses its authorisation route for Grafana. |
| Model container | [model launcher](../bin/model) | Runs a single vLLM engine against read-only weights on an internal Docker network. No Microsoft credential mount. |
| Dashboard containers | [dashboard launcher](../bin/dashboard), [provisioning](../grafana/provisioning), [SOC board](../grafana/boards/soc.json) | Prometheus stores time series. Grafana displays a provisioned viewer dashboard with an ephemeral application directory. |

## Boot and activation

1. **Prepare the host.** Follow [installation](01-SPARK.md). The installer copies a runtime subset to `/opt/watchtower`. Keep the working repository on a development machine. Initialise a new vault once, enrol administrators and configure TLS, access controls and source identities.
2. **Unlock after reboot.** From the private console run `sudo /opt/watchtower/bin/unlock`. This starts the Microsoft service, supervisor, portal and gateway. The model and dashboards have separate Docker lifecycles.
3. **Approve a source plan.** Bind the enrolled tenant profile. [setup.py](../watchtower/setup.py) compiles probes into a candidate. The supervisor watches `plan.request` and reports progress in `plan.status`. Compare the proposed scope, missing feeds and timings against source records. Configure history before activation.
4. **Run.** Activation writes the reviewed plan to `active.json`. The runtime validates its digest, tenant, binding and permitted sources. A changed scope requires a new plan. A process restart recovers cursors and outstanding jobs from disk.
5. **Lock for maintenance.** The lock script stops the application services and removes transient key files. Docker containers, mounted storage and SSH can remain active. Use the site shutdown procedure if the whole host must go offline.

## Listeners and trust boundaries

| Address or path | Purpose | Intended caller |
| --- | --- | --- |
| TCP 22 | [SSH policy](../secure/sshd.conf), hardware-key administration | Approved operator from the management network |
| TCP 443 | TLS gateway, portal and `/grafana/` | Management client with a trusted certificate and authenticated session |
| `/run/watchtower-ui/admin.sock` | Portal HTTP upstream | nginx |
| `/run/watchtower-ms/direct.sock` | Framed requests to the local collector | Authorised application processes |
| `127.0.0.1:8000` | Token counts and model requests | Local inference clients |
| `127.0.0.1:9184/metrics` | [Metrics exporter](../watchtower/web.py) | [Prometheus scraper](../grafana/prometheus.yml) every 15 seconds |
| `127.0.0.1:9090` | Prometheus | Grafana |
| `127.0.0.1:3000` | Grafana with trusted proxy headers | nginx |

The synthetic viewer reuses port 9184. Run it on a separate development machine. Test fixtures also use loopback port 18080. Protect local shell access because multiple internal services trust the host. Verify actual listeners and [firewall rules](../secure/filter.nft) after each deployment.

## State and recovery

[core.py](../watchtower/core.py) creates the active SQLite schema and checks the tenant on open. The table names below can be used to trace a case in an authorised, isolated copy.

| Store | Contents and lifetime |
| --- | --- |
| `/var/lib/watchtower/state.db` | `feeds` holds cursors and freshness. `events`, `baseline`, `inventory`, `snapshots` and `asset_history` drive detection. `cases` and `evidence` anchor `jobs`, `outbox` and `tickets`. `meta` and `audit` record operational state. |
| `/var/lib/watchtower/config.db` | [vault.py](../watchtower/vault.py) manages encrypted settings, account state and access records. Protect the vault wrapper and the whole volume. |
| `/etc/watchtower` | Host configuration, trust material, encrypted TLS key, Microsoft credential and resolved dashboard image digests. |
| `/srv/watchtower-model` | Staged model weights, checksums and provenance. Reproduce from an approved revision. |
| Docker volume `wt-timeseries` | Operational metrics, capped at 48 hours or approximately 2 GB. |
| Blob or `/mnt/watchtower-history` | [archive.py](../watchtower/archive.py) compresses and encrypts eligible records, reads them back and rechecks the local selection before eviction. |

The default hot age is 48 hours. Open cases and unresolved deliveries may stay longer. A low-space threshold pauses new collection. The site controls historical retention and should test both retrieval and the separate [encrypted backup](../bin/backup). See [retention rules](03-DESIGN.md#storage-lifecycle) and [restore procedure](04-OPERATIONS.md#backup-restore-and-release-changes).

## What to check when the dashboard looks quiet

| Signal | First question | Next check |
| --- | --- | --- |
| `wt_ms_available` is zero | Can the service read its profile? | Check the Microsoft unit, socket and `sudo /opt/watchtower/bin/check-ms`. |
| `wt_last_poll` advances while `wt_latest_event` stalls | Is the upstream source quiet or delayed? | Compare the same UTC window in the provider and check diagnostic routing. |
| `wt_feed_error` or `wt_gaps` is nonzero | Did a poll fail or did discovery find a coverage gap? | Inspect individual feed errors and the approved plan separately. |
| `wt_queued` grows or `wt_review` rises | Is inference completing validated reports? | Check model health, context and failed reviews. Urgent delivery has its own queue. |
| `wt_delivery_errors` or `wt_jira_pending` rises | Did a remote action succeed without acknowledgement? | Reconcile at the destination before retrying. |
| `wt_archive_problem` is one | Is the readiness check recent and healthy? | Check storage access, readback and free space before resuming ingestion. |
