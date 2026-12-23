# ZenWatchtower

**A single-tenant SOC appliance for NVIDIA DGX Spark** · Version 0.3.0 · Supervised pilot

ZenWatchtower collects security telemetry, learns patterns of normal activity and opens cases when rules detect changes worth investigating. One local Qwen model reviews the evidence from several perspectives. Analysts decide what to do next.

The DGX runs the scheduler, PowerShell collectors, detection engine, model and analyst console. **No extra Azure VM is required.** Microsoft APIs execute the remote reads and Log Analytics runs the KQL. Azure still hosts the source data. The appliance stores selected events and case evidence locally and sends encrypted history to an operator-selected destination.

[Architecture](docs/ARCHITECTURE.md) · [Collection](docs/COLLECTION.md) · [AI review](docs/AI-REVIEW.md) · [Deployment](docs/01-SPARK.md) · [Git setup](docs/REPOSITORY.md) · [Instrukcja po polsku](START-PL.md)

![ZenWatchtower management console showing synthetic cases and source health](docs/overview.png)

*Management console with synthetic data. The local walkthrough below provides a smaller read-only case viewer.*

## How one case develops

A user with a known direct grant signs in from a new country and device. Thirty seconds later the same identity activates a privileged role. The engine raises the case from level 3 to 4, keeps both observations and schedules a fresh review. The urgent delivery queue can run even if inference is offline. The analyst can then check travel, device ownership and the approval record before deciding whether the activity is legitimate.

## Try it locally

Use a disposable Linux checkout, Git and Python 3.12. Downloading the locked packages requires access to a package source. The demo uses simulated reviews and needs no GPU, tenant, PowerShell, credentials or external notification target.

```bash
sha256sum --quiet -c SHA256SUMS
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/python -B -m watchtower demo --data ./synthetic-run
.venv/bin/python -B -m watchtower preview --data ./synthetic-run
```

Open [the local viewer](http://127.0.0.1:9184/) on the same machine. Select the level 4 case and compare its evidence with the reviews. Press Ctrl+C to stop the viewer. Use a fresh directory for each demo. The preview has no login and must only handle synthetic data.

| Expected result | Where to inspect it |
| --- | --- |
| 3 cases and 19 simulated reviews | Terminal summary and `synthetic-run/walkthrough.json` |
| Identity and privilege correlation, a WAF spike and an exposure change | Case detail in the viewer |
| Example notification content | `synthetic-run/cards.json` |

## The stack at a glance

| Layer | Implementation | Responsibility |
| --- | --- | --- |
| Host | ARM64 DGX OS, systemd, Docker, NVIDIA GB10 | Service isolation, lifecycle and GPU runtime |
| Inputs | Python 3.12, PowerShell 7.5+, Microsoft REST APIs, FortiGate HTTPS | Scoped reads, paging, bounded polling and source health |
| Decisions | SQLite WAL, Python rules, persistent queues | Baselines, inventory changes, correlation and severity |
| Review | LangChain, Pydantic, vLLM, Qwen4-35B-A3B NVFP4 | Structured case assessments from one local model |
| Analyst access | nginx, Gunicorn, Flask, mTLS, password and TOTP | Administration, investigation and manual actions |
| Monitoring | Prometheus and Grafana | Source freshness, open work, queue and storage health |
| Optional integrations | Teams Workflows, Sentinel MCP, Jira via Rovo MCP | Notifications, approved history reads and ticket creation |
| Persistence | Encrypted host disk, Fernet history, age backups | Active data, external retention and disaster recovery |

## Choose your next step

| Goal | Start here |
| --- | --- |
| Create a new Git remote or cut a clean release | [Repository handoff](docs/REPOSITORY.md) |
| Trace services, network paths or database writes | [System architecture and code map](docs/ARCHITECTURE.md) |
| Choose Graph-only or workspace collection | [Collector flow](docs/COLLECTION.md) and [tenant permissions](docs/02-TENANT.md) |
| Understand a detection or change a prompt | [Rules and retention](docs/03-DESIGN.md) and [review pipeline](docs/AI-REVIEW.md) |
| Install a dedicated appliance | [DGX installation](docs/01-SPARK.md), then [commissioning](docs/02-TENANT.md) |
| Move from 0.2.0 | [Offline migration](docs/04-OPERATIONS.md#moving-from-020) before any installation |
| Investigate gaps, run benchmarks or restore | [Operator runbook](docs/04-OPERATIONS.md) |
| Review exposure and readiness | [Security boundaries](SECURITY.md) and [validation record](docs/05-VALIDATION.md) |
| Make a change | [Contribution and test guide](CONTRIBUTING.md) and [release notes](CHANGELOG.md) |

## Deployment boundary

Use a dedicated encrypted appliance on a private management network. The intended inbound services are SSH on TCP 22 and the shared HTTPS gateway on TCP 443. A named operator unlocks the services after reboot. Use a clean export for installation and keep all tenant material outside Git.

This pilot requires site acceptance. A successful demo does not validate live provider permissions, GPU performance or recovery. Review the [acceptance exercises](docs/04-OPERATIONS.md#commissioning-acceptance-gates) before relying on alerts.
