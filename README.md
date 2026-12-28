# ZenWatchtower

**An open-source early warning system for cyberattacks, designed to run on NVIDIA DGX Spark.**

> [!WARNING]
> **Pre-alpha · v0.3.0 · For testing and development only.** The project has been exercised with synthetic data. End-to-end operation on DGX Spark and detection performance in a live enterprise environment remain unverified. Use an isolated lab and keep your existing security controls in place.

ZenWatchtower helps security teams spot the early signs of a fast-moving attack. It collects selected events from identity, cloud and network systems, learns what normal activity looks like and groups suspicious changes into cases. An analyst can see what changed, which account or resource is involved and what to check next.

The project is designed to work alongside your SIEM, EDR and existing SOC workflows. You can try the demo on a Linux workstation, test the full stack on a DGX Spark or **build your own collectors, detection modules and plugins**.

[Run the demo](#try-it-without-a-dgx-spark) · [Build a module](#build-your-own-modules-and-plugins) · [Contribute](#help-test-and-develop-zenwatchtower) · [Architecture](docs/ARCHITECTURE.md) · [Instrukcja po polsku](START-PL.md)

## What would trigger a warning?

Imagine an account with a privileged role assignment. Its recent sign-ins have all come from the same device in Poland. Then two events arrive.

| Time in the demo | What ZenWatchtower sees | How it responds |
| --- | --- | --- |
| First event | A successful sign-in from a new device in New Zealand | Opens a level 3 case and queues an urgent alert. |
| 30 seconds later | The same account activates a privileged role through Microsoft Entra PIM | Links the activation to the sign-in, raises the case to level 4 and queues an escalation. |

The analyst now has a specific question to investigate. Did the account owner approve the activation, and can they explain the device and location? Travel, a VPN or an authorised change could account for the observations. The case retains the evidence for that decision.

**Urgent warnings do not wait for AI.** Rules assign severity and queue alerts as events are processed. A local language model reviews the evidence separately. The analyst decides whether to respond. ZenWatchtower does not automatically disable accounts or change tenant permissions.

![ZenWatchtower console showing synthetic cases and source health](docs/overview.png)

*Management console with synthetic data. The local demo below uses a simpler read-only viewer.*

## How early can it warn you?

Microsoft event feeds are normally polled every **60–120 seconds**. Inventory snapshots default to every **5 minutes**. FortiGate defaults to **60 seconds** and can be configured down to **30 seconds**.

These intervals describe how often the appliance checks for data. The 30 seconds in the example describe the time between two events. Actual alert latency also depends on when the provider makes logs available, polling windows, throttling and notification delivery. **There is no verified end-to-end response time yet.**

## How it works

1. **Collect on the DGX.** A Python scheduler asks local PowerShell workers to read Microsoft APIs using scoped application credentials. Log Analytics executes the KQL. A separate Python collector reads FortiGate over HTTPS. No additional Azure VM is required.
2. **Learn normal activity.** The engine builds local profiles of successful sign-ins, devices, countries and workload targets. It also tracks direct role assignments, resource configuration and traffic volumes.
3. **Detect and correlate.** Rules compare new observations with recent history and fixed thresholds. Related signals can raise the priority of an existing case. SQLite stores the evidence, collection progress and pending jobs.
4. **Review locally.** One Qwen model served by vLLM supports specialist agents for identity, workloads, privileges, web traffic, exposure and Sentinel. Follow-up agents assess correlations, potential impact and next steps. Inference runs on the appliance.
5. **Notify and investigate.** Analysts inspect cases in the web console and monitor coverage in Grafana. Optional Teams notifications link alerts to the SOC workflow. An administrator can create a Jira issue from a case.

### What the current adapters cover

| Source | Signals available to the analyst |
| --- | --- |
| Microsoft Graph and Entra ID | Interactive sign-ins, role-management audits and direct directory role assignments |
| Azure Monitor and Log Analytics | Background user sign-ins, service principals, managed identities, Azure activity, Application Gateway WAF and HTTP traffic, and Graph activity |
| Azure Resource Graph and Azure RBAC | Resource changes that may expose a service publicly, plus changes to direct access grants |
| Microsoft Sentinel | Scheduled incident updates through REST and an optional operator-approved sign-in history lookup through MCP |
| Microsoft Defender | Alert context for investigations. Defender alerts alone do not open cases. |
| FortiGate | Per-minute traffic summaries, denied records, distinct source counts and leading policy IDs for a configured VDOM |

You can start with the [Graph-only example](azure/graph-only.example.json) and expand coverage as other sources become available. Visibility depends on permissions, licences, enabled diagnostics and log retention. Check [source coverage and limitations](docs/COLLECTION.md) before interpreting a quiet dashboard.

## Try it without a DGX Spark

The demo uses synthetic events and simulated AI reviews. You need Linux, Git and Python 3.12. You can run it without a GPU, PowerShell, cloud credentials or a live tenant. Package installation requires access to a package source.

From a fresh checkout, run the following commands.

```bash
sha256sum --quiet -c SHA256SUMS
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/python -B -m watchtower demo --data ./synthetic-run
.venv/bin/python -B -m watchtower preview --data ./synthetic-run
```

Open [the local case viewer](http://127.0.0.1:9184/) and select the level 4 case. Look for the sign-in and role activation described above. The other cases show a WAF spike and a change in possible public exposure.

Expect **3 cases and 19 simulated reviews**. Inspect `synthetic-run/walkthrough.json` for evidence and reviews, and `synthetic-run/cards.json` for sample notification cards. Stop the viewer with Ctrl+C. Use a fresh data directory for each run. The viewer has no authentication and is intended only for synthetic data.

## Build your own modules and plugins

Have an identity provider, firewall or cloud service that ZenWatchtower does not cover? You can add a collector script, map its records into the event model and reuse the case, review and notification pipeline.

**Extensions in this pre-alpha are source-code integrations.** You implement and register them in a fork. There is no automatic plugin discovery or stable plugin API yet.

| What you want to build | Where to start |
| --- | --- |
| A collector for AWS CloudTrail, Google Cloud Audit Logs or an internal application | [Example Python adapter](examples/custom_source.py) and [connector checklist](docs/04-OPERATIONS.md#adding-a-connector) |
| A rule for unusual access, privilege changes or traffic patterns | [Detection engine](watchtower/detect.py) and [baseline rules](docs/03-DESIGN.md#baselines-and-detection-rules) |
| A specialist agent or a new type of investigation | [Role instructions](agents/), [review pipeline](docs/AI-REVIEW.md) and [worker implementation](watchtower/agents.py) |
| A notification destination or dashboard panel | [Notification worker](watchtower/notify.py), [metrics exporter](watchtower/web.py) and [Grafana dashboard](grafana/boards/soc.json) |

### Example extension · AWS CloudTrail

A useful first module would flag a console sign-in followed by an unexpected role assumption. AWS and Google Cloud collectors are **ideas for contributors** in this release.

1. Implement a read-only, time-bounded collector using the [adapter example](examples/custom_source.py). Preserve stable event IDs, UTC timestamps and enough identity information to link the two actions.
2. Register the source in [discovery](watchtower/setup.py) and [collection](watchtower/collect.py). Handle pagination and partial responses before advancing the cursor.
3. Map each event to an appropriate kind in [the detection engine](watchtower/detect.py). Add a correlation rule and decide which evidence an analyst needs.
4. Add synthetic tests for an expected role change, an unusual change, duplicate events and a missing page. Document the required permissions and gaps in coverage.

## Help test and develop ZenWatchtower

Contributions are welcome. A reproducible test result is as useful at this stage as a new feature.

- **SOC analysts** — Try the synthetic cases. Identify false positives, missed signals or evidence you would need before escalating.
- **DGX Spark owners** — Test installation, reboot recovery and local inference in a lab. Measure the time from a known event to a delivered alert and report source ingestion delay separately.
- **Developers** — Add a connector, detection module, test fixture or dashboard panel. Include a small synthetic example and describe the permissions your change requires.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and test workflow. Submit a pull request or [open an issue](https://github.com/ZenCybersecurity/ZenWatchtower/issues) with your environment, reproduction steps and expected result. Keep tenant data, credentials and real incident logs out of public reports. For security concerns, follow [SECURITY.md](SECURITY.md).

## Documentation

| Goal | Guide |
| --- | --- |
| Understand the services, network boundaries and storage | [Architecture](docs/ARCHITECTURE.md) |
| Prepare a dedicated DGX Spark lab | [Host installation](docs/01-SPARK.md) and [tenant commissioning](docs/02-TENANT.md) |
| Inspect detection thresholds, model context and retention | [Processing and data lifecycle](docs/03-DESIGN.md) and [AI review](docs/AI-REVIEW.md) |
| Benchmark, back up, migrate or restore | [Operator runbook](docs/04-OPERATIONS.md) |
| Check what has been tested and what remains open | [Validation record](docs/05-VALIDATION.md) and [release notes](CHANGELOG.md) |
| Verify a checkout or export a clean release | [Repository workflow](docs/REPOSITORY.md) |

## License

ZenWatchtower is released under the [Apache License 2.0](LICENSE).
