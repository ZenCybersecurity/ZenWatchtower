# From evidence to an analyst decision

[Home](../README.md) · [Rule thresholds](03-DESIGN.md#baselines-and-detection-rules) · [Source coverage](COLLECTION.md) · [Benchmark procedure](04-OPERATIONS.md#measure-the-real-inference-profile)

## Where decisions happen

[detect.py](../watchtower/detect.py) applies rules before any model call. It deduplicates observations, evaluates baselines, groups qualifying events by actor or target and records evidence. An open case can absorb related activity within 15 minutes, subject to a roughly one-hour case span. A new specialist domain can raise priority by one, capped at level 4.

| Level | Operator meaning | Immediate effect |
| --- | --- | --- |
| 2 | Review | Queue the relevant reviews. |
| 3 | Urgent | Queue an urgent notification when priority increases to this level. |
| 4 | Critical triage | Queue a further urgent notification on escalation. Verify impact in source systems. |

The outbox and the model workers run independently. A later supervisor result or review failure can produce a separate review-ready notification. A model cannot lower severity, change tenant permissions, approve its own external query or close a case.

## Roles and scheduling

The [installer](../agents/installer.md) runs during discovery. It sees an aggregate catalogue and proposes fast tables and coverage notes. [The planner](../watchtower/setup.py) compiles the actual sources and has a deterministic fallback. An operator approves activation. The installer does not join the runtime review chain.

The eleven runtime roles share one model and the [common policy](../agents/common.md). Only the relevant specialists join a case. Workers may run roles at the same stage concurrently. A later stage waits until earlier jobs finish or enter human review.

| Stage | Prompt | Input or question |
| --- | --- | --- |
| 0 | [Identity](../agents/identity.md) | Interactive and background sign-ins. Could travel, VPN use or a device change explain them? |
| 0 | [Workload](../agents/workload.md) | Service principals, managed identities and Graph API activity. Has a target or deployment changed? |
| 0 | [Privilege](../agents/privilege.md) | PIM, control operations, directory roles and Azure RBAC. Which action was requested, granted or used? |
| 0 | [Web](../agents/web.md) | WAF, HTTP and FortiGate aggregates. Is there evidence of impact beyond blocked records? |
| 0 | [Exposure](../agents/exposure.md) | Inventory changes. Which configuration suggests exposure and what still needs verification? |
| 0 | [Sentinel](../agents/sentinel.md) | Upstream incident ID, revision and priority. Is this a change to an existing incident? |
| 1 | [Correlation](../agents/correlation.md) | Connect events by time and entity, including competing explanations. |
| 1 | [Blast radius](../agents/blast.md) | Compare observed activity with direct grants. Record unknown effective permissions. |
| 2 | [Investigator](../agents/investigator.md) | Weigh evidence, propose a discriminating check and flag missing coverage. |
| 3 | [Advisory](../agents/advisory.md) | Recommend a prioritised human action with ownership and safety considerations. |
| 4 | [Supervisor](../agents/supervisor.md) | Summarise contradictions, failed jobs, remaining uncertainty and the next decision. |

## State, memory and reliability

[agents.py](../watchtower/agents.py) stores a job per case and role with a revision and attempt count. New evidence replaces the scheduled review for the old revision. A late worker can only write its result if the revision, attempt and working state still match.

1. A worker claims an eligible job in a SQLite transaction. Higher severity wins. A 420-second lease allows another worker to recover abandoned work.
2. The worker reconstructs a bounded payload from case scope, up to six evidence excerpts and earlier reports. There is no persistent chat session. The role may request one local lookup for recent activity, related cases or direct roles.
3. LangChain formats the prompt and requests a Pydantic report. The output includes an assessment, confidence, next action, evidence IDs and an optional request. The application rejects missing or unsupported evidence citations. A valid citation still requires human interpretation.
4. Only the investigator may recommend a delegated Sentinel history lookup when available. That recommendation returns to the operator. [Approval and readback](COLLECTION.md#operator-controlled-actions-and-outbound-data) happen separately.
5. The third failed attempt moves a job to human review. Downstream roles can continue with the failure visible. Check the original evidence before requeueing. Requeue can also retry failed deliveries.

## Model and token budget

The [launcher](../bin/model) uses a digest-pinned vLLM image and a site-approved revision of `atakans/Qwen4-35B-A3B-NVFP4`. It enables FP8 KV caching, prefix caching and chunked prefill. Review downloaded model code before loading because the launcher enables `--trust-remote-code`. Weights and images are separate from this repository.

The LangChain `ChatOpenAI` client speaks the local server's compatible protocol. The application allows loopback port 8000 for inference and 18080 for tests. The default 16,384-token budget reserves 2,048 tokens for output and 512 for safety, leaving up to 13,824 counted input tokens. The operator can set 4,096–32,768 tokens. The worker checks `/tokenize`, trims context on overflow and fails the job if the minimum evidence cannot fit.

Use [compare](../bin/compare), [bench](../bin/bench) and [benchmark.py](../watchtower/benchmark.py) on a staging appliance to measure latency and throughput at the intended concurrency. One to ten review workers share the same engine. Increasing workers does not guarantee faster review.

## Reproduce the case in the README

The [synthetic walkthrough](../watchtower/__main__.py) seeds a direct grant and twelve successful sign-ins from Poland on device `d1`. A successful sign-in from New Zealand on `d2` opens the urgent case. PIM activity 30 seconds later adds the privilege specialist and raises priority. A Defender record provides additional context.

The identity case runs two specialists and five follow-up roles. A separate WAF spike and an asset change each run one specialist and five follow-up roles. That gives **7 + 6 + 6 = 19** completed simulated reviews. Compare the three records in `walkthrough.json` with the cards in `cards.json`. This checks orchestration without evaluating real model quality.
