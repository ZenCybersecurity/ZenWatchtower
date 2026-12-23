# 03 · Processing and session lifecycle

## Two operating phases

```mermaid
flowchart TD
    A["Enrolled application profile"] --> B["Probe selected Microsoft sources"]
    B --> C["Compile candidate plan"]
    C --> D["Operator review and activation"]
    D --> E["Scheduled PowerShell reads"]
    D --> F["Optional FortiGate reads"]
    E --> G["Local baselines and rules"]
    F --> G
    G --> H["Durable cases and evidence"]
    H --> I["Urgent notification"]
    H --> J["Specialist reviews"]
    J --> K["Correlation and direct grants"]
    K --> L["Investigation and recommendations"]
    L --> M["Supervisor review"]
    M --> N["Review notification"]
    I --> O["Delivery or preview"]
    N --> O
```

The Spark keeps active state and external storage holds encrypted history. The local wtcollect service uses up to four persistent PowerShell processes. Every 10 seconds the scheduler checks which feeds are due. Four collection threads operate independently of inference. Authentication, role changes, WAF aggregates and application access have separate cursors. The first log fetch covers about 50 minutes. Later polls overlap by 20 minutes. Each successful window advances its cursor in the same SQLite transaction as the resulting observations, cases and jobs. Late arrivals beyond the overlap can be missed. Source latency and poll success are different metrics.

The on-device service accepts only typed operations. Azure Resource Graph follows skip tokens, Graph follows same-origin next links and the Logs API splits windows over 5,000 results down to a minute. An oversized minute, response over 16 MB, partial response or permission error fails that poll. A long outage beyond seven days needs operator reconciliation. The local scheduler retries failed feeds on a later pass. Throttling and heavy volumes warrant a streaming adapter or adjusted cadence before rollout.

## Baselines and detection rules

| Observation | Initial rule |
| --- | --- |
| Authentication | 8 failures for one actor and type within five minutes opens a level 2 case. 25 or 100 failures trigger level 3. A success after at least 8 failures triggers level 3. |
| Users | After 10 successes of that sign-in type in the rolling calendar history, check unseen country and device. An unfamiliar pair or a change on an identity with a known direct grant scores 3. A single unfamiliar value otherwise scores 2. |
| Workload identities | Compare new target resource IDs to the same identity's prior successes. Technical user accounts are evaluated by the user path. |
| WAF, FortiGate, HTTP and Graph | Count blocked records or errors per observed minute. At 100 issue level 3. With at least 20 baseline samples issue level 2 at five times the median and at least 15. Counts do not prove compromise. |
| Privilege | Selected PIM and role operations require verification. Selected role assignment, diagnostic deletion and public network operations issue level 3 even when the outcome still requires investigation. |
| Inventory | Initial configuration seeds inventory. Public-candidate changes and direct-grant changes open level 2 cases. Snapshots default to every five minutes. A loss exceeding half of a prior inventory of more than ten entries pauses that update for operator review. |

Entity profiles read today plus the previous 30 UTC day buckets. Reviewed anomalous events do not automatically enter the trusted profile. Sparse accounts require a longer warm-up. The initial ten successes may themselves be abnormal. Check them against historical records and periodically retune. The WAF detector counts blocked records, which may include several records for one request. It can miss successful low-volume abuse. This is a starting rule set with limited coverage.

Open cases correlate by actor, falling back to target, within 15 minutes, limited to roughly one hour per case. A second specialist domain increases the highest level by one, up to 4. A new qualifying observation increments the revision and invalidates outstanding older conclusions. Repeated signals may delay final AI review during a sustained burst. Urgent outbox entries are committed immediately at levels 3 and 4. These use static text and the triggering level. A review-ready entry follows the final stage. Defender evidence never initiates a case. New or active high and medium Sentinel incidents open cases. The Sentinel specialist reviews the upstream identifier and status.

## Blast radius

The scope calculation takes up to 50 direct assignments and compares Azure scopes to up to 10,000 tracked resource IDs on path boundaries. It records counts, capped samples and truncation flags at detection. It does not expand group membership, inherited management-group roles, PIM eligibility, deny assignments, conditions, custom action lists, data-plane ACLs or application consents. A matched scope is only a potential association. A zero count may indicate missing inventory. Verify access with the authoritative platform before taking action. Role snapshots are collected independently, so a new alert may precede the matching assignment snapshot. The model can ask for current direct roles on its next review.

Azure exposure candidates use selected public IP, publicNetworkAccess, Front Door and endpoint properties. Default settings, network routes, listeners and firewalls can alter actual reachability. Current inventory and configuration deltas are available in SQLite. An initial configuration generates no incident by itself.

## LangChain and memory

- The installer has its own instructions and a restricted schema. It exits after planning. No runtime worker can alter the plan.
- Six specialists cover exposure, web, identity, workload, Sentinel and privilege. Only the relevant specialists run on each case. Correlation and blast run next in parallel, followed by investigator, advisory and supervisor. Every prompt uses agents/common.md and its role file.
- Each job reconstructs context from an immutable evidence excerpt, scope snapshot and bounded earlier reports. There is no permanent chat. The durable key is case ID, role and case revision. SQLite leases last 420 seconds. After a crash a different worker can reclaim a job. Three failed attempts send a job to human review, allowing subsequent roles to see the failure.
- The LangChain prompt, local ChatOpenAI adapter and Pydantic parser request structured JSON. The service calls /tokenize before inference, keeps 2,048 output and 512 safety tokens inside a configurable budget of 4,096 to 32,768 tokens, default 16,384, and drops older excerpts on overflow. At least one evidence item remains. An oversized irreducible input fails closed. Context can be rebuilt after a restart without a KV-cache hit.
- Each role can request one bounded local lookup for recent activity, related cases or current direct grants. Every completed report must reference a supplied evidence ID. This is a provenance check. A human must still verify the interpretation.
- Queue priority is descending case severity. Running inference is never preempted by this application. Configure 1–10 workers. Urgent delivery uses its own worker, independent of model health. Actions that change tenant resources are outside the tool surface.

## Credential handling and trust

| Material | At rest | While active |
| --- | --- | --- |
| Connector credentials, signed Teams URL, Azure container SAS, TOTP seeds, archive key, settings and role overrides | Each value encrypted and authenticated with Fernet in config.db, including its record name | Decrypted on use by the appliance services. |
| Vault master | A random key is wrapped under an Argon2id-derived key in master.wrap, with a unique random salt, 128 MiB memory, three passes and two lanes | Raw key in /run/wt-unlock/master, owner wtbox, mode 0600. Manual passphrase unlock at boot. |
| Portal passwords | Salted Argon2id hashes | Verified during sign-in. Account names, roles and failed-attempt metadata are readable by the service. |
| Session cookies | Only the digest of the random session ID is saved on the Spark | Secure, HttpOnly, SameSite Strict cookie bound to the TLS client certificate. New login invalidates older sessions. |
| HTTPS private key | Passphrase-protected PKCS#8 under /etc/watchtower | Decrypted in root-only tmpfs under /run/watchtower-edge. |
| Microsoft tokens | No persistent application token cache. Host-bound encrypted systemd credential for application secrets and PFX data. | Local wtcollect workers cache bearer tokens in memory. The separate optional MCP command takes a delegated token on a private terminal. |
| Case data, audit, plans and OS host keys | Require encrypted host volumes. The telemetry SQLite files have no separate application encryption. | Treat access by root and wtbox as privileged. |
| Historical batches | Gzip-compressed JSON inside authenticated Fernet objects, encrypted before transfer | An authorised operator can decode a retrieved object using the unlocked vault. Object names reveal the tenant GUID, category, partition date and a content hash. |

This protects against offline theft within those boundaries. A compromised running service or root account can use unlocked secrets. The portal and worker share a service identity and vault. Separate service keys, HSM-based unlocking, external immutable audit and isolated service identities are possible future improvements. Never store portal, Jira, Teams, device or archive keys in environment variables or command history. Write-only fields show only presence. Leaving one blank retains the saved value. Use the forget control to remove it and disable the connector in the same change. Changing the FortiGate endpoint, Jira cloud or Blob destination requires replacement credentials. Revoke at the provider as well. Backups and past snapshots can retain old encrypted values.

The gateway requires client TLS and password plus a six-digit TOTP. Successful one-time codes cannot be reused. Six failures per account or device within ten minutes block further attempts until they age out. All portal writes require the exact HTTPS origin and a session-bound request token. Admin changes require a login within the past ten minutes. Sessions expire after 15 minutes idle or eight hours absolute. Automatic dashboard refresh counts as activity. Sign out explicitly on shared terminals.

## Storage lifecycle

| Data | Appliance policy |
| --- | --- |
| Projected events, snapshots, asset deltas and operational audit | Offload after the configured 2–168 hours. Default 48 hours. |
| Closed cases with reviews, evidence, outbox records and Jira links | Eligible after hot age from last update once delivery and active leases are resolved. |
| Open cases, unresolved deliveries, inventory, cursors and queue | Stay locally for operations. Review stalled items to avoid unbounded growth. |
| Baseline features | Keep current UTC day and previous 90 daily buckets. Detection may use shorter windows. |
| Console access metadata | Last 100 entries displayed. Older than 30 days removed on the next access log write. |
| Prometheus | 48 hours or approximately 2 GB of time series. Independent of event history. |

One SQLite WAL database holds active data. The separate configuration DB contains sealed values and access metadata. Only derived baselines expire from the event engine by age alone. Archival uses a deterministic object path, authenticated readback, comparison to the exact compressed payload, then a short database transaction that checks the selected data again. A crash or concurrent update can leave duplicate historical records. Deduplicate using stable event IDs or case and revision. An archive is a sequence of evidence batches, not a transactional recovery backup or a search service. Reconcile remote retention and object integrity separately.

The storage floor pauses new polls, including FortiGate. It is not a hard quota. Jobs, logs, containers and in-flight requests can still write. SQLite normally reuses vacated pages instead of immediately shrinking its file. Keep model staging separate where possible and monitor free disk, archive readiness and queue age independently. Set the floor above peak uncommitted writes and recovery headroom. Estimate hot capacity from measured peak daily growth times cache days, plus backlog during the expected outage, active data, free space for WAL and the reserve. A 2 TB drive does not determine the safe event rate. The default cache is a starting point for measurement.
