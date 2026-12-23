# 04 · Operator runbook

## Daily workflow

1. Check collector health, source errors, setup gaps and last successful poll. Compare that with each source's last event. A quiet source and a broken stream can look alike. Check the upstream feed before declaring a quiet period.
2. Start with urgent cases. Open the dashboard link to the authenticated console, locate the ID and compare original observations with the AI reports. Evidence excerpts in the case view are limited to the newest 100. Verify any action against the source system.
3. Treat case levels 2, 3 and 4 as review, urgent and critical triage respectively. They indicate rule priority. Validate PIM approvals, role effectiveness, new access, asset ownership and actual impact. Record disposition in the organisation's ticket system and include the case ID.
4. Close or requeue explicitly from a privileged terminal. Never rely on a missing Teams post as evidence of safety.

```bash
sudo wt status
sudo journalctl -u watchtower --since "30 minutes ago"
sudo /opt/watchtower/bin/check
sudo wt close WT-REPLACE_WITH_CASE_ID
sudo wt requeue WT-REPLACE_WITH_CASE_ID
```

Requeue rebuilds all roles for this case and retries dead delivery entries. It does not resend a previously accepted or previewed notification. Failed inference jobs reach review status after three attempts. A closed case stops new claims. An in-flight job can still complete. Existing urgent messages remain queued.

## Measure the real inference profile

The shipped runtime uses native MTP1 as a baseline. No measured claim of fastest performance applies across all OS images, quantisations and inputs. Compare native MTP0, MTP1 and MTP2 on an idle **staging** appliance. The comparison script refuses to run with an active service or existing model container. It starts and removes its own wt-qwen containers. It never uses customer prompts.

```bash
cd /opt/watchtower
sudo systemctl stop watchtower
sudo bin/model stop
sudo bin/compare
```

The script saves JSON under a unique /var/tmp/wt-comparison directory. It measures valid structured reports per minute and p95 latency at 1, 4, 8 and 10 simultaneous workers, with 30 synthetic calls per point. Candidates with schema or citation failures or p95 above 120 seconds are excluded. This short synthetic test checks format, throughput and lookup restraint. It cannot evaluate detection quality. Repeat on anonymised approved cases, with a human-labelled set and at least three runs before locking a factory profile.

Restart the preferred setting, change workers under Intervals, and run a longer optional raw throughput benchmark. Replace the numeric argument below with your selected profile.

```bash
sudo bin/model start 1
sudo bin/model check
sudo bin/bench /var/tmp/wt-benchmark-run1
sudo systemctl start watchtower
```

Wait for readiness before running the check. Compare aggregate output tokens/s, first-token delay, end-to-end p95, model memory, preemptions, free disk and queue depth. Try reducing workers before increasing memory utilisation. A one-minute collection interval cannot compensate for upstream logging delay. See [vLLM benchmark reference](https://docs.vllm.ai/en/stable/cli/bench/serve/) and [Azure ingestion latency](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-ingestion-time).

## Commissioning acceptance gates

| Exercise | Evidence needed before rollout |
| --- | --- |
| Source coverage | Compare subscription IDs, workspace tables, diagnostic categories, direct assignments and exposure counts with the portal. Investigate every missing table and zero-volume source. |
| Identity and privilege | Replay approved test fixtures against a staging database. Confirm a known device does not alert, a new pair does, and a correlated privileged event raises priority. |
| Model outage | In a planned lab test stop inference and inject synthetic cases. The urgent record must appear before AI completion. Restore the model and requeue affected cases. |
| Queue and notifications | Confirm the correct Teams channel, an initial urgent card, a subsequent ready card and no raw tenant fields. Verify dead messages are visible. |
| Restart | Restart the service during a non-production case. Expect lease recovery after up to 420 seconds. Confirm source cursors and case IDs persist. |
| Dashboard | Check all 19 panels and link to case viewer. Deny external access to 3000, 8000, 9090 and 9184. Verify Prometheus target is up. |
| Latency and accuracy | Measure event time, first fetch, preliminary notification and AI completion. Validate per-source timing, ignored signals and false positives against the SOC's acceptance criteria. |
| Scale | Pilot during peak load, measure disk growth and poll lag. Test a feed with late delivery and a denied feed. Rehearse restore on an isolated unit. |
| Gateway | From approved workstations confirm missing certificates fail, wrong codes and repeated codes fail, a viewer cannot change settings and a sign-out ends both console and Grafana access. Confirm the Grafana role is Viewer and no direct login works. |
| Perimeter | From the local console verify nginx -t with the generated configuration, SSH key verification and touch, nft active rules, network reachability on only 22 and 443 from the allowed subnet and neither from an unapproved network. Recheck after a cold reboot. |
| Credential protection | Enrol test secrets, check the dedicated fields remain blank and review config.db, logs, shell history, swap, dumps, backup and browser policies for accidental disclosure. Confirm bin/lock stops HTTPS and processing. Verify recovery before changing credentials. |
| FortiGate | Compare at least one full busy period with source counts. Simulate an oversized minute and confirm no silent cursor advance. Validate TLS, logging mode, retention and limits. |
| Jira | Use an authorised test project. Check create, delivery ambiguity and verify-and-link. Confirm only a case ID, priority and fixed wording leave the box. |
| External history | Disconnect the test mount or deny storage access. Confirm no unverified eviction. Restore it, verify a real object, rehearse a restore and confirm the free-space pause and recovery. |

## Failure modes

- A source with 401 or 403 needs permission or token audience verification. A 400 may indicate a missing table, unsupported plan or changed schema. Check the specific compiled template against the approved workspace. Run discovery again after configuration changes.
- A 429 indicates throttling. Stop a sustained retry loop, reduce scope or increase intervals in the portal. The pilot has limited retry scheduling and no distributed rate controller.
- For a source stuck at split or a week-old cursor, preserve a backup. Reconcile missed data through the upstream log service. Archive the gap in the ticket system. To restart that source only, stop the service, use the guarded cursor reset below and restart. This deliberately discards automatic replay for the missing interval.
- A model timeout may be a cold launch, missing kernels or heavy contention. Review docker logs wt-qwen and test bin/model check. Review job evidence before requeue.
- Forgotten workflow URL or invalid Teams policy leaves queued or dead notifications. Fix permissions or rotate the URL, restart and requeue dead entries. Delivery has at-least-once semantics. A crash after remote acceptance can produce a duplicate.
- Check disk space independently. Stop a troubled collector before the drive fills. Do not copy a live WAL database with ordinary file copying. Monitor system time as invalid future events stop a batch.

## Backup, restore and release changes

Run a recovery exercise before live use and after each credential change. Historical evidence alone cannot reconstruct the vault. Keep an offline copy of the vault passphrase, TLS passphrase and recovery private key in separately controlled escrow. Loss of the archive key or its only usable vault backup can make previous batches permanently unreadable. Keep a second enrolled administrator. Use a private, unrecorded console.

For a consistent recovery bundle, use a planned interruption. Mount a trusted external recovery target on /mnt/watchtower-history with root write access, even if Azure Blob is the history destination. Use a dedicated recovery location or restricted directory. Generate the age recovery key pair on a separate approved workstation. Only the public age1 recipient goes to the Spark. The backup script streams /etc/watchtower and /var/lib/watchtower through age. It excludes /run, system SSH keys, Docker volumes, operating system, systemd host key, model and history objects. Save release, OS details, Microsoft enrolment metadata, public keys, CA and image provenance separately.

```bash
cd /opt/watchtower
sudo bin/lock
read -r -p "Public age recipient: " RECIPIENT
sudo bin/backup "$RECIPIENT"
sudo bin/unlock
sudo bin/check
```

On an isolated recovery workstation verify the encrypted file by streaming age decryption into tar with listing mode, for example `age -d -i /secure/offline-key recovered.tar.age | tar -tf -`. For actual restore, stage the decrypted tree on encrypted media, inspect its contents and use only the correct tenant. Stop the new services. Preserve any previous database together with all WAL and SHM sidecars. Restore both application directories with correct wtbox ownership and root-owned policy files, then revalidate certificates, firewall, user mappings and host-specific settings. Run SQLite integrity_check on config.db and state.db, confirm the tenant row and active plan checksum and confirm one archived batch decrypts. Keep connectors isolated until queued deliveries, identities and feeds have been reconciled. Use a separate drill network. Avoid two active collectors sharing the same identity.

Use a separate authorised reader to download a .wt object to an encrypted location readable by wtbox. On a private console run `sudo wt read-archive /path/to/batch.wt`. It authenticates and decompresses the object and checks the tenant before displaying JSON. Treat the output as confidential. Do not pipe into ordinary logs. Confirm event or case IDs against an independent reference. The reader does not import historical rows into live detection.

### Moving from 0.2.0

See [the Polish guide](../START-PL.md) for the staged procedure. Take an independently recoverable backup after running bin/lock on the old host. Prepare a clean 0.3.0 installation. Use sudo bin/migrate-020 /path/to/old-data /var/lib/watchtower-import TENANT_GUID against an offline staged data directory with state.db, config.db, master.wrap and any database sidecars. Use the original passphrase. The output must be new. The tool checks both tenant bindings and copies SQLite state and the wrapping key. It discards the old SSH enrolment, sessions and site plan from the new setup. It disables Teams, Jira and FortiGate. Protect the old snapshot. Preserve the existing history store separately.

Before first unlock, with services stopped, retain the previous destination directory securely and install the migrated copy at /var/lib/watchtower with owner wtbox:wtbox, directory 0700 and files 0600. Skip vault init for migrated data. Recreate OS, gateway, certificates, storage mounts and control-plane access. Enrol Microsoft applications, unlock, rebind, check history access, review deliveries and approve the new plan. Turning Teams off records previews without resending them. Review pending jobs and notify operators before activation. Never run two instances against the same tenant during migration. Revoke the old relay access separately after validation. For rollback stop the new services and restore the complete matching environment. This utility targets the unmodified 0.2.0 schema.

## Guarded cursor reset

Only after a gap has been independently reconciled and documented, with a verified backup and the service stopped, use the exact source name from wt status. The next request begins with the standard initial lookback. The command modifies only local state.

```bash
sudo systemctl stop watchtower
read -r -p "Exact feed name for reset: " FEED
sudo -u wtbox python3 - "$FEED" <<'PY'
import sqlite3,sys
with sqlite3.connect("file:/var/lib/watchtower/state.db?mode=rw",uri=True) as db:
    if db.execute("update feeds set cursor=0,ok=0,err='operator-reset' where name=?", (sys.argv[1],)).rowcount!=1:
        raise SystemExit("Unknown source")
    db.execute("insert into audit values(unixepoch(),'cursor-reset',?)",(sys.argv[1],))
PY
sudo systemctl start watchtower
```

## Adding a connector

Start with examples/custom_source.py. Define a typed operation in the local collector service, use a fixed host, projected fields, constrained time ranges, paging and stable IDs. Register the source in the setup compiler and collector. Add a reviewed kind and bounded rule in watchtower/detect.py and update the metrics list, analyst instructions and coverage matrix. Test duplicates, late data, unauthorised scopes, partial results and unexpected field types. Avoid using model output to build an executable expression. Repeat commissioning.
