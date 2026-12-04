# Capacity monitoring: operator activation handoff

**Status: local work only; not operational.** No production mapping, reserves,
alert receipt, independent dead-man or production health has been verified by this
handoff. Keep scheduler templates disabled and the notification sink injectable.
Missing production configuration and verified delivery gate **activation**, not
local implementation or synthetic testing. UNKNOWN, stale, corrupt, inaccessible or
unverifiable evidence must never become a healthy result. This document authorizes no
production access, alert, deployment, cleanup, retention or unpause.

Based on the investigation and safety checklist in Kanban `t_ef70dd0d` and the
local [status](capacity-monitoring-status.md) and
[continuation](capacity-monitoring-continuation.md) documents. They describe
point-in-time development evidence, not current production state. Final integration
must reconcile implementation-specific details and avoid treating examples as proof.

## Required production configuration — operator to complete

For each item record the source, identity, measurement time, owner and evidence
reference; record UNKNOWN rather than guessing. Do not put credentials or captured
payloads in evidence. Confirm host path, actual filesystem/mount and device, container
and bind-mount translation and shared failure domains for **each** of PostgreSQL data,
WAL, container images/writable layers/logs, JSONL fallback, local backup staging,
monitor state and any other capture storage. Same device identity alone does not prove
bind-mount identity. Map off-host backup destinations separately. Configure sampling
for each unique backing filesystem with usable bytes for the relevant service and
available inodes; explicitly report unsupported inode metrics as UNKNOWN.

For every filesystem, operator records measured peak byte and inode growth and the
measurement window, current usable capacity, response time and explicit critical
byte/inode reserves and warning horizon. Budget for response-period growth, WAL and
checkpoints, OS/log activity, backup work and intended deployment image download,
unpack, cutover and rollback; avoid double counting while accounting for all shared
consumers. Validate reserves against measured peak workload and operational budgets;
no numerical production reserve or sample interval is established here. Define
sampling interval, maximum sample and signal age, collection timeout, missed-sample
threshold, trend window, alert severity, retry/reminder bounds, recovery hysteresis and
operator response SLA. Unknown measurements block a safe headroom claim and
write-heavy operations; they must not suppress alerts.

Configure explicit, timestamped, read-only sources for capture pause state, insertion
failures, queue/backpressure, recent persisted-capture readback, backup outcome and
verified restore/coverage age. Define source identity, freshness, expected cadence,
permissions and an independent method to validate each source. A quiet traffic period
must not be mistaken for either proven persistence or failure without an agreed
canary or suitable evidence. Include JSONL fallback separately: a PostgreSQL dump
does not cover it. Bind backup evidence to the specific source and artifact, checksum,
snapshot time and isolated restore result; counts and log messages alone do not
establish exact-row coverage or authorize deletion.

Process alive, listening ports, recent samples and `Data saved` logs are not proof of
committed capture: an insert may fail or fall back even when that log appears. Backup
command success, an archive header, listing or checksum alone is not proof of a
complete restorable backup or coverage of a particular capture. Distinguish capacity,
capture persistence and backup/restore coverage in alerts and status; UNKNOWN must
remain visible for each independently unverified signal.

## Delivery and independence acceptance checks — not executed

The only authorized user-facing notification owner is **DEFAULT**, through its
existing Telegram route. Specialists must not copy credentials or send directly. The
route has **not** been verified as an independent always-on dead-man; PC sleep and
quota failure can prevent it from running or delivering. No alternative channel,
credentials, spending or change to that authority is approved here.

Before activation, the operator and DEFAULT must agree on a non-production test plan,
correlation IDs, expected maximum detection/delivery times and sanitized evidence.
With separate authorization, DEFAULT operates any real notification test; other
workers use synthetic sinks only. Record scenario, UTC start/end, configuration
identity, expected vs observed state, sanitized sender acceptance, recipient-confirmed
receipt and timestamps, failure/escalation result and recovery evidence. Adapter
acceptance, local JSON, logs and scheduler success do not constitute receipt.

1. In a non-production Linux/systemd environment, render and inspect escaped units;
   execute the configured timer and service, boot/restart and overlapping-run cases.
   Confirm bounded collector and adapter execution, correct mounts and permissions,
   nonzero failures and disabled-by-default packaging. Synthetic scheduled invocation
   on another OS is not proof of real systemd execution.
2. Inject a synthetic reserve breach, warning trend, missing/stale/corrupt evidence,
   paused capture, failed insert/fallback and failed backup/restore evidence. Verify
   the intended distinct states, immediate critical/UNKNOWN handling and that no
   false healthy or automatic destructive action occurs.
3. Under DEFAULT's separately authorized test, follow a unique synthetic alert from
   collector through scheduler, state/dedup, retry and DEFAULT's existing route to
   confirmed recipient receipt within the agreed SLA. Exercise repeated identical
   alerts, changed severity, reminders, delivery failure, bounded retries and recovery;
   verify an accepted-but-unreceived message is not recorded as end-to-end success.
   Account for possible duplicate receipt after a crash between acceptance and state
   persistence; do not claim exactly-once delivery.
4. Map failure domains for monitored host, collector, scheduler, state store, network,
   DEFAULT runtime/PC, quota/provider, transport and recipient. Test the proposed
   independent dead-man by withholding heartbeats and separately simulating monitored
   host/scheduler outage, state/disk-full, network/route failure, DEFAULT PC sleep and
   quota exhaustion. Show a separately running observer detects silence within the
   agreed deadline and that an authorized escalation is actually received despite
   the failed component. Restore each component and verify recovery and receipt.
   If escalation shares the failed runtime, quota or route, it is not independent for
   that failure; mark the case FAIL/UNKNOWN, not a pass. Do not invent a fallback.
5. Record who reviews evidence and grants activation, the approved configuration
   identity and rollback/disable procedure. Any failed, untested or unavailable case
   leaves activation blocked; successful synthetic tests alone do not establish live
   monitoring. Continue only under separate operational authorization.

## Unresolved operator decisions

- Actual storage/source mappings, evidence owners and independent validation method;
  measured byte/inode budgets, thresholds, sampling/freshness and response SLAs.
- Capture persistence and fallback evidence semantics, expected traffic/canary and
  backup artifact/restore coverage source and acceptable age.
- How to provide and verify an always-on independent dead-man and escalation within
  existing authorization, particularly during PC sleep, quota and Telegram outages.
  No additional channel is authorized by this document.
- Approved test environment, delivery/receipt evidence, recovery/hysteresis policy,
  responsible approver and activation/rollback procedure. Retention authorization
  and verified exact-row backup coverage remain separate decisions.
