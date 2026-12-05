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

## Integrated local entrypoint and retention boundary

The rendered `ExecStart` now runs `python -m scripts.capacity_service`, whose
explicit synthetic mode invokes the shared `run_persistent_cycle` (assessment,
SQLite serialization/dedup/reminders, bounded retries and sink). The previous
`capacity_synthetic` CLI is a compatibility wrapper around this same entrypoint,
not a separate monitor implementation. Supply an explicit absolute `state` path
to `capacity_schedule.render`; its optional `synthetic_fixture` and
`synthetic_sink` paths must be supplied together. Optional `synthetic_mode`
(`accept`, `fail`, `hang`), `adapter_timeout` (1–30 seconds), `max_attempts`
(1–10) and `reminder_seconds` configure only the fixed local synthetic worker.
The CLI accepts positive subsecond adapter timeouts as well. Each adapter attempt
uses a child process with timeout/kill/reap; no arbitrary command or network
transport is loaded. State lock/corruption errors fail closed without delivery.
Without explicit synthetic sources **and** sink, the rendered command refuses
execution before collection or state writes. No operational adapter is enabled.

Synthetic fixture JSON contains timezone-aware `now`, a finite `samples` list
and optional `capture`/`backup` objects with `path`, `identity`, `max_age`.
Capacity policy comes from the rendered CLI arguments, not hidden fixture policy.
Samples and the clock are injected without real collection/sleeping. Evidence
freshness, source identity and status are evaluated against **caller-asserted
fixture trust only**; `ok` in this mode is hypothetical, not trusted source
coverage. Missing/stale/corrupt evidence remains individually UNKNOWN. Output
always declares `synthetic_only: true` and `operator_delivery_verified: false`.
Exit 0 acknowledges synthetic acceptance/suppression, NOT operational health or
recipient receipt. Stable capacity remains UNKNOWN overall; recovery tests do
not claim production recovery. No source file is changed by the monitor.

`test/test_capacity_entrypoint.py` parses and executes the rendered ExecStart
argv in fresh subprocesses, using isolated fixture/state/sink paths. This tests
the intended Python entrypoint and persistence, not a stubbed cycle. Windows
drive-rooted fixture paths are used locally; `shlex` argument extraction is not
a substitute for the still-required non-production Linux/systemd quoting,
boot, restart, overlap, permissions and timeout validation below.

Both storage backends expose `assess_retention_candidate` as a read-only shared
planning API using `manyfaced.db.retention.assess`. It accepts caller assertions
without connecting to a database. Scope is `public.honeypot_bears`; UTC cutoff
equality and recent ingestion are retained, and missing/inconsistent inputs deny
a hypothetical match. It does **not** read canonical rows, authenticate source
identity, verify restored archives, or measure reserves. Positive assessments
are always dry-run, never deletion eligibility. All four legacy archive/delete
methods remain unconditional denials, including after a hypothetical match.
Therefore verified-only safety is enforced by disabling deletion entirely, not
by claiming a completed verified-row deletion mechanism. No retention window,
ingestion semantics, exact-row manifest or deletion authorization is established.
The investigation's transaction/revalidation/batch/crash/space requirements
remain prerequisites for any future deletion implementation, not capabilities
of this planner. No filesystem reclamation is promised by this change.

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
