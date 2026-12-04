# Capacity monitoring local continuation (not operational)

`capacity_service.py` combines two fresh same-path/mount snapshots and computes a
simple byte-consumption trend. It reports an immediate reserve breach, warns on a
projected breach within a configured horizon, and otherwise remains UNKNOWN: capacity
is not evidence of persisted captures or a verified backup. Missing, stale, future or
invalid data remain UNKNOWN. Two-point trends are not guarantees. `run_cycle` accepts
an injected alert adapter; adapter failure or absence is failed delivery. The CLI has
no adapter, emits JSON only and always exits nonzero. It cannot deliver an alert. It
does not integrate durable alert state, retries, reminders or recovery hysteresis.

`capacity_alert_state.deliver_alert` is a separate local-only primitive with SQLite
state, bounded immediate retries (1–10), identical-event suppression, and reminders.
The caller must inject an adapter and a state path and enforce a bounded adapter
runtime; no real adapter is provided. SQLite serializes callers; a busy, corrupt or
unwritable state database fails closed. A changed event alerts immediately. Clock
regression fails closed. Adapter acceptance is not proof of receipt. A crash after
adapter acceptance and before commit can duplicate an alert; exactly-once delivery
is not claimed. State loss or replacement also loses deduplication history. Alerts
are not recovery evidence, and this primitive does not implement recovery notices.

The `.service.in` and `.timer.in` files are inert templates, not installed or enabled.
They require one configured instance per backing filesystem. They do not supply a
recipient or dead-man. Replace placeholders and review argument escaping and unit
semantics before staging; they are not a ready-to-enable monitoring system.

## Activation requirements (not verified here)

- Map PG data/WAL, container storage/logs and local backup destination to host
  filesystems, including bind mounts and usable-byte accounting. Measure peak growth
  and specify byte/inode reserves, intervals, freshness and response/WAL/deploy and
  rollback budgets for each. Same-device bind mounts need independent validation.
- Integrate and verify the local retry/dedup/reminder primitive, implement recovery;
  wire an explicit authorized adapter to Default's existing route without copying
  credentials. Confirm operator receipt of test alerts and failure/recovery notices;
  adapter acceptance alone does not prove delivery.
- Establish an independent always-on dead-man, separate from the monitored machine,
  scheduler and notification failure domains. Test missed samples, scheduler crash,
  disk-full, route outage, host outage and paused capture; verify escalation and
  recovery. Default's existing Telegram route is **not verified** as an independent
  always-on dead-man: PC sleep and quota failures can disable it. No channel was
  contacted here.
- Supply independently measured timestamped pause, insert-failure, queue, persisted
  capture readback, backup success and verified restore/coverage-age signals. Process
  liveness and `Data saved` logs are NOT proof of capture persistence; a backup success
  message is NOT verified restore/coverage. Missing signals remain UNKNOWN. These
  operational collectors are not implemented here.
- Test real configured service/timer invocation, boot behavior, bounded runtime,
  overlapping runs, permissions, delivery failure and independent escalation in a
  non-production environment before operator-approved activation.

No production mapping, reserves, delivery, independent dead-man, persistence,
backup verification, schedule activation or production health was established. No
alert or schedule may perform cleanup, retention, deployment or unpause.
