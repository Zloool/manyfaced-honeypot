# Factory — how work reaches production

This repository has one live environment and no staging. This document is the
delivery contract: what a change must prove before it merges, and what must be
true after it deploys. It exists so a change can be judged against a written
baseline instead of against whoever argued last.

It is deliberately short. If a proposal needs machinery this document does not
describe, that is a reason to question the proposal.

## One live environment

There is no separate staging tier, and adding one is out of scope. The
substitutes are:

- **Dev gate** — the PR's CI run. Local checks plus the exact job set below,
  against a real PostgreSQL service, before anything merges.
- **Staging function** — the production cutover and its verification. The
  deploy is the only place a change meets real traffic, so it verifies
  immediately and fails loudly.

A merge to `master` **is** a production deploy. Treat the merge as the release,
not as a step before it.

## The gates

`master` requires these checks, enforced with `enforce_admins: true` and no
bypass actors. Force-push and deletion are disabled.

| check | what it proves |
|---|---|
| Lint | `ruff check` / `ruff format --check` |
| Test (Python 3.12) | the suite, with the coverage gate |
| Typecheck (Python 3.12) | `basedpyright` |
| Lint GitHub Actions workflows | workflow validity |
| Lint shell scripts | shellcheck |
| PostgreSQL backend (real service) | the Postgres path against a real server |
| Security scan (pip-audit + bandit) | known CVEs and obvious insecure patterns |
| Canary smoke (synthetic report reaches DB) | a real synthetic report traverses client → server → DB |
| Build image + smoke | the image builds, its console script loads, **and it can persist a capture** |

### The recording gate

`Build image + smoke` asserts a real row lands through the real storage path
**inside the built image** (`scripts/ci/recording_gate.py`). It then runs the
identical check with the insert suppressed and **fails if that passes**.

This exists because of the 2026-07 silent-stop: a container shipped that started
and answered on its ports while recording nothing. Ports-only health checks
passed. A gate that has never failed is not evidence of a gate, which is why the
negative case is part of the check.

## Release

- One candidate at a time. The handoff names the exact head `H` and base `B`;
  the checked commit must be the released commit.
- `gh pr merge <n> --squash --match-head-commit <H>` — head-matched, exactly
  once. **Never arm `--auto`**: an armed merge can outlive the review that
  justified it.
- Recheck the required checks and platform rules on the current head immediately
  before releasing. Movement invalidates the decision.
- A refused write stays refused. Reconcile the actual PR state and hand off;
  never retry by another route.

## Post-deploy verification

`scripts/verify_deploy.sh` runs after every deploy and exits non-zero if
recording is not healthy. It runs **inside the running container**, not through
a host-side virtualenv — production has served the container image since the
`#149` cutover, so a write that lands through a host venv proves the wrong code
path can record.

It checks, in order: the configured DB path is absolute (SQLite), the schema is
reconciled, and a probe row is written through the real storage path, read back
independently, and removed.

**Recovery is attempted, not guaranteed.** On failure the deploy re-pins the
previous image and restarts the container. That step does not re-run this
verification, so a revert can restore a container without restoring health.
Treat "rollback ran" and "recording works" as different claims.

## Accepted risk

The owner accepts downtime and permanent production data loss, including lost
recordings, in exchange for shipping and learning from what breaks. This is a
deliberate decision, not an oversight, and it is the reason the machinery above
is the ordinary kind rather than a bespoke release system.

Deliberately excluded: off-device backups, additional live environments, custom
controllers, evidence ledgers, drill frameworks, and loss guarantees. The only
thing under development here is the honeypot.
