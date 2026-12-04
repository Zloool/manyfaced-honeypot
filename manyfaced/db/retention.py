"""Hypothetical retention assessment, not an archive verifier or deletion API.

All inputs are caller assertions: this module cannot authenticate a restore,
provenance, ingestion time, row version, or available reserves. A positive result
is only a dry-run candidate and MUST NOT authorize deletion. No production proof
format or policy has been established; legacy destructive APIs remain disabled.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class Policy:
    version: str
    source: str
    table: str
    now: datetime
    cutoff: datetime
    grace: timedelta
    reserve_bytes: int
    available_bytes: int


@dataclass(frozen=True)
class Candidate:
    source: str
    table: str
    row_id: str
    version: str
    captured_at: datetime | None
    ingested_at: datetime | None


@dataclass(frozen=True)
class Proof:
    source: str
    table: str
    row_id: str
    version: str
    archive: str
    manifest: str


@dataclass(frozen=True)
class Assessment:
    hypothetical_match: bool
    reason: str
    dry_run: bool = True


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _utc(value: object) -> bool:
    return (
        isinstance(value, datetime)
        and value.tzinfo is not None
        and value.utcoffset() == timedelta(0)
    )


def assess(row: Candidate, policy: Policy | None, proof: Proof | None) -> Assessment:
    """Assess supplied assertions only; never verify proof or perform writes."""
    denied = Assessment(False, 'missing, inconsistent, or unsafe evidence')
    if (
        not isinstance(row, Candidate)
        or not isinstance(policy, Policy)
        or not isinstance(proof, Proof)
    ):
        return denied
    if not all(
        _text(x)
        for x in (
            policy.version,
            policy.source,
            row.row_id,
            row.version,
            proof.archive,
            proof.manifest,
        )
    ):
        return denied
    if (
        policy.table != 'public.honeypot_bears'
        or row.table != policy.table
        or proof.table != policy.table
    ):
        return denied
    if row.source != policy.source or proof.source != policy.source:
        return denied
    if proof.row_id != row.row_id or proof.version != row.version:
        return denied
    if not all(_utc(x) for x in (policy.now, policy.cutoff, row.captured_at, row.ingested_at)):
        return denied
    if not isinstance(policy.grace, timedelta) or policy.grace <= timedelta(0):
        return denied
    if (
        type(policy.reserve_bytes) is not int
        or type(policy.available_bytes) is not int
        or policy.reserve_bytes <= 0
        or policy.available_bytes <= policy.reserve_bytes
    ):
        return denied
    assert row.captured_at is not None and row.ingested_at is not None
    try:
        if (
            policy.cutoff >= policy.now
            or row.captured_at >= policy.cutoff
            or row.ingested_at >= policy.now - policy.grace
        ):
            return denied
    except (OverflowError, ValueError):
        return denied
    return Assessment(True, 'hypothetical candidate; independent verification required')
