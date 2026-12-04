"""Synthetic dry-run evidence is never authorization to delete."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from manyfaced.db.retention import Candidate, Policy, Proof, assess

NOW = datetime(2026, 1, 10, tzinfo=UTC)
POLICY = Policy(
    'policy-1',
    'source-1',
    'public.honeypot_bears',
    NOW,
    NOW - timedelta(days=5),
    timedelta(days=2),
    100,
    101,
)
ROW = Candidate(
    'source-1',
    'public.honeypot_bears',
    '1',
    'version-1',
    NOW - timedelta(days=6),
    NOW - timedelta(days=3),
)
PROOF = Proof(
    'source-1', 'public.honeypot_bears', '1', 'version-1', 'archive-sha256', 'restore-manifest'
)


def test_synthetic_candidate_is_only_a_dry_run():
    assert assess(ROW, POLICY, PROOF).hypothetical_match
    assert assess(ROW, POLICY, PROOF).dry_run


@pytest.mark.parametrize(
    'row,policy,proof',
    [
        (ROW, None, PROOF),
        (ROW, POLICY, None),
        (replace(ROW, captured_at=POLICY.cutoff), POLICY, PROOF),
        (replace(ROW, ingested_at=NOW - timedelta(days=2)), POLICY, PROOF),
        (replace(ROW, ingested_at=None), POLICY, PROOF),
        (replace(ROW, captured_at=None), POLICY, PROOF),
        (replace(ROW, captured_at=datetime(2020, 1, 1)), POLICY, PROOF),
        (replace(ROW, version='changed'), POLICY, PROOF),
        (replace(ROW, row_id=''), POLICY, PROOF),
        (replace(ROW, table='public.other'), POLICY, PROOF),
        (ROW, POLICY, replace(PROOF, source='other')),
        (ROW, POLICY, replace(PROOF, manifest='')),
        (ROW, replace(POLICY, grace=timedelta(0)), PROOF),
        (ROW, replace(POLICY, available_bytes=100), PROOF),
        (ROW, replace(POLICY, cutoff=NOW + timedelta(days=1)), PROOF),
    ],
)
def test_uncertain_evidence_is_retained(row, policy, proof):
    result = assess(row, policy, proof)
    assert not result.hypothetical_match
    assert result.dry_run
