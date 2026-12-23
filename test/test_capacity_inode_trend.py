"""Synthetic inode exhaustion trends must not be hidden by stable byte capacity."""

from datetime import UTC, datetime, timedelta

from scripts.capacity_service import evaluate

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def assess(previous_inodes, current_inodes, *, warning_seconds=600):
    def sample(seconds, inodes):
        return {
            'timestamp': (NOW + timedelta(seconds=seconds)).isoformat(),
            'available_bytes': 1000,
            'inode_available': inodes,
            'severity': 'unknown',
            'path': '/data',
            'mount': '/',
        }

    return evaluate(
        [sample(0, previous_inodes), sample(60, current_inodes)],
        now=NOW + timedelta(seconds=60),
        reserve_bytes=100,
        reserve_inodes=10,
        warning_seconds=warning_seconds,
        max_age_seconds=90,
    )


def test_inode_exhaustion_projects_warning_at_boundary():
    result = assess(100, 70, warning_seconds=120)
    assert result['severity'] == 'warning'
    assert result['seconds_to_inode_reserve'] == 120


def test_missing_or_invalid_prior_inode_does_not_invent_trend():
    for old in (None, -1, True, '100'):
        result = assess(old, 70)
        assert result['severity'] == 'unknown'
        assert result.get('seconds_to_inode_reserve') is None


def test_stable_inode_count_remains_unknown_not_healthy():
    result = assess(70, 70)
    assert result['severity'] == 'unknown'
    assert result['seconds_to_inode_reserve'] is None
