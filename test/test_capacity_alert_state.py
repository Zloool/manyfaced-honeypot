from datetime import UTC, datetime, timedelta
import sqlite3
from contextlib import closing

from scripts.capacity_alert_state import deliver_alert

NOW = datetime(2026, 1, 1, tzinfo=UTC)
EVENT = {'severity': 'critical', 'reason': 'reserve breach'}


def deliver(path, event=EVENT, now=NOW, adapter=None, attempts=2, reminder=60):
    return deliver_alert(
        path, event, now=now, adapter=adapter, max_attempts=attempts, reminder_seconds=reminder
    )


def test_retry_restart_dedup_reminder_and_changed_alert(tmp_path):
    db = tmp_path / 'alerts.sqlite'
    calls = []
    responses = iter([False, True])
    assert deliver(db, adapter=lambda e: calls.append(e) or next(responses)) == 'accepted'
    assert len(calls) == 2
    assert (
        deliver(db, now=NOW + timedelta(seconds=59), adapter=lambda e: calls.append(e) or True)
        == 'suppressed'
    )
    assert len(calls) == 2
    assert (
        deliver(db, now=NOW + timedelta(seconds=60), adapter=lambda e: calls.append(e) or True)
        == 'accepted'
    )
    assert (
        deliver(
            db,
            {'severity': 'unknown'},
            now=NOW + timedelta(seconds=61),
            adapter=lambda e: calls.append(e) or True,
        )
        == 'accepted'
    )
    assert len(calls) == 4


def test_failures_retry_next_run_without_false_success(tmp_path):
    db = tmp_path / 'alerts.sqlite'
    calls = []

    def fail(event):
        calls.append(event)
        raise OSError('synthetic')

    assert deliver(db, adapter=fail) == 'failed'
    assert len(calls) == 2
    assert deliver(db, adapter=lambda e: True) == 'accepted'
    assert deliver(db, now=NOW - timedelta(seconds=1), adapter=lambda e: True) == 'failed'


def test_missing_adapter_invalid_policy_and_corrupt_state_fail_closed(tmp_path):
    db = tmp_path / 'alerts.sqlite'
    assert deliver(db) == 'failed'
    assert deliver(db, adapter=lambda e: True, attempts=0) == 'failed'
    assert deliver(db, adapter=lambda e: True, reminder=0) == 'failed'
    db.write_text('not a database')
    calls = []
    assert deliver(db, adapter=lambda e: calls.append(e) or True) == 'failed'
    assert not calls


def test_storage_failure_prevents_delivery(tmp_path):
    calls = []
    assert (
        deliver(tmp_path / 'missing' / 'state.sqlite', adapter=lambda e: calls.append(e) or True)
        == 'failed'
    )
    assert not calls


def test_locked_state_fails_without_calling_adapter(tmp_path):
    db = tmp_path / 'alerts.sqlite'
    assert deliver(db, adapter=lambda e: True) == 'accepted'
    calls = []
    with closing(sqlite3.connect(str(db))) as connection, connection:
        connection.execute('BEGIN EXCLUSIVE')
        assert deliver(db, adapter=lambda e: calls.append(e) or True) == 'failed'
    assert not calls


def test_only_valid_alert_events_are_accepted(tmp_path):
    calls = []
    for event in ({}, {'severity': 'ok'}, {'severity': None}):
        assert (
            deliver(tmp_path / 'state.sqlite', event, adapter=lambda e: calls.append(e) or True)
            == 'failed'
        )
    assert not calls
