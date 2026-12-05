import json
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts.capacity_evidence import read_evidence

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_evidence_fail_closed_and_read_only(tmp_path):
    source = tmp_path / 'evidence.json'

    def read():
        return read_evidence(
            source,
            kind='capture',
            identity='sensor-a',
            now=NOW,
            max_age=60,
            verify=lambda path, data: True,
        )['status']

    assert read() == 'unknown'
    for value in (
        'garbage',
        '{}',
        json.dumps(
            {'kind': 'backup', 'identity': 'sensor-a', 'timestamp': NOW.isoformat(), 'status': 'ok'}
        ),
        json.dumps(
            {'kind': 'capture', 'identity': 'other', 'timestamp': NOW.isoformat(), 'status': 'ok'}
        ),
        json.dumps(
            {
                'kind': 'capture',
                'identity': 'sensor-a',
                'timestamp': (NOW - timedelta(seconds=61)).isoformat(),
                'status': 'ok',
            }
        ),
    ):
        source.write_text(value)
        assert read() == 'unknown'
        assert source.read_text() == value
    source.write_text(
        json.dumps(
            {
                'kind': 'capture',
                'identity': 'sensor-a',
                'timestamp': NOW.isoformat(),
                'status': 'ok',
            }
        )
    )
    assert read() == 'ok'
    assert (
        read_evidence(source, kind='capture', identity='sensor-a', now=NOW, max_age=60)['status']
        == 'unknown'
    )


def test_scheduled_process_dedup_timeout_failure_and_recovery(tmp_path):
    fixture = tmp_path / 'input.json'
    state = tmp_path / 'state.sqlite'
    sink = tmp_path / 'sink.jsonl'
    sample = {'severity': 'critical'}
    data = {
        'now': NOW.isoformat(),
        'samples': [sample],
        'reserve_bytes': 100,
        'reserve_inodes': 10,
        'warning_seconds': 600,
        'max_age_seconds': 90,
        'reminder_seconds': 60,
        'max_attempts': 2,
    }
    for kind in ('capture', 'backup'):
        p = tmp_path / (kind + '.json')
        p.write_text(
            json.dumps(
                {'kind': kind, 'identity': 'test', 'timestamp': NOW.isoformat(), 'status': 'ok'}
            )
        )
        data[kind] = {'path': str(p), 'identity': 'test', 'max_age': 60}
    fixture.write_text(json.dumps(data))

    def run(mode, timeout='2'):
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'scripts.capacity_synthetic',
                '--fixture',
                str(fixture),
                '--state',
                str(state),
                '--sink',
                str(sink),
                '--mode',
                mode,
                '--timeout',
                timeout,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return proc.returncode, json.loads(proc.stdout)

    code, result = run('hang', '0.3')
    assert code == 3 and result['adapter_status'] == 'failed' and not sink.exists()
    with sqlite3.connect(state) as db:
        assert db.execute('select last_accepted from alert_state').fetchone()[0] is None
    assert run('fail')[1]['adapter_status'] == 'failed'
    assert run('accept')[1]['adapter_status'] == 'accepted'
    assert run('accept')[1]['adapter_status'] == 'suppressed'
    assert len(sink.read_text().splitlines()) == 1
    assert result['operator_delivery_verified'] is False
