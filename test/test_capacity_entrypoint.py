"""Execute rendered ExecStart argv, not a replacement cycle or separate harness.

Windows tests use drive-rooted paths (same drive as the workspace); this tests
CLI integration only, not Linux/systemd parsing, installation or execution.
"""

import json
import shlex
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from scripts.capacity_schedule import render

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def rooted(path):
    value = Path(path).as_posix()
    return value[2:] if len(value) > 2 and value[1] == ':' else value


@pytest.fixture
def scheduled(tmp_path):
    fixture = tmp_path / 'input fixture.json'
    state = tmp_path / 'state.sqlite'
    sink = tmp_path / 'sink.jsonl'
    data = {'now': NOW.isoformat(), 'samples': [{'severity': 'critical'}]}
    for kind in ('capture', 'backup'):
        source = tmp_path / f'{kind}.json'
        source.write_text(
            json.dumps(
                {'kind': kind, 'identity': 'test', 'timestamp': NOW.isoformat(), 'status': 'ok'}
            )
        )
        data[kind] = {'path': str(source), 'identity': 'test', 'max_age': 60}

    def run(mode='accept', raw=False, **overrides):
        fixture.write_text(json.dumps(data))
        values = dict(
            repository=rooted(ROOT),
            python=rooted(sys.executable),
            path='/synthetic/data',
            mount='/synthetic',
            reserve_bytes=100,
            reserve_inodes=10,
            interval=1,
            warning_seconds=600,
            max_age_seconds=90,
            boot_delay=10,
            period=100,
            state=rooted(state),
            synthetic_fixture=rooted(fixture),
            synthetic_sink=rooted(sink),
            synthetic_mode=mode,
            adapter_timeout=1,
            max_attempts=2,
            reminder_seconds=60,
        )
        values.update(overrides)
        service, _ = render(**values)
        command = next(
            line.split('=', 1)[1] for line in service.splitlines() if line.startswith('ExecStart=')
        )
        started = time.monotonic()
        proc = subprocess.run(
            shlex.split(command), cwd=ROOT, text=True, capture_output=True, timeout=15, check=False
        )
        if raw:
            return proc
        assert proc.stdout, proc.stderr
        result = json.loads(proc.stdout)
        assert result['operator_delivery_verified'] is False
        return proc.returncode, result, time.monotonic() - started

    return run, data, state, sink


def test_rendered_entrypoint_persisted_retry_dedup_timeout_and_recovery(scheduled):
    run, data, state, sink = scheduled
    code, result, elapsed = run('hang')
    assert code == 3 and result['adapter_status'] == 'failed'
    assert result['delivery_attempts'] == 2 and elapsed < 10
    assert not sink.exists()
    with closing(sqlite3.connect(state)) as db:
        assert db.execute('select last_accepted from alert_state').fetchone()[0] is None
    code, result, _ = run('fail')
    assert code == 3 and result['delivery_attempts'] == 2
    assert run()[1]['adapter_status'] == 'accepted'
    code, result, _ = run()
    assert code == 0 and result['adapter_status'] == 'suppressed'
    assert result['delivery_attempts'] == 0
    assert len(sink.read_text().splitlines()) == 1
    # Reminder and recovery both traverse fresh CLI processes and persisted state.
    data['now'] = (NOW + timedelta(seconds=61)).isoformat()
    assert run()[1]['adapter_status'] == 'accepted'
    data['samples'] = [
        {
            'severity': 'unknown',
            'path': '/synthetic/data',
            'mount': '/synthetic',
            'timestamp': (NOW + timedelta(seconds=i)).isoformat(),
            'available_bytes': 1000,
            'inode_available': 1000,
        }
        for i in (60, 61)
    ]
    code, result, _ = run()
    assert code == 0 and result['adapter_status'] == 'accepted'
    assert result['assessment']['severity'] == 'unknown'  # capacity is not overall health
    assert result['assessment']['seconds_to_reserve'] is None
    assert len(sink.read_text().splitlines()) == 3


@pytest.mark.parametrize('kind', ['capture', 'backup'])
@pytest.mark.parametrize('damage', ['missing', 'stale', 'corrupt', 'failed', 'identity'])
def test_rendered_entrypoint_evidence_and_recovery(scheduled, kind, damage):
    run, data, _, sink = scheduled
    source = Path(data[kind]['path'])
    original = source.read_text()
    if damage == 'missing':
        data[kind]['path'] = str(source.with_name('nonexistent.json'))
    elif damage == 'corrupt':
        source.write_text('not-json')
    else:
        evidence = json.loads(original)
        if damage == 'stale':
            evidence['timestamp'] = (NOW - timedelta(seconds=61)).isoformat()
        elif damage == 'failed':
            evidence['status'] = 'failed'
        else:
            evidence['identity'] = 'wrong-source'
        source.write_text(json.dumps(evidence))
    code, result, _ = run()
    assert code == 0 and result['adapter_status'] == 'accepted'
    assert result['synthetic_only'] is True
    assert result['evidence'][kind]['status'] == ('failed' if damage == 'failed' else 'unknown')
    assert run()[1]['adapter_status'] == 'suppressed'
    data[kind]['path'] = str(source)
    source.write_text(original)
    assert run()[1]['evidence'][kind]['status'] == 'ok'  # synthetic assertion only
    assert len(sink.read_text().splitlines()) == 2
    assert json.loads(sink.read_text().splitlines()[0])['evidence'][kind]['status'] != 'ok'


def test_rendered_entrypoint_corrupt_state_fails_closed(scheduled):
    run, _, state, sink = scheduled
    state.write_bytes(b'not a sqlite database')
    code, result, _ = run()
    assert code == 3 and result['adapter_status'] == 'failed'
    assert result['delivery_attempts'] == 0 and not sink.exists()
    assert state.read_bytes() == b'not a sqlite database'


def test_rendered_entrypoint_default_disabled_without_state_writes(scheduled):
    run, _, state, sink = scheduled
    proc = run(raw=True, synthetic_fixture=None, synthetic_sink=None)
    assert proc.returncode == 2 and not proc.stdout
    assert 'operational monitoring disabled' in proc.stderr
    assert not state.exists() and not sink.exists()


def test_rendered_entrypoint_locked_state_and_recovery(scheduled):
    run, _, state, sink = scheduled
    assert run()[1]['adapter_status'] == 'accepted'
    with closing(sqlite3.connect(state)) as db, db:
        db.execute('BEGIN EXCLUSIVE')
        code, result, _ = run()
        assert code == 3 and result['adapter_status'] == 'failed'
        assert result['delivery_attempts'] == 0
    assert run()[1]['adapter_status'] == 'suppressed'
    assert len(sink.read_text().splitlines()) == 1


@pytest.mark.parametrize('field,value', [('now', 'bad-time'), ('samples', None)])
def test_rendered_entrypoint_invalid_fixture_fails_without_writes(scheduled, field, value):
    run, data, state, sink = scheduled
    data[field] = value
    code, result, _ = run()
    assert code == 3 and result['assessment']['severity'] == 'unknown'
    assert result['adapter_status'] == 'failed' and result['synthetic_only'] is True
    assert not state.exists() and not sink.exists()


@pytest.mark.parametrize(
    'key,value',
    [
        ('adapter_timeout', 31),
        ('max_attempts', 11),
        ('synthetic_mode', 'network'),
        ('synthetic_sink', None),
    ],
)
def test_render_rejects_unbounded_or_incomplete_adapters(scheduled, key, value):
    run, *_ = scheduled
    with pytest.raises(ValueError):
        run(**{key: value})
