"""Tests for the report-only CLI against disposable SQLite captures."""

import json
import sqlite3
import subprocess
import sys


def test_cli_missing_ingestion_and_capacity(tmp_path):
    db = tmp_path / 'capture.sqlite'
    with sqlite3.connect(db) as con:
        con.execute('CREATE TABLE honeypot_bears (timestamp TEXT)')
        con.executemany(
            'INSERT INTO honeypot_bears VALUES (?)',
            [
                ('2026-12-01T00:00:00Z',),
                ('2026-12-20T00:00:00Z',),
                (None,),
            ],
        )
    result = subprocess.run(
        [
            sys.executable,
            '-m',
            'manyfaced.db.retention_report',
            str(db),
            '--as-of',
            '2026-12-22T00:00:00Z',
            '--available-bytes',
            '10',
            '--required-reserve-bytes',
            '20',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(result.stdout)
    assert data['exclusions']['missing_or_untrusted_ingestion'] == 1
    assert data['exclusions']['event_too_recent'] == 1
    assert data['exclusions']['missing_or_invalid_event'] == 1
    assert data['capacity']['shortfall_bytes'] == 10
    assert data['reclaimable_bytes'] is None
    assert '2026-12-01' not in result.stdout
