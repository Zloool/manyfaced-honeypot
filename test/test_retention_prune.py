"""Basic regression tests for the simple retention prune.

Owner decision 2026-12-22 (task t_0f904253): honeypot captures are
re-gatherable, so retention is a plain timestamp-based prune through the
existing ``delete_old_records`` path — no eligibility ceremony. Covers the
four basics: old rows removed, recent rows kept, idempotent repeat, and the
deleted count reported (return value + log line). The real-PostgreSQL path is
covered by test/test_storage/test_postgresql_real.py in the postgres CI job.
"""

import logging
import sqlite3
from datetime import datetime, timedelta

from manyfaced.db.storage import SQLiteStorage


def _seed(storage, rows):
    """Insert (id, bot_ip, hostname, timestamp) rows directly."""
    ph = ','.join(['?'] * 4)
    storage._conn.executemany(
        f'INSERT INTO honeypot_bears (id, bot_ip, hostname, timestamp) VALUES ({ph})', rows
    )
    storage._conn.commit()


def _ts(days_ago):
    """Collector-format timestamp matching the delete cutoff format."""
    return (datetime.now() - timedelta(days=days_ago)).strftime('%Y-%m-%d %H:%M:%S.%f')


class TestSimplePrune:
    def test_prune_removes_old_keeps_recent_and_reports_count(self, tmp_path, caplog):
        db = tmp_path / 'h.db'
        storage = SQLiteStorage(db_path=str(db))
        _seed(
            storage,
            [
                (1, '10.0.0.1', 'old-8d', _ts(8)),
                (2, '10.0.0.2', 'old-45d', _ts(45)),
                (3, '10.0.0.3', 'inside-6d', _ts(6)),
                (4, '10.0.0.4', 'recent-1d', _ts(1)),
            ],
        )

        with caplog.at_level(logging.INFO):
            deleted = storage.delete_old_records()  # default window: 7 days
        storage.close()

        assert deleted == 2
        main = sqlite3.connect(str(db))
        remaining = {r[0] for r in main.execute('SELECT id FROM honeypot_bears')}
        main.close()
        assert remaining == {3, 4}
        assert 'Deleted 2 records older than 7 days' in caplog.text

    def test_prune_is_idempotent(self, tmp_path):
        db = tmp_path / 'h.db'
        storage = SQLiteStorage(db_path=str(db))
        _seed(storage, [(1, '10.0.0.1', 'old-8d', _ts(8)), (2, '10.0.0.2', 'recent', _ts(0.5))])

        assert storage.delete_old_records() == 1
        # A second run finds nothing older than the window and deletes nothing.
        assert storage.delete_old_records() == 0
        storage.close()
