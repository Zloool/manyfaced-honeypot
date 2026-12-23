"""Local alert deduplication; adapter acceptance is not operator delivery.

Caller supplies an isolated state path and a bounded, nonblocking adapter. This is
wired into the scheduler CLI for synthetic-only use. Concurrent processes serialize on SQLite.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any


def deliver_alert(
    state_path: Path,
    event: dict[str, Any],
    *,
    now: datetime,
    adapter: Callable[[dict[str, Any]], bool] | None,
    max_attempts: int,
    reminder_seconds: float,
) -> str:
    """Return accepted, suppressed, or failed. A crash can cause redelivery."""
    try:
        if (
            adapter is None
            or not callable(adapter)
            or event.get('severity') not in ('critical', 'warning', 'unknown')
            or now.utcoffset() is None
            or isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or not 1 <= max_attempts <= 10
            or isinstance(reminder_seconds, bool)
            or not math.isfinite(reminder_seconds)
            or reminder_seconds <= 0
        ):
            return 'failed'
        encoded = json.dumps(event, sort_keys=True, separators=(',', ':'), allow_nan=False)
        fingerprint = hashlib.sha256(encoded.encode('utf-8')).hexdigest()
        current = now.timestamp()
        with closing(sqlite3.connect(str(state_path), timeout=0)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(
                'CREATE TABLE IF NOT EXISTS alert_state '
                '(id INTEGER PRIMARY KEY CHECK (id = 1), fingerprint TEXT NOT NULL, '
                'last_accepted REAL, last_observed REAL NOT NULL)'
            )
            row = db.execute(
                'SELECT fingerprint, last_accepted, last_observed FROM alert_state WHERE id = 1'
            ).fetchone()
            if row is not None:
                previous, accepted, observed = row
                if not isinstance(previous, str) or not isinstance(observed, (int, float)):
                    raise ValueError('invalid alert state')
                if not math.isfinite(observed) or current < observed:
                    raise ValueError('invalid or regressing clock')
                if accepted is not None and (
                    not isinstance(accepted, (int, float))
                    or not math.isfinite(accepted)
                    or accepted > observed
                ):
                    raise ValueError('invalid acceptance timestamp')
                if (
                    previous == fingerprint
                    and accepted is not None
                    and current - accepted < reminder_seconds
                ):
                    db.execute('UPDATE alert_state SET last_observed = ? WHERE id = 1', (current,))
                    return 'suppressed'
            else:
                previous, accepted = None, None
            if previous != fingerprint:
                accepted = None
            db.execute(
                'INSERT INTO alert_state (id, fingerprint, last_accepted, last_observed) VALUES (1, ?, ?, ?) '
                'ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint, '
                'last_accepted=excluded.last_accepted, last_observed=excluded.last_observed',
                (fingerprint, accepted, current),
            )
            delivered = False
            for _ in range(max_attempts):
                try:
                    if adapter(event) is True:
                        delivered = True
                        break
                except Exception:
                    pass
            if delivered:
                db.execute('UPDATE alert_state SET last_accepted = ? WHERE id = 1', (current,))
            # The context manager commits before the return; commit errors fail closed.
        return 'accepted' if delivered else 'failed'
    except (OSError, sqlite3.Error, TypeError, ValueError, OverflowError):
        return 'failed'
