"""Read-only aggregate retention and capacity report; never authorizes deletion."""

import argparse
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path


def utc(value: str) -> datetime:
    if not isinstance(value, str):
        raise TypeError('timestamp missing or invalid')
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError('timestamp must explicitly be UTC')
    return parsed


def report(db: Path, now: datetime, free: int | None, reserve: int | None) -> dict:
    if now.utcoffset() != timedelta(0):
        raise ValueError('cutoff must be UTC')
    if any(x is not None and x < 0 for x in (free, reserve)):
        raise ValueError('capacity values must be nonnegative')
    counts = {
        'missing_or_invalid_event': 0,
        'event_too_recent': 0,
        'missing_or_untrusted_ingestion': 0,
        'ingestion_too_recent': None,
        'unverified_archive_version': None,
        'eligible_verified': None,
    }
    # No schema in this revision can authenticate ingestion times or archived
    # versions. Never infer either from event timestamp, IDs, or caller flags.
    uri = db.resolve(strict=True).as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as con:
        con.execute('PRAGMA query_only=ON')
        cursor = con.execute('SELECT timestamp FROM honeypot_bears')
        for (value,) in cursor:
            try:
                event = utc(value)
            except (TypeError, ValueError, OverflowError):
                counts['missing_or_invalid_event'] += 1
                continue
            if event >= now - timedelta(days=7):
                counts['event_too_recent'] += 1
            else:
                counts['missing_or_untrusted_ingestion'] += 1
    missing = [
        name
        for name, value in (('available_bytes', free), ('required_reserve_bytes', reserve))
        if value is None
    ]
    return {
        'mode': 'report-only; no deletion authorized',
        'as_of_utc': now.isoformat(),
        'event_cutoff_exclusive_utc': (now - timedelta(days=7)).isoformat(),
        'ingestion_cutoff_exclusive_utc': (now - timedelta(hours=72)).isoformat(),
        'exclusions': counts,
        'archive_coverage': 'unknown; no trusted exact-version verifier integrated',
        'ingestion_clock': 'unknown; no trusted ingestion clock integrated',
        'capacity': {
            'available_bytes': free,
            'required_reserve_bytes': reserve,
            'shortfall_bytes': max(0, reserve - free) if not missing else None,
            'unknown_inputs': missing,
            'budget_status': 'unknown'
            if missing
            else ('shortfall' if free < reserve else 'conditional_on_supplied_reserve'),
        },
        'reclaimable_bytes': None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('database', type=Path, help='SQLite capture database opened read-only')
    parser.add_argument(
        '--as-of', required=True, help='fixed UTC timestamp, e.g. 2026-12-22T00:00:00Z'
    )
    parser.add_argument('--available-bytes', type=int)
    parser.add_argument('--required-reserve-bytes', type=int)
    args = parser.parse_args()
    try:
        result = report(
            args.database, utc(args.as_of), args.available_bytes, args.required_reserve_bytes
        )
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(2, f'report unavailable: {type(exc).__name__}\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
