#!/usr/bin/env python3
"""CI recording gate — issues #149 / #256.

``--generate-config`` proves the image's console script loads; it does not prove
the image can persist a capture. The 2026-07 silent-stop shipped a container that
started and answered on its ports while recording nothing, so this asserts a real
row lands through the real storage path.

The canary test's own docstring called for this promotion once the droplet ran
the container image (#149), which it has since 2026-07-08.

Run inside the built image::

    docker run --rm -e HONEY_DB_BACKEND=sqlite -e HONEY_DB_PATH=/tmp/gate.sqlite \
        --entrypoint python manyfaced:ci /app/scripts/ci/recording_gate.py

Exit 0 when the record persists, non-zero when it does not. ``--suppress-insert``
simulates the silent-stop class — the call is accepted and the record goes
nowhere with no error surfaced — so CI can prove the gate actually fails. A gate
that has never failed is not evidence of a gate.
"""

import datetime
import sqlite3
import sys

from manyfaced.db.storage import get_storage

PROBE_PATH = '/ci-recording-gate'


def main() -> int:
    """Persist one synthetic record and verify it landed. Returns an exit code."""
    storage = get_storage()

    if '--suppress-insert' in sys.argv:
        # Simulate the silent-stop class: accepted, recorded nowhere, no error.
        storage.insert = lambda record: None

    storage.insert(
        {
            'ip': '127.0.0.1',
            'raw_request': f'GET {PROBE_PATH} HTTP/1.1\r\nHost: ci\r\n\r\n',
            'timestamp': datetime.datetime.now(datetime.timezone.utc)
            .replace(tzinfo=None)
            .isoformat(sep=' '),
            'parsed_request': {'command': 'GET', 'path': PROBE_PATH},
            'is_detected': 0,
            'HIVELOGIN': '',
        }
    )

    rows = (
        sqlite3.connect(storage._db_path)
        .execute(
            'SELECT COUNT(*) FROM honeypot_bears WHERE request_path = ?',
            (PROBE_PATH,),
        )
        .fetchone()[0]
    )

    if rows < 1:
        print(f'FAIL: record did not persist (rows={rows})', file=sys.stderr)
        return 1

    print(f'OK: image persisted a synthetic record ({rows} row)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
