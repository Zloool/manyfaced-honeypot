"""Container end-to-end gate — issues #149 / #165.

The canary test drives ``ServerHandler`` in-process over a loopback socket, and
the recording gate writes straight to storage. Neither exercises the container's
own server socket, so a container whose server starts but mishandles reports
would pass both.

This sends a real encrypted report over TCP into a **started container** and
asserts the row landed in that container's own database. The canary test's
docstring called for exactly this promotion once the droplet ran the container
image (#149, closed 2026-07-08).

Usage::

    python scripts/ci/container_e2e.py --port 18888 --container ci-e2e
    python scripts/ci/container_e2e.py --port 18888 --container ci-e2e --expect-rejected

Exit 0 when the expectation holds. ``--expect-rejected`` sends a report the
server must refuse (wrong key, unknown bee) under a *distinct* IP and asserts
no row is recorded — a gate that has never failed is not evidence of a gate.
"""

import argparse
import json
import socket
import subprocess
import sys
import time

TEST_KEY = 'beehive123'
BEE_IDENTIFIER = 'testbee'
EXPECT_IP = '203.0.113.99'
REJECTED_IP = '198.51.100.7'
EXPECT_PATH = '/wp-admin/'


def make_encrypted_message(identifier: str, data: dict, key: str) -> str:
    """Encrypt *data* as JSON, AES-GCM with *key*, return 'identifier:b64(...)'."""
    from manyfaced.common.myenc import AESCipher

    aes = AESCipher(key)
    raw = json.dumps(data).encode('utf-8')
    return f'{identifier}:{aes.encrypt(raw)}'


def bear_data(ip: str) -> dict:
    return {
        'ip': ip,
        'raw_request': f'GET {EXPECT_PATH} HTTP/1.1\r\nHost: honeypot\r\n\r\n',
        'timestamp': '2026-07-07 12:00:00.000000',
        'parsed_request': {
            'command': 'GET',
            'path': EXPECT_PATH,
            'version': 'HTTP/1.1',
            'headers': {'Host': 'honeypot'},
        },
        'is_detected': 1,
        'HIVELOGIN': '',
    }


def send_report(host: str, port: int, message: str, attempts: int = 12) -> bytes:
    """Send the report, retrying while the container's server finishes booting."""
    last = b''
    for attempt in range(1, attempts + 1):
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                sock.sendall((message + '\n').encode('utf-8'))
                sock.settimeout(10)
                last = sock.recv(4096)
            if last:
                return last
        except OSError as exc:
            print(f'  attempt {attempt}/{attempts}: {exc}')
        time.sleep(2)
    return last


def rows_in_container(container: str, db_path: str, ip: str) -> int:
    """Count matching rows by running the query INSIDE the container."""
    probe = (
        'import sqlite3;'
        f'c = sqlite3.connect({db_path!r});'
        'print(c.execute('
        "'SELECT COUNT(*) FROM honeypot_bears WHERE bot_ip = ?',"
        f'({ip!r},)).fetchone()[0])'
    )
    out = subprocess.run(
        ['docker', 'exec', container, 'python', '-c', probe],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if out.returncode != 0:
        print(f'  in-container query failed: {out.stderr.strip()}', file=sys.stderr)
        return -1
    return int(out.stdout.strip().splitlines()[-1])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=8888)
    ap.add_argument('--container', default='ci-e2e')
    ap.add_argument('--db-path', default='/tmp/ci-e2e.sqlite')
    ap.add_argument('--expect-rejected', action='store_true')
    args = ap.parse_args()

    if args.expect_rejected:
        # An unknown bee signing with the wrong key must be refused, and must
        # not reach the database. Distinct IP so the healthy run's row cannot
        # satisfy this assertion.
        message = make_encrypted_message('intruder', bear_data(REJECTED_IP), 'not-the-key')
        print(f'== Sending a report the server must refuse to {args.host}:{args.port} ==')
        send_report(args.host, args.port, message, attempts=2)
        time.sleep(1)
        rows = rows_in_container(args.container, args.db_path, REJECTED_IP)
        if rows != 0:
            print(f'FAIL: an unauthorized report was recorded (rows={rows})', file=sys.stderr)
            return 1
        print('OK: unauthorized report was refused and not recorded')
        return 0

    message = make_encrypted_message(BEE_IDENTIFIER, bear_data(EXPECT_IP), TEST_KEY)

    print(f'== Sending a synthetic encrypted report to {args.host}:{args.port} ==')
    response = send_report(args.host, args.port, message)
    if not response:
        print('FAIL: the server never answered the report', file=sys.stderr)
        return 1
    print(f'OK: server answered ({response[:40]!r})')

    # The row must exist in the container's own database, not the runner's.
    print(f'== Asserting the row inside container {args.container!r} ==')
    rows = rows_in_container(args.container, args.db_path, EXPECT_IP)
    if rows < 1:
        print(f'FAIL: report not persisted in the container (rows={rows})', file=sys.stderr)
        return 1

    print(f'OK: container persisted the report ({rows} row)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
