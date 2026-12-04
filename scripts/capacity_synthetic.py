"""Synthetic-only integration harness; never configure as an operational monitor.

All inputs and outputs are caller-supplied test fixtures. No network transport exists.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from scripts.capacity_evidence import read_evidence
from scripts.capacity_service import run_persistent_cycle


def bounded_sink(event: dict, sink: Path, mode: str, timeout: float) -> bool:
    """Run only our own fixed synthetic worker; timeout kills and reaps it."""
    try:
        if not math.isfinite(timeout) or timeout <= 0 or timeout > 30:
            return False
        result = subprocess.run(
            [sys.executable, '-m', 'scripts.capacity_synthetic', '--worker', str(sink), mode],
            input=json.dumps(event),
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', nargs=2)
    parser.add_argument('--fixture')
    parser.add_argument('--state')
    parser.add_argument('--sink')
    parser.add_argument('--mode', choices=('accept', 'fail', 'hang'), default='accept')
    parser.add_argument('--timeout', type=float, default=2)
    args = parser.parse_args()
    if args.worker:
        path, mode = args.worker
        if mode == 'hang':
            while True:
                time.sleep(60)
        if mode != 'accept':
            return 1
        with Path(path).open('a', encoding='utf-8') as output:
            output.write(json.dumps(json.load(sys.stdin), sort_keys=True) + '\n')
        return 0
    if not all((args.fixture, args.state, args.sink)):
        parser.error('fixture, state and sink are required')
    data = json.loads(Path(args.fixture).read_text(encoding='utf-8'))
    now = datetime.fromisoformat(data['now'])
    if now.utcoffset() is None:
        parser.error('fixture time must have a timezone')
    samples = iter(data['samples'])
    evidence = {
        kind: read_evidence(
            Path(data[kind]['path']),
            kind=kind,
            identity=data[kind]['identity'],
            now=now,
            max_age=data[kind]['max_age'],
        )
        for kind in ('capture', 'backup')
    }
    result, status = run_persistent_cycle(
        state_path=Path(args.state),
        bounded_adapter=lambda item: bounded_sink(item, Path(args.sink), args.mode, args.timeout),
        event_context=evidence,
        now=now,
        max_attempts=data.get('max_attempts', 1),
        reminder_seconds=data['reminder_seconds'],
        path='synthetic',
        mount='synthetic',
        reserve_bytes=data['reserve_bytes'],
        reserve_inodes=data['reserve_inodes'],
        interval=1,
        warning_seconds=data['warning_seconds'],
        max_age_seconds=data['max_age_seconds'],
        collector=lambda *unused: next(samples),
        sleeper=lambda _: None,
        clock=lambda: now,
    )
    print(
        json.dumps(
            {
                'assessment': result,
                'evidence': evidence,
                'adapter_status': status,
                'operator_delivery_verified': False,
            },
            sort_keys=True,
        )
    )
    return 0 if status in ('accepted', 'suppressed') else 3


if __name__ == '__main__':
    raise SystemExit(main())
