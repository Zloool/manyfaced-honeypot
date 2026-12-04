"""Explicit synthetic sources and bounded local sink; no operational adapters.

The compatibility CLI delegates to the scheduler's real capacity_service entrypoint.
Fixture evidence is a caller assertion only, never production provenance verification.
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


def load_fixture(path: Path):
    """Inject deterministic, finite samples and explicitly synthetic evidence."""
    data = json.loads(path.read_text(encoding='utf-8'))
    now = datetime.fromisoformat(data['now'])
    if now.utcoffset() is None:
        raise ValueError('fixture time must have a timezone')
    if not isinstance(data['samples'], list):
        raise TypeError('fixture samples must be a list')
    samples = iter(data['samples'])
    evidence = {}
    for kind in ('capture', 'backup'):
        spec = data.get(kind)
        evidence[kind] = {'status': 'unknown', 'kind': kind}
        if isinstance(spec, dict):
            try:
                evidence[kind] = read_evidence(
                    Path(spec['path']),
                    kind=kind,
                    identity=spec['identity'],
                    now=now,
                    max_age=spec['max_age'],
                    verify=lambda *_: True,
                )
            except (KeyError, TypeError, ValueError):
                pass
    return now, evidence, lambda *unused: next(samples)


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
    from scripts.capacity_service import main as service_main

    data = json.loads(Path(args.fixture).read_text(encoding='utf-8'))
    options = {
        'path': 'synthetic',
        'mount': 'synthetic',
        'interval': 1,
        'reserve-bytes': data['reserve_bytes'],
        'reserve-inodes': data['reserve_inodes'],
        'warning-seconds': data['warning_seconds'],
        'max-age-seconds': data['max_age_seconds'],
        'reminder-seconds': data['reminder_seconds'],
        'max-attempts': data.get('max_attempts', 1),
        'state': args.state,
        'synthetic-fixture': args.fixture,
        'synthetic-sink': args.sink,
        'synthetic-mode': args.mode,
        'adapter-timeout': args.timeout,
    }
    return service_main(
        [part for key, value in options.items() for part in (f'--{key}', str(value))]
    )


if __name__ == '__main__':
    raise SystemExit(main())
