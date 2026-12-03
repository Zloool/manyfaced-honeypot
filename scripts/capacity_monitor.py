"""Read-only filesystem capacity check; run on the host holding PostgreSQL data."""

from __future__ import annotations

import argparse
import itertools
import json
import math
import shutil
import statistics
import time


def assess(
    previous: int, current: int, seconds: float, *, reserve: int, warning_hours: float
) -> dict:
    """Compare usable bytes and the observed rate against an operator-set reserve."""
    if (
        previous < 0
        or current < 0
        or not math.isfinite(seconds)
        or seconds <= 0
        or reserve <= 0
        or not math.isfinite(warning_hours)
        or warning_hours <= 0
    ):
        raise ValueError('samples, interval, reserve and warning horizon must be valid')
    consumed_per_second = max(0.0, (previous - current) / seconds)
    hours_to_reserve = (
        max(0.0, (current - reserve) / consumed_per_second / 3600) if consumed_per_second else None
    )
    severity = (
        'critical'
        if current <= reserve
        else (
            'warning'
            if hours_to_reserve is not None and hours_to_reserve <= warning_hours
            else 'ok'
        )
    )
    return {
        'severity': severity,
        'available_bytes': current,
        'reserve_bytes': reserve,
        'consumed_bytes_per_second': consumed_per_second,
        'hours_to_reserve': hours_to_reserve,
    }


def assess_samples(
    samples: list[int], seconds: float, *, reserve: int, warning_hours: float
) -> dict:
    """Use median adjacent consumption; always check the latest absolute reserve."""
    if (
        len(samples) < 2
        or any(sample < 0 for sample in samples)
        or not math.isfinite(seconds)
        or seconds <= 0
        or reserve <= 0
        or not math.isfinite(warning_hours)
        or warning_hours <= 0
    ):
        raise ValueError('invalid capacity samples or thresholds')
    rate = max(0.0, statistics.median(a - b for a, b in itertools.pairwise(samples)) / seconds)
    current = samples[-1]
    hours = max(0.0, (current - reserve) / rate / 3600) if rate else None
    severity = (
        'critical'
        if current <= reserve
        else ('warning' if hours is not None and hours <= warning_hours else 'ok')
    )
    return {
        'severity': severity,
        'available_bytes': current,
        'reserve_bytes': reserve,
        'consumed_bytes_per_second': rate,
        'hours_to_reserve': hours,
        'sample_count': len(samples),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', help='host path on the database filesystem')
    parser.add_argument('--reserve-bytes', type=int, required=True)
    parser.add_argument('--warning-hours', type=float, required=True)
    parser.add_argument('--interval-seconds', type=float, default=60)
    args = parser.parse_args()
    if args.interval_seconds <= 0 or args.reserve_bytes <= 0 or args.warning_hours <= 0:
        parser.error('interval, reserve and warning horizon must be positive')
    samples = [shutil.disk_usage(args.path).free]
    start = time.monotonic()
    for _ in range(4):
        if samples[-1] <= args.reserve_bytes:
            break
        time.sleep(args.interval_seconds)
        samples.append(shutil.disk_usage(args.path).free)
    if len(samples) == 1:
        result = assess(
            samples[0], samples[0], 1, reserve=args.reserve_bytes, warning_hours=args.warning_hours
        )
    else:
        result = assess_samples(
            samples,
            (time.monotonic() - start) / (len(samples) - 1),
            reserve=args.reserve_bytes,
            warning_hours=args.warning_hours,
        )
    print(json.dumps(result, sort_keys=True))
    return {'ok': 0, 'warning': 1, 'critical': 2}[result['severity']]


if __name__ == '__main__':
    raise SystemExit(main())
