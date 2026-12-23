"""Fail-closed capacity assessment primitives; delivery is explicitly injected."""

from __future__ import annotations

import argparse
import json
import math
import time
from collections.abc import Callable
from datetime import UTC, datetime

from pathlib import Path
from scripts.capacity_alert_state import deliver_alert
from scripts.host_capacity_snapshot import collect
from typing import Any


def evaluate(
    samples: list[dict[str, Any]],
    *,
    now: datetime,
    reserve_bytes: int,
    reserve_inodes: int,
    warning_seconds: float,
    max_age_seconds: float,
) -> dict[str, Any]:
    """Assess measurements, never equating capacity alone with operational health."""
    result: dict[str, Any] = {
        'severity': 'unknown',
        'seconds_to_reserve': None,
        'seconds_to_inode_reserve': None,
    }
    try:
        if (
            now.utcoffset() is None
            or isinstance(reserve_bytes, bool)
            or isinstance(reserve_inodes, bool)
            or not isinstance(reserve_bytes, int)
            or not isinstance(reserve_inodes, int)
            or reserve_bytes <= 0
            or reserve_inodes <= 0
            or not math.isfinite(warning_seconds)
            or warning_seconds <= 0
            or not math.isfinite(max_age_seconds)
            or max_age_seconds <= 0
            or not samples
        ):
            raise ValueError('missing or invalid policy or sample')
        latest = samples[-1]
        if latest.get('severity') == 'critical':
            return {'severity': 'critical', 'seconds_to_reserve': 0}
        available, inodes = latest['available_bytes'], latest['inode_available']
        if not isinstance(available, int) or isinstance(available, bool) or available < 0:
            raise ValueError('invalid bytes')
        if available <= reserve_bytes:
            return {'severity': 'critical', 'seconds_to_reserve': 0}
        if not isinstance(inodes, int) or isinstance(inodes, bool) or inodes < 0:
            raise ValueError('invalid inode measurement')
        if inodes <= reserve_inodes:
            return {'severity': 'critical', 'seconds_to_reserve': 0}
        if latest.get('severity') not in ('unknown', 'ok'):
            raise ValueError('collector error')
        if len(samples) < 2:
            raise ValueError('insufficient samples')
        previous = samples[-2]
        if previous.get('severity') not in ('unknown', 'ok'):
            raise ValueError('prior collector error')
        earlier = datetime.fromisoformat(previous['timestamp'])
        current = datetime.fromisoformat(latest['timestamp'])
        if earlier.utcoffset() is None or current.utcoffset() is None:
            raise ValueError('timestamps must be timezone aware')
        elapsed = (current - earlier).total_seconds()
        age = (now - current).total_seconds()
        if elapsed <= 0 or elapsed > max_age_seconds or age < 0 or age > max_age_seconds:
            raise ValueError('stale, future or nonmonotonic sample')
        if (
            not latest.get('path')
            or not latest.get('mount')
            or any(previous.get(key) != latest.get(key) for key in ('path', 'mount'))
        ):
            raise ValueError('mount identity changed')
        old = previous['available_bytes']
        if not isinstance(old, int) or isinstance(old, bool) or old < 0:
            raise ValueError('invalid prior measurement')
        old_inodes = previous['inode_available']
        if not isinstance(old_inodes, int) or isinstance(old_inodes, bool) or old_inodes < 0:
            raise ValueError('invalid prior inode measurement')
        rate = (old - available) / elapsed
        inode_rate = (old_inodes - inodes) / elapsed
        if rate > 0:
            result['seconds_to_reserve'] = (available - reserve_bytes) / rate
            if result['seconds_to_reserve'] <= warning_seconds:
                result['severity'] = 'warning'
        if inode_rate > 0:
            result['seconds_to_inode_reserve'] = (inodes - reserve_inodes) / inode_rate
            if result['seconds_to_inode_reserve'] <= warning_seconds:
                result['severity'] = 'warning'
        result['reason'] = 'capacity alone does not establish capture or backup health'
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        result['reason'] = f'unavailable or invalid signal: {type(exc).__name__}'
    return result


def notify(result: dict[str, Any], adapter: Callable[[dict[str, Any]], bool] | None) -> bool:
    """Delivery is successful only when an explicit adapter confirms acceptance."""
    if adapter is None:
        return False
    try:
        return adapter(result) is True
    except Exception:
        return False


def run_cycle(
    *,
    path: str,
    mount: str,
    reserve_bytes: int,
    reserve_inodes: int,
    interval: float,
    warning_seconds: float,
    max_age_seconds: float,
    collector: Callable[..., dict[str, Any]] = collect,
    sleeper: Callable[[float], None] = time.sleep,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    adapter: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Collect a bounded pair; immediate critical signals do not wait."""
    try:
        if not math.isfinite(interval) or interval <= 0 or interval > max_age_seconds:
            raise ValueError('invalid sampling interval')
        first = collector(path, mount, reserve_bytes, reserve_inodes)
        if first.get('severity') == 'critical':
            result = {'severity': 'critical', 'reason': 'collector reserve breach'}
        else:
            sleeper(interval)
            second = collector(path, mount, reserve_bytes, reserve_inodes)
            result = evaluate(
                [first, second],
                now=clock(),
                reserve_bytes=reserve_bytes,
                reserve_inodes=reserve_inodes,
                warning_seconds=warning_seconds,
                max_age_seconds=max_age_seconds,
            )
    except Exception as exc:
        result = {'severity': 'unknown', 'reason': f'collection failed: {type(exc).__name__}'}
    return result, notify(result, adapter)


def run_persistent_cycle(
    *,
    state_path: Path,
    bounded_adapter: Callable[[dict[str, Any]], bool],
    event_context: dict[str, Any],
    now: datetime,
    max_attempts: int,
    reminder_seconds: float,
    **cycle_args: Any,
) -> tuple[dict[str, Any], str]:
    """Run one assessment and serialize alert decisions; adapter must enforce its bound."""
    status = 'failed'

    def dispatch(result: dict[str, Any]) -> bool:
        nonlocal status
        status = deliver_alert(
            state_path,
            {**result, 'evidence': event_context},
            now=now,
            adapter=bounded_adapter,
            max_attempts=max_attempts,
            reminder_seconds=reminder_seconds,
        )
        return status == 'accepted'

    result, _ = run_cycle(**cycle_args, adapter=dispatch)
    return result, status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--path', required=True)
    parser.add_argument('--mount', required=True)
    parser.add_argument('--reserve-bytes', type=int, required=True)
    parser.add_argument('--reserve-inodes', type=int, required=True)
    parser.add_argument('--interval', type=float, required=True)
    parser.add_argument('--warning-seconds', type=float, required=True)
    parser.add_argument('--max-age-seconds', type=float, required=True)
    parser.add_argument('--state', required=True)
    parser.add_argument('--max-attempts', type=int, default=2)
    parser.add_argument('--reminder-seconds', type=float, default=60)
    parser.add_argument('--adapter-timeout', type=float, default=2)
    parser.add_argument('--synthetic-fixture')
    parser.add_argument('--synthetic-sink')
    parser.add_argument('--synthetic-mode', choices=('accept', 'fail', 'hang'), default='accept')
    args = parser.parse_args(argv)
    # No operational collector, evidence verifier or notification route is enabled.
    # Reject before collection or state writes, rather than reporting stdout as delivery.
    if not args.synthetic_fixture or not args.synthetic_sink:
        parser.error(
            'operational monitoring disabled; explicit synthetic fixture and sink required'
        )
    if (
        not 1 <= args.max_attempts <= 10
        or not math.isfinite(args.reminder_seconds)
        or args.reminder_seconds <= 0
        or not math.isfinite(args.adapter_timeout)
        or not 0 < args.adapter_timeout <= 30
    ):
        parser.error('invalid bounded delivery policy')
    from scripts.capacity_synthetic import bounded_sink, load_fixture

    try:
        now, evidence, collector = load_fixture(Path(args.synthetic_fixture))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(
            json.dumps(
                {
                    'assessment': {'severity': 'unknown'},
                    'adapter_status': 'failed',
                    'synthetic_only': True,
                    'delivery_attempts': 0,
                    'reason': f'invalid synthetic fixture: {type(exc).__name__}',
                    'operator_delivery_verified': False,
                },
                sort_keys=True,
            )
        )
        return 3
    attempts = 0

    def adapter(event: dict[str, Any]) -> bool:
        nonlocal attempts
        attempts += 1
        return bounded_sink(
            event, Path(args.synthetic_sink), args.synthetic_mode, args.adapter_timeout
        )

    result, status = run_persistent_cycle(
        state_path=Path(args.state),
        bounded_adapter=adapter,
        event_context=evidence,
        now=now,
        max_attempts=args.max_attempts,
        reminder_seconds=args.reminder_seconds,
        path=args.path,
        mount=args.mount,
        reserve_bytes=args.reserve_bytes,
        reserve_inodes=args.reserve_inodes,
        interval=args.interval,
        warning_seconds=args.warning_seconds,
        max_age_seconds=args.max_age_seconds,
        collector=collector,
        sleeper=lambda _: None,
        clock=lambda: now,
    )
    print(
        json.dumps(
            {
                'assessment': result,
                'evidence': evidence,
                'adapter_status': status,
                'delivery_attempts': attempts,
                'synthetic_only': True,
                'operator_delivery_verified': False,
            },
            sort_keys=True,
        )
    )
    # Acceptance only acknowledges a local synthetic sink, never operator receipt.
    return 0 if status in ('accepted', 'suppressed') else 3


if __name__ == '__main__':
    raise SystemExit(main())
