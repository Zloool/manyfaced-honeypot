"""Read-only, fail-closed host capacity snapshot; not a complete alerting service."""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime


def collect(path: str, mount: str, reserve: int, inode_reserve: int) -> dict:
    """Check a known host mount; a single sample cannot establish safety."""
    result = {
        'timestamp': datetime.now(UTC).isoformat(),
        'path': path,
        'expected_mount': mount,
        'severity': 'unknown',
        'trend': 'unknown',
        'inode_available': None,
    }
    try:
        if reserve <= 0 or inode_reserve <= 0:
            raise ValueError('reserves must be positive')
        resolved_path = os.path.realpath(path, strict=True)
        resolved_mount = os.path.realpath(mount, strict=True)
        if not os.path.ismount(resolved_mount):
            raise ValueError('expected mount is not a mount point')
        if os.path.commonpath([resolved_path, resolved_mount]) != resolved_mount:
            raise ValueError('path is not under expected mount')
        if os.stat(resolved_path).st_dev != os.stat(resolved_mount).st_dev:
            raise ValueError('path and expected mount are on different devices')
        stat = os.statvfs(resolved_path)
        if stat.f_frsize <= 0 or stat.f_blocks <= 0 or stat.f_bavail < 0:
            raise ValueError('invalid filesystem measurement')
        available = stat.f_bavail * stat.f_frsize
        inode_available = stat.f_favail if stat.f_files > 0 and stat.f_favail >= 0 else None
        result.update(
            available_bytes=available,
            total_bytes=stat.f_blocks * stat.f_frsize,
            inode_available=inode_available,
            reserve_bytes=reserve,
            reserve_inodes=inode_reserve,
            mount=resolved_mount,
        )
        if available <= reserve or (
            inode_available is not None and inode_available <= inode_reserve
        ):
            result['severity'] = 'critical'
        else:
            result['error'] = 'trend and independent operational signals unavailable'
    except (OSError, ValueError, AttributeError) as exc:
        result['error'] = f'capacity collection failed: {type(exc).__name__}'
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', help='host path to measure')
    parser.add_argument('--mount', required=True, help='expected host mount point')
    parser.add_argument('--reserve-bytes', type=int, required=True)
    parser.add_argument('--reserve-inodes', type=int, required=True)
    args = parser.parse_args(argv)
    if args.reserve_bytes <= 0 or args.reserve_inodes <= 0:
        parser.error('reserves must be positive')
    result = collect(args.path, args.mount, args.reserve_bytes, args.reserve_inodes)
    print(json.dumps(result, sort_keys=True))
    return {'critical': 2, 'unknown': 3}[result['severity']]


if __name__ == '__main__':
    raise SystemExit(main())
