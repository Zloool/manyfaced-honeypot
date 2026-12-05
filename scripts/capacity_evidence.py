"""Read explicit evidence documents without inferring production coverage."""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any


def read_evidence(
    path: Path,
    *,
    kind: str,
    identity: str,
    now: datetime,
    max_age: float,
    verify: Callable[[Path, dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Require explicit provenance verification; fixture trust is not production proof."""
    unknown: dict[str, Any] = {'status': 'unknown', 'kind': kind}
    try:
        if kind not in ('capture', 'backup') or not identity or now.utcoffset() is None:
            return unknown
        if not math.isfinite(max_age) or max_age <= 0:
            return unknown
        with path.open(encoding='utf-8') as source:
            data = json.load(source)
        if (
            not isinstance(data, dict)
            or data.get('kind') != kind
            or data.get('identity') != identity
        ):
            return unknown
        if verify is None or verify(path, data) is not True:
            return unknown
        timestamp = datetime.fromisoformat(data['timestamp'])
        if timestamp.utcoffset() is None:
            return unknown
        age = (now - timestamp).total_seconds()
        if age < 0 or age > max_age or data.get('status') not in ('ok', 'failed'):
            return unknown
        return {
            'status': data['status'],
            'kind': kind,
            'identity': identity,
            'timestamp': data['timestamp'],
        }
    except Exception:
        return unknown
