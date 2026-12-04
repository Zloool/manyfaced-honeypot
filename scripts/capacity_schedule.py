"""Render inert systemd capacity templates; never install or enable units.

The monitor CLI has no alert adapter and always returns nonzero. Rendered units
are for offline review only, not a ready-to-enable monitoring service.
"""

from pathlib import Path, PurePosixPath


_TEMPLATES = Path(__file__).resolve().parent.parent / 'systemd'


def _path(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or not PurePosixPath(value).is_absolute()
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        or '$' in value
        or '@' in value
    ):
        raise ValueError('an absolute, literal systemd path is required')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%') + '"'


def _positive(value: int) -> str:
    if type(value) is not int or value <= 0:
        raise ValueError('positive integer required')
    return str(value)


def render(
    *,
    repository: str,
    python: str,
    path: str,
    mount: str,
    reserve_bytes: int,
    reserve_inodes: int,
    interval: int,
    warning_seconds: int,
    max_age_seconds: int,
    boot_delay: int,
    period: int,
) -> tuple[str, str]:
    """Return review-only service and timer contents after validating all inputs."""
    replacements = {
        '@REPOSITORY@': _path(repository),
        '@PYTHON@': _path(python),
        '@PATH@': _path(path),
        '@MOUNT@': _path(mount),
        '@BYTES@': _positive(reserve_bytes),
        '@INODES@': _positive(reserve_inodes),
        '@INTERVAL@': _positive(interval),
        '@WARNING@': _positive(warning_seconds),
        '@MAXAGE@': _positive(max_age_seconds),
        '@BOOT_DELAY@': _positive(boot_delay),
        '@PERIOD@': _positive(period),
    }
    if interval > max_age_seconds:
        raise ValueError('sampling interval exceeds maximum age')
    outputs = []
    for name in ('manyfaced-capacity.service.in', 'manyfaced-capacity.timer.in'):
        text = (_TEMPLATES / name).read_text(encoding='utf-8')
        for placeholder, value in replacements.items():
            text = text.replace(placeholder, value)
        outputs.append(text)
    return outputs[0], outputs[1]
