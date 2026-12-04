"""Render inert systemd capacity templates; never install or enable units.

The monitor CLI requires explicit synthetic sources and a local sink; operational
adapters remain disabled. Rendered units are not ready-to-enable monitoring.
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
    state: str,
    synthetic_fixture: str | None = None,
    synthetic_sink: str | None = None,
    synthetic_mode: str = 'accept',
    adapter_timeout: int = 2,
    max_attempts: int = 2,
    reminder_seconds: int = 60,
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
        '@STATE@': _path(state),
        '@ADAPTER_TIMEOUT@': _positive(adapter_timeout),
        '@MAX_ATTEMPTS@': _positive(max_attempts),
        '@REMINDER@': _positive(reminder_seconds),
    }
    if adapter_timeout > 30 or max_attempts > 10:
        raise ValueError('delivery policy exceeds bounds')
    if bool(synthetic_fixture) != bool(synthetic_sink):
        raise ValueError('synthetic fixture and sink must be supplied together')
    if synthetic_mode not in ('accept', 'fail', 'hang'):
        raise ValueError('invalid synthetic mode')
    replacements['@SYNTHETIC@'] = (
        f' --synthetic-fixture {_path(synthetic_fixture)}'
        f' --synthetic-sink {_path(synthetic_sink)} --synthetic-mode {synthetic_mode}'
        if synthetic_fixture and synthetic_sink
        else ''
    )
    if interval > max_age_seconds:
        raise ValueError('sampling interval exceeds maximum age')
    outputs = []
    for name in ('manyfaced-capacity.service.in', 'manyfaced-capacity.timer.in'):
        text = (_TEMPLATES / name).read_text(encoding='utf-8')
        for placeholder, value in replacements.items():
            text = text.replace(placeholder, value)
        outputs.append(text)
    return outputs[0], outputs[1]
