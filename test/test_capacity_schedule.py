"""Offline checks of inert systemd monitoring packaging."""

import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.capacity_schedule import render

ROOT = Path(__file__).resolve().parents[1]


def config():
    return dict(
        repository='/synthetic/repo space',
        python='/synthetic/python',
        path='/synthetic/data',
        mount='/synthetic',
        reserve_bytes=100,
        reserve_inodes=10,
        interval=5,
        warning_seconds=60,
        max_age_seconds=20,
        boot_delay=10,
        period=100,
    )


def test_templates_are_inert_and_render_quoted():
    service, timer = render(**config())
    assert 'WorkingDirectory="/synthetic/repo space"' in service
    assert '"/synthetic/python" -m scripts.capacity_service' in service
    assert 'OnBootSec=10s' in timer and 'OnUnitActiveSec=100s' in timer
    assert '[Install]' not in timer
    assert not list((ROOT / 'systemd').glob('manyfaced-capacity.timer'))


@pytest.mark.parametrize(
    'key,value',
    [
        ('path', ''),
        ('mount', 'relative'),
        ('python', '/tmp/$BAD'),
        ('repository', '/a\nExecStart=evil'),
        ('reserve_bytes', 0),
        ('interval', 30),
        ('period', 0),
    ],
)
def test_invalid_or_missing_configuration_rejected(key, value):
    values = config()
    values[key] = value
    with pytest.raises(ValueError):
        render(**values)


def test_systemd_specifiers_and_quotes_are_escaped():
    values = config()
    values['path'] = '/synthetic/a%"b\\c'
    service, _ = render(**values)
    assert '"/synthetic/a%%\\"b\\\\c"' in service


def test_rendered_command_reaches_monitor_with_synthetic_cycle(monkeypatch, capsys):
    from scripts import capacity_service

    service, _ = render(**config())
    command = next(
        line.removeprefix('ExecStart=')
        for line in service.splitlines()
        if line.startswith('ExecStart=')
    )
    args = shlex.split(command)
    received = {}

    def fake_cycle(**kwargs):
        received.update(kwargs)
        return {'severity': 'unknown'}, False

    monkeypatch.setattr(capacity_service, 'run_cycle', fake_cycle)
    monkeypatch.setattr(sys, 'argv', ['capacity_service', *args[3:]])
    assert capacity_service.main() == 3
    assert received['path'] == '/synthetic/data'
    assert received['reserve_bytes'] == 100
    assert '"delivery_confirmed": false' in capsys.readouterr().out


def test_monitor_cli_missing_config_fails_without_collection():
    result = subprocess.run(
        [sys.executable, '-m', 'scripts.capacity_service'],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert 'required' in result.stderr
    assert not result.stdout
