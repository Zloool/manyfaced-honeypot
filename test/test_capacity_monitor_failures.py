"""Synthetic capacity checks never infer safety from missing evidence."""

import json
from types import SimpleNamespace

import pytest

from scripts import host_capacity_snapshot as monitor


@pytest.fixture(autouse=True)
def mock_mount(monkeypatch):
    monkeypatch.setattr(monitor.os.path, 'ismount', lambda _: True)


def test_snapshot_reserve_and_unknown_inode(monkeypatch, tmp_path):
    monkeypatch.setattr(
        monitor.os,
        'statvfs',
        lambda _: SimpleNamespace(
            f_frsize=1,
            f_blocks=1000,
            f_bavail=100,
            f_files=0,
            f_favail=0,
        ),
        raising=False,
    )
    result = monitor.collect(str(tmp_path), str(tmp_path), 100, 10)
    assert result['severity'] == 'critical'
    assert result['inode_available'] is None


def test_wrong_mount_and_collection_failure_are_unknown(monkeypatch, tmp_path):
    result = monitor.collect(str(tmp_path), str(tmp_path / 'missing'), 100, 10)
    assert result['severity'] == 'unknown'
    monkeypatch.setattr(
        monitor.os, 'statvfs', lambda _: (_ for _ in ()).throw(PermissionError()), raising=False
    )
    assert monitor.collect(str(tmp_path), str(tmp_path), 100, 10)['severity'] == 'unknown'


def test_inode_boundary_and_no_trend_is_unknown(monkeypatch, tmp_path):
    monkeypatch.setattr(
        monitor.os,
        'statvfs',
        lambda _: SimpleNamespace(
            f_frsize=1,
            f_blocks=1000,
            f_bavail=500,
            f_files=100,
            f_favail=10,
        ),
        raising=False,
    )
    assert monitor.collect(str(tmp_path), str(tmp_path), 100, 10)['severity'] == 'critical'
    assert monitor.collect(str(tmp_path), str(tmp_path), 100, 9)['severity'] == 'unknown'


def test_cli_failure_is_json_and_nonzero(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        monitor.os, 'statvfs', lambda _: (_ for _ in ()).throw(OSError()), raising=False
    )
    rc = monitor.main(
        [
            str(tmp_path),
            '--mount',
            str(tmp_path),
            '--reserve-bytes',
            '100',
            '--reserve-inodes',
            '10',
        ]
    )
    assert rc != 0
    assert json.loads(capsys.readouterr().out)['severity'] == 'unknown'


@pytest.mark.parametrize('value', ['nan', 'inf', '-1', '0'])
def test_invalid_reserve_rejected(value):
    with pytest.raises(SystemExit):
        monitor.main(['.', '--mount', '.', '--reserve-bytes', value, '--reserve-inodes', '1'])
