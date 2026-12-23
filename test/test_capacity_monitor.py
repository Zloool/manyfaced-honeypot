"""Capacity warnings must use available bytes and measured consumption."""

from scripts.capacity_monitor import assess, assess_samples


def test_cli_uses_sustained_samples(monkeypatch, capsys):
    import json
    import sys

    from scripts import capacity_monitor

    readings = iter([200, 100, 198, 197, 196])
    monkeypatch.setattr(
        capacity_monitor.shutil,
        'disk_usage',
        lambda path: type('D', (), {'free': next(readings)})(),
    )
    monkeypatch.setattr(capacity_monitor.time, 'sleep', lambda seconds: None)
    timestamps = iter([0, 14400])
    monkeypatch.setattr(capacity_monitor.time, 'monotonic', lambda: next(timestamps))
    monkeypatch.setattr(
        sys,
        'argv',
        [
            'capacity_monitor',
            '.',
            '--reserve-bytes',
            '50',
            '--warning-hours',
            '24',
            '--interval-seconds',
            '3600',
        ],
    )
    assert capacity_monitor.main() == 0
    assert json.loads(capsys.readouterr().out)['sample_count'] == 5


def test_sustained_samples_resist_one_transient_drop():
    result = assess_samples([200, 100, 198, 197, 196], 3600, reserve=50, warning_hours=24)
    assert result['severity'] == 'ok'


def test_sustained_decline_warns_and_current_low_is_critical():
    result = assess_samples([200, 190, 180, 170, 160], 3600, reserve=100, warning_hours=8)
    assert result['severity'] == 'warning'
    result = assess_samples([200, 210, 220, 230, 99], 3600, reserve=100, warning_hours=8)
    assert result['severity'] == 'critical'


def test_invalid_sample_series_rejected():
    import pytest

    for samples in ([], [100], [100, -1]):
        with pytest.raises(ValueError):
            assess_samples(samples, 1, reserve=10, warning_hours=2)


def test_low_headroom_is_critical_even_when_percentage_is_not_known():
    result = assess(100, 95, 3600, reserve=100, warning_hours=24)
    assert result['severity'] == 'critical'


def test_growth_forecast_and_no_growth():
    assert assess(200, 150, 3600, reserve=100, warning_hours=2)['severity'] == 'warning'
    assert assess(150, 160, 3600, reserve=100, warning_hours=2)['severity'] == 'ok'


def test_invalid_sample_fails_closed():
    import pytest

    with pytest.raises(ValueError):
        assess(100, 100, 0, reserve=10, warning_hours=2)
