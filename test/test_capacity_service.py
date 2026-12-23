from datetime import UTC, datetime, timedelta

from scripts.capacity_service import evaluate, notify, run_cycle

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def sample(seconds, available=200, inodes=100, severity='unknown'):
    return {
        'timestamp': (NOW + timedelta(seconds=seconds)).isoformat(),
        'available_bytes': available,
        'inode_available': inodes,
        'severity': severity,
        'path': '/data',
        'mount': '/',
    }


def evaluate_samples(samples, **kwargs):
    return evaluate(
        samples,
        now=NOW + timedelta(seconds=60),
        reserve_bytes=100,
        reserve_inodes=10,
        warning_seconds=600,
        max_age_seconds=90,
        **kwargs,
    )


def test_critical_single_sample_is_immediate():
    assert evaluate_samples([sample(60, available=100)])['severity'] == 'critical'
    assert evaluate_samples([sample(60, inodes=10)])['severity'] == 'critical'


def test_freshness_and_missing_signals_fail_closed():
    assert evaluate_samples([])['severity'] == 'unknown'
    assert evaluate_samples([sample(-100), sample(60)])['severity'] == 'unknown'
    assert evaluate_samples([sample(0), sample(60, inodes=None)])['severity'] == 'unknown'
    assert evaluate_samples([sample(0), sample(60)])['severity'] == 'unknown'


def test_trend_warns_and_never_infers_unbounded_safety():
    result = evaluate_samples([sample(0, 300), sample(60, 200)])
    assert result['severity'] == 'warning'
    assert result['seconds_to_reserve'] == 60
    assert evaluate_samples([sample(0, 200), sample(60, 220)])['severity'] == 'unknown'


def test_future_or_changed_mount_is_unknown():
    assert evaluate_samples([sample(0), sample(61)])['severity'] == 'unknown'
    changed = sample(60)
    changed['mount'] = '/other'
    assert evaluate_samples([sample(0), changed])['severity'] == 'unknown'


def test_alert_adapter_success_failure_and_no_implicit_delivery():
    result = {'severity': 'critical'}
    assert notify(result, None) is False
    sent = []
    assert notify(result, lambda event: sent.append(event) or True) is True
    assert sent == [result]
    assert notify(result, lambda event: False) is False

    def broken(event):
        raise RuntimeError('unavailable')

    assert notify(result, broken) is False


def test_run_cycle_immediate_critical_and_collector_failure():
    params = dict(
        path='/data',
        mount='/',
        reserve_bytes=100,
        reserve_inodes=10,
        interval=60,
        warning_seconds=600,
        max_age_seconds=90,
    )
    events = []
    result, delivered = run_cycle(
        **params,
        collector=lambda *args: sample(0, 50, severity='critical'),
        sleeper=lambda _: (_ for _ in ()).throw(AssertionError()),
        adapter=lambda event: events.append(event) or True,
    )
    assert result['severity'] == 'critical' and delivered and events

    def failed(*args):
        raise OSError('unavailable')

    result, delivered = run_cycle(**params, collector=failed)
    assert result['severity'] == 'unknown' and not delivered


def test_run_cycle_synthetic_scheduler_invocation():
    samples = iter([sample(0, 300), sample(60, 200)])
    result, delivered = run_cycle(
        path='/data',
        mount='/',
        reserve_bytes=100,
        reserve_inodes=10,
        interval=60,
        warning_seconds=600,
        max_age_seconds=90,
        collector=lambda *args: next(samples),
        sleeper=lambda _: None,
        clock=lambda: NOW + timedelta(seconds=60),
        adapter=lambda event: True,
    )
    assert result['severity'] == 'warning' and delivered
