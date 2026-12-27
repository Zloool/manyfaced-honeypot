"""Regression guard for issue #773.

Dependabot's pip ecosystem edits version bounds in pyproject.toml but never
re-resolves the lockfile, so every dependency PR failed CI's `uv sync
--locked` gate ("The lockfile at `uv.lock` needs to be updated, but
`--locked` was provided"). The `uv-relock.yml` workflow closes that gap: on
any same-repo PR that changes pyproject.toml it runs `uv lock` against the PR
head branch and pushes the regenerated uv.lock back, so the normal CI gates
re-run against a consistent lockfile.

These tests fail if the workflow is removed or rewired in a way that breaks
that guarantee: missing push permission, wrong trigger, fork PRs, or a
setup-uv pin that drifts from ci.yml.
"""

from __future__ import annotations

import pathlib

import pytest
import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RELOCK_YML = REPO_ROOT / '.github' / 'workflows' / 'uv-relock.yml'
CI_YML = REPO_ROOT / '.github' / 'workflows' / 'ci.yml'


def _load(path: pathlib.Path) -> dict:
    with path.open(encoding='utf-8') as fh:
        return yaml.safe_load(fh)


def _relock_workflow() -> dict:
    assert RELOCK_YML.is_file(), (
        'uv-relock.yml is missing: Dependabot PRs would fail the '
        '`uv sync --locked` CI gate again (issue #773)'
    )
    return _load(RELOCK_YML)


@pytest.fixture(scope='module')
def relock() -> dict:
    return _relock_workflow()


def _triggers(workflow: dict) -> dict:
    # PyYAML (YAML 1.1) parses the bare `on:` key as boolean True.
    return workflow.get('on') or workflow.get(True) or {}


def _single_job(workflow: dict) -> dict:
    jobs = workflow.get('jobs', {})
    assert jobs, 'workflow must define at least one job'
    return next(iter(jobs.values()))


def test_pull_request_trigger_on_pyproject(relock: dict) -> None:
    pr = _triggers(relock).get('pull_request')
    assert pr is not None, 'workflow must trigger on pull_request events'
    assert 'master' in pr.get('branches', []), 'must cover the default branch'
    assert 'pyproject.toml' in pr.get('paths', []), (
        'the paths filter must watch the manifest Dependabot edits'
    )


def test_workflow_can_push(relock: dict) -> None:
    perms = _single_job(relock).get('permissions', {})
    assert perms.get('contents') == 'write', (
        'the relock job must have contents:write to push the regenerated lock'
    )


def test_same_repo_prs_only(relock: dict) -> None:
    cond = _single_job(relock).get('if', '')
    assert 'head.repo.full_name' in cond and 'github.repository' in cond, (
        'fork PRs get a read-only token and untrusted manifests; the job '
        'must be limited to same-repo PRs'
    )


def test_job_relocks_and_pushes_pr_head(relock: dict) -> None:
    steps = [s for s in _single_job(relock).get('steps', []) if isinstance(s, dict)]
    checkouts = [s for s in steps if 'actions/checkout' in str(s.get('uses', ''))]
    assert checkouts, 'job must check out the PR head branch'
    assert checkouts[0].get('with', {}).get('ref') == '${{ github.head_ref }}', (
        'must check out the PR head branch, not the default merge ref'
    )
    runs = '\n'.join(str(s.get('run', '')) for s in steps)
    assert 'uv lock' in runs, 'job must re-resolve the lockfile'
    assert 'git push' in runs, 'job must push the regenerated lockfile back to the PR'
    assert 'uv.lock' in runs


def test_setup_uv_pin_matches_ci(relock: dict) -> None:
    """The regenerated lock must be written by the same uv CI consumes."""

    def setup_uv_uses(workflow: dict) -> set[str]:
        steps = [
            s
            for job in workflow.get('jobs', {}).values()
            for s in job.get('steps', [])
            if isinstance(s, dict)
        ]
        return {str(s['uses']) for s in steps if 'setup-uv' in str(s.get('uses', ''))}

    assert setup_uv_uses(_load(CI_YML)) == setup_uv_uses(relock), (
        'uv-relock.yml and ci.yml must pin the same setup-uv version; '
        'dependabot bumps both references together'
    )
