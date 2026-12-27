"""Regression guard for issue #774.

The `dev` extra used to declare all dev dependencies on a single line, so
every Dependabot dev bump rewrote that same line: merging one dev PR made
every other open dev PR conflict with master. Each dependency now sits on
its own line (PEP 621 permits multi-line lists), so bumps touch disjoint
lines and cannot collide.

This test fails if two or more dev requirements ever share a line again —
including via a squash-merge or manual edit that collapses the list back.
"""

from __future__ import annotations

import pathlib
import tomllib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PYPROJECT = REPO_ROOT / 'pyproject.toml'


def _dev_requirements() -> list[str]:
    with PYPROJECT.open('rb') as fh:
        data = tomllib.load(fh)
    dev = data['project']['optional-dependencies']['dev']
    assert isinstance(dev, list) and dev, (
        'the dev extra must remain a non-empty list of requirements'
    )
    return dev


def _dev_block_lines() -> list[str]:
    lines = PYPROJECT.read_text(encoding='utf-8').splitlines()
    start: int | None = None
    for i, line in enumerate(lines):
        if line.strip().startswith('dev = ['):
            start = i
            break
    assert start is not None, (
        'could not find the dev = [...] entry in pyproject.toml; if the dev '
        'extra moved, update this guard (issue #774)'
    )
    block: list[str] = []
    for line in lines[start:]:
        block.append(line)
        if ']' in line:
            break
    return block


def test_each_dev_requirement_owns_its_line() -> None:
    reqs = _dev_requirements()
    for line in _dev_block_lines():
        hits = [req for req in reqs if f'"{req}"' in line]
        assert len(hits) <= 1, (
            'dev requirements share a line, so every Dependabot dev bump '
            'will conflict with every other dev PR (issue #774): '
            f'{hits} on line: {line.strip()!r}'
        )
