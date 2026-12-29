"""Typed environment variable access for prooft and its CI scripts.

This module is the single authorized boundary for ``os.environ`` reads and
child-process environment construction. Every key is declared in ``EnvKey``
and catalogued in ``docs/env.json``.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
import os

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off", ""})


class EnvKey(Enum):
    BASE_SHA = "BASE_SHA"
    CI = "CI"
    CI_OK_NEEDS_JSON = "CI_OK_NEEDS_JSON"
    EVENT_NAME = "EVENT_NAME"
    FORK = "FORK"
    GITHUB_ACTIONS = "GITHUB_ACTIONS"
    GITHUB_OUTPUT = "GITHUB_OUTPUT"
    GITHUB_REF = "GITHUB_REF"
    GITHUB_REPOSITORY = "GITHUB_REPOSITORY"
    GITHUB_REPOSITORY_ID = "GITHUB_REPOSITORY_ID"
    GITHUB_SHA = "GITHUB_SHA"
    GITHUB_TOKEN = "GITHUB_TOKEN"
    GITHUB_WORKFLOW_REF = "GITHUB_WORKFLOW_REF"
    GIT_INDEX_FILE = "GIT_INDEX_FILE"
    HEAD_SHA = "HEAD_SHA"
    PR_AUTHOR_ASSOCIATION = "PR_AUTHOR_ASSOCIATION"
    PR_TITLE = "PR_TITLE"
    PYTHONPATH = "PYTHONPATH"
    QUEUE_REF = "QUEUE_REF"
    REPO_PRIVATE = "REPO_PRIVATE"
    REPOSITORY = "REPOSITORY"
    RUNNER_TEMP = "RUNNER_TEMP"
    SOLDR_PORCELAIN = "SOLDR_PORCELAIN"


def parse_bool(raw: str | None, *, default: bool = False) -> bool:
    """Canonical boolean environment value parser."""
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUTHY:
        return True
    if normalized in _FALSY:
        return default if normalized == "" else False
    return False


def get_str(
    key: EnvKey,
    default: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str | None:
    source = os.environ if env is None else env
    return source.get(key.value, default)


def get_str_or(
    key: EnvKey,
    default: str = "",
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    source = os.environ if env is None else env
    value = source.get(key.value)
    return default if value is None else value


def require(
    key: EnvKey,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    source = os.environ if env is None else env
    return source[key.value]


def flag(
    key: EnvKey,
    *,
    default: bool = False,
    env: Mapping[str, str] | None = None,
) -> bool:
    return parse_bool(get_str(key, env=env), default=default)


def child_env(overrides: Mapping[EnvKey, str]) -> dict[str, str]:
    """Build a child-process environment dict with typed key overrides."""
    merged = dict(os.environ)
    for key, value in overrides.items():
        merged[key.value] = value
    return merged
