"""Guardrails for typed environment access, docs/env.json parity, and CI sign gating."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import cast

from prooft import _env
from prooft._env import EnvKey
from tests.test_ci_scripts import ci_ok, needs

ROOT = Path(__file__).resolve().parents[1]
_RAW_ENV_ATTRS = frozenset({"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv"})


def test_no_raw_os_env_calls_outside_env_adapter() -> None:
    offenders: list[str] = []
    targets: list[Path] = [
        *sorted((ROOT / "src" / "prooft").rglob("*.py")),
        *sorted((ROOT / "ci").rglob("*.py")),
        ROOT / "ci.py",
    ]
    for path in targets:
        if path == ROOT / "src" / "prooft" / "_env.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
                and node.attr in _RAW_ENV_ATTRS
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: os.{node.attr}")
            if isinstance(node, ast.ImportFrom) and node.module == "os":
                for alias in node.names:
                    if alias.name in _RAW_ENV_ATTRS:
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: from os import {alias.name}")
    assert not offenders, f"raw env access outside src/prooft/_env.py: {offenders}"


def test_docs_env_json_matches_env_key_enum() -> None:
    catalog: object = json.loads((ROOT / "docs" / "env.json").read_text(encoding="utf-8"))
    assert isinstance(catalog, list)
    json_names: set[str] = set()
    for entry in cast(list[object], catalog):
        assert isinstance(entry, dict)
        name = cast(dict[object, object], entry).get("name")
        assert isinstance(name, str)
        json_names.add(name)
    enum_names = {key.value for key in EnvKey}
    assert json_names == enum_names


def test_parse_bool_canonical_values() -> None:
    for truthy in ("1", "true", "TRUE", "yes", "on", " True "):
        assert _env.parse_bool(truthy) is True
    for falsy in ("0", "false", "FALSE", "no", "off", "", None, "invalid"):
        assert _env.parse_bool(falsy) is False
    assert _env.parse_bool(None, default=True) is True


def test_ci_ok_can_sign_only_on_public_main_push_with_all_lanes_green() -> None:
    all_green: dict[str, dict[str, object]] = {
        **needs("success"),
        "test-linux-x64": {"result": "success", "outputs": {}},
    }
    assert ci_ok.can_sign(
        all_green,
        event_name="push",
        git_ref="refs/heads/main",
        repo_private=False,
        problems=[],
    )
    assert not ci_ok.can_sign(
        all_green,
        event_name="pull_request",
        git_ref="refs/heads/main",
        repo_private=False,
        problems=[],
    )
    assert not ci_ok.can_sign(
        all_green,
        event_name="push",
        git_ref="refs/heads/main",
        repo_private=True,
        problems=[],
    )
    skipped_fast: dict[str, dict[str, object]] = {
        **needs("skipped", skip_fast="true"),
        "test-linux-x64": {"result": "success", "outputs": {}},
    }
    assert not ci_ok.can_sign(
        skipped_fast,
        event_name="push",
        git_ref="refs/heads/main",
        repo_private=False,
        problems=[],
    )
