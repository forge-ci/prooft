"""The workflow's own scripts: CI OK's skip crediting and verify's base-only judging."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import ModuleType

import pytest

from prooft.policy import Policy
from prooft.repo import Repo
from prooft.sim.github import FakeGitHub
from tests.conftest import commit

ROOT = Path(__file__).resolve().parents[1]

REAL_JOBS_POLICY = """\
version: 1
lanes:
  lint: {max-age-hours: 24}
gates:
  python/all/lint: {lane: lint}
  python/linux-x64/test: {lane: tests}
jobs:
  ci.yml:fast: [python/all/lint]
  ci.yml:test-linux-x64: [python/linux-x64/test]
"""


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "ci" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ci_ok = load("ci_ok")
verify_script = load("verify")


def needs(fast: str, skip_fast: str = "false") -> dict[str, dict[str, object]]:
    plan = json.dumps({"run_fast": skip_fast != "true", "run_test_linux_x64": True}, separators=(",", ":"))
    return {
        "verify": {"result": "success", "outputs": {"plan": plan}},
        "fast": {"result": fast, "outputs": {}},
    }


def test_ci_ok_green_when_all_succeed() -> None:
    assert ci_ok.judge(needs("success")) == []


def test_ci_ok_credits_only_verified_skips() -> None:
    assert ci_ok.judge(needs("skipped", skip_fast="true")) == []
    assert ci_ok.judge(needs("skipped", skip_fast="false")) == ["fast: skipped"]


def test_ci_ok_fails_closed_on_malformed_verify_plan() -> None:
    bad_needs: dict[str, dict[str, object]] = {
        "verify": {"result": "success", "outputs": {"plan": "{not-json"}},
        "fast": {"result": "skipped", "outputs": {}},
    }
    assert ci_ok.judge(bad_needs) == ["fast: skipped"]


def test_ci_ok_legacy_skip_fallback_when_plan_absent() -> None:
    legacy_needs: dict[str, dict[str, object]] = {
        "verify": {"result": "success", "outputs": {"skip_fast": "true"}},
        "fast": {"result": "skipped", "outputs": {}},
    }
    assert ci_ok.judge(legacy_needs) == []


def test_ci_ok_emits_typed_plan_json(tmp_path: Path) -> None:
    out = tmp_path / "github_output"
    out.write_text("")
    all_green: dict[str, dict[str, object]] = {
        **needs("success"),
        "test-linux-x64": {"result": "success", "outputs": {}},
    }
    env = {
        **os.environ,
        "CI_OK_NEEDS_JSON": json.dumps(all_green),
        "EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/main",
        "REPO_PRIVATE": "false",
        "GITHUB_OUTPUT": str(out),
    }
    subprocess.run([sys.executable, str(ROOT / "ci" / "ci_ok.py")], env=env, check=True, capture_output=True)
    outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
    assert json.loads(outputs["plan"]) == {"sign": True}


@pytest.mark.parametrize("result", ["failure", "cancelled"])
def test_ci_ok_red_on_failure(result: str) -> None:
    assert ci_ok.judge(needs(result)) == [f"fast: {result}"]


def run_verify(base: Repo, env: dict[str, str], tmp: Path) -> dict[str, str]:
    """Run ci/verify.py from a copy placed in the *base* checkout, as the workflow does."""
    (base.root / "ci").mkdir(exist_ok=True)
    shutil.copy(ROOT / "ci" / "verify.py", base.root / "ci" / "verify.py")
    shutil.copytree(ROOT / "src", base.root / "src", dirs_exist_ok=True)
    out = tmp / "github_output"
    out.write_text("")
    full = {**os.environ, **env, "GITHUB_OUTPUT": str(out)}
    subprocess.run([sys.executable, str(base.root / "ci" / "verify.py")], env=full, check=True, capture_output=True)
    return dict(line.split("=", 1) for line in out.read_text().splitlines())


def test_verify_skips_attested_head_judged_by_base(hub: FakeGitHub, tmp_path: Path) -> None:
    seed = hub.clone("seed_real")
    commit(seed, "ci-attestations.yml", REAL_JOBS_POLICY, "use ci.yml job names")
    seed.git.run("push", "-q", "origin", "HEAD:main")

    feature = hub.clone("feature_real")
    feature.git.run("checkout", "-q", "-b", "feature-real")
    commit(feature, "a.txt", "1", "add a")
    feature.lane("lint").run(["true"])
    feature.lane("tests").run(["true"])
    feature.git.run("push", "-q", "origin", "HEAD:refs/heads/feature-real")

    base = hub.clone("base")
    env = {"EVENT_NAME": "pull_request", "BASE_SHA": base.commit().sha, "HEAD_SHA": feature.commit().sha}
    outputs = run_verify(base, env, tmp_path)
    assert json.loads(outputs["plan"]) == {"run_fast": False, "run_test_linux_x64": False}


def test_verify_push_event_skips_nothing(hub: FakeGitHub, tmp_path: Path) -> None:
    base = hub.clone("base")
    outputs = run_verify(base, {"EVENT_NAME": "push", "BASE_SHA": "", "HEAD_SHA": base.commit().sha}, tmp_path)
    assert json.loads(outputs["plan"]) == {"run_fast": True, "run_test_linux_x64": True}


def test_plan_from_prooft_report_fail_closed() -> None:
    assert verify_script.plan_from_prooft_report(None) == verify_script.VerifyPlan(
        run_fast=True, run_test_linux_x64=True
    )
    assert verify_script.plan_from_prooft_report({"jobs": "invalid"}) == verify_script.VerifyPlan(
        run_fast=True, run_test_linux_x64=True
    )
    partial = {"jobs": [{"job": "ci.yml:fast", "skip": True}]}
    assert verify_script.plan_from_prooft_report(partial) == verify_script.VerifyPlan(
        run_fast=False, run_test_linux_x64=True
    )


@pytest.mark.parametrize(
    ("ref", "number"),
    [
        (f"refs/heads/gh-readonly-queue/main/pr-12-{'a' * 40}", 12),
        ("refs/heads/gh-readonly-queue/main/pr-x-abc", None),
        ("refs/heads/main", None),
    ],
)
def test_queue_pr_number(ref: str, number: int | None) -> None:
    assert verify_script.queue_pr_number(ref) == number


def test_verify_merge_group_without_a_pr_skips_nothing(hub: FakeGitHub, tmp_path: Path) -> None:
    base = hub.clone("base")
    env = {"EVENT_NAME": "merge_group", "BASE_SHA": base.commit().sha, "HEAD_SHA": base.commit().sha, "QUEUE_REF": "x"}
    outputs = run_verify(base, env, tmp_path)
    assert json.loads(outputs["plan"]) == {"run_fast": True, "run_test_linux_x64": True}


def test_python_lint_gates_follow_gate_020() -> None:
    # GATE-020: the three Python lint gates, on lane py-static, run by the lint job and signed on main.
    checks = [f"python/all/{check}" for check in ("pyrighter", "ruff-check", "ruff-format")]
    policy = Policy.parse((ROOT / "ci-attestations.yml").read_text(encoding="utf-8"))
    assert sorted(path for path, gate in policy.gates.items() if gate.lane == "py-static") == checks
    assert sorted(policy.jobs["ci.yml:fast"]) == checks
    assert sorted(load("sign_attestations").CHECKS["py-static"]) == checks
    runner = load("../ci")
    assert policy.runs["py-static"] == ("python", "ci.py", *runner.LANES["py-static"])
    assert runner.STATIC_GATES == ("fmt", "lint", "types")


@pytest.mark.parametrize("asset", ["pytest/assets/logo.png", "src/pytest"])
def test_ruff_import_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], asset: str
) -> None:
    """#55: only a config opting into source discovery should reclassify pytest."""
    runner = load("../ci")
    root = tmp_path / "project"
    (root / "tests").mkdir(parents=True)
    shutil.copy(ROOT / "pyproject.toml", root)
    shutil.copy(Path(__file__), root / "tests")
    monkeypatch.setattr(runner, "ROOT", root)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    assert runner.main(["lint"]) == 0
    path = root / asset
    if path.suffix:
        path.parent.mkdir(parents=True)
        path.write_bytes(b"asset")
    else:
        path.mkdir(parents=True)
    assert runner.main(["lint"]) == 0
    (root / "ruff.toml").write_text('extend = "pyproject.toml"\nsrc = [".", "src"]\n')
    assert runner.main(["lint"]) != 0
    out, err = capfd.readouterr()
    assert "I001" in out + err


@pytest.mark.parametrize("ci", ["true", "false"])
def test_soldr_lint_reuse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ci: str) -> None:
    """#55: warm Ruff state must not stand in for lane evidence."""
    runner = load("../ci")
    root = tmp_path / "project"
    root.mkdir()
    (root / ".venv").mkdir()
    (root / "pyproject.toml").write_text('[project]\nname = "probe"\nversion = "1"\n[tool.ruff]\n')
    source = root / "probe.py"
    source.write_text("answer = 42\n")
    stamp = source.stat().st_mtime_ns
    (root / ".cache").mkdir()
    (root / ".cache/soldr-lint-fp.json").write_text('{"success":true}')
    job = tmp_path / "job"
    job.mkdir()
    monkeypatch.setenv("CI", ci)
    monkeypatch.setenv("RUNNER_TEMP", str(job))
    monkeypatch.setenv("RUFF_CACHE_DIR", str(root / ".ruff_cache"))
    monkeypatch.setattr(runner, "ROOT", root)
    types: list[list[str]] = []

    def record_types(args: list[str]) -> int:
        types.append(args)
        return 0

    monkeypatch.setattr(runner, "gate_types", record_types)

    def entries() -> dict[Path, int]:
        return {p: p.stat().st_mtime_ns for p in job.rglob("*") if p.is_file() and p.name.isdecimal()}

    gates = ["fmt", "lint", "types"]
    assert runner.main(gates) == 0
    cold = entries()
    assert cold
    assert runner.main(gates) == 0
    assert entries() == cold
    assert types == [[], []]
    assert not (root / ".ruff_cache").exists()
    source.write_text("import math\n")
    os.utime(source, ns=(stamp, stamp))
    assert runner.main(gates) != 0
    assert types == [[], []]


def test_warm_ruff_sees_dist_creation_and_removal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = load("../ci")
    root = tmp_path / "project"
    root.mkdir()
    shutil.copy(ROOT / "pyproject.toml", root)
    (root / "probe.py").write_text("import pytest\n\nimport dist\n\nprint(pytest, dist)\n")
    monkeypatch.setattr(runner, "ROOT", root)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    assert runner.main(["lint"]) != 0
    (root / "dist").mkdir()
    assert runner.main(["lint"]) != 0
    (root / "ruff.toml").write_text('extend = "pyproject.toml"\nsrc = [".", "src"]\n')
    assert runner.main(["lint"]) == 0
    assert runner.main(["lint"]) == 0
    (root / "dist").rename(tmp_path / "removed")
    assert runner.main(["lint"]) != 0


def test_ruff_cache_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = load("../ci")
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(runner, "ROOT", root)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path / "job"))
    version = b"soldr 1"

    def soldr_version(cmd: list[str], **_kwargs: object) -> bytes:
        assert cmd == ["soldr", "--version"]
        return version

    monkeypatch.setattr(subprocess, "check_output", soldr_version)
    for name in (".cache", "dist"):
        (root / name).mkdir()
    initial = runner._ruff_cache()
    for name in (".cache", "dist"):
        (root / name / "artifact").write_text("generated")
    assert runner._ruff_cache() == initial
    for name in ("pyproject.toml", "uv.lock", ".gitignore", "notes.md", "probe.pyi", "data.ipynb"):
        path = root / name
        path.write_text("changed")
        assert runner._ruff_cache() != initial
        path.rename(tmp_path / name)
        assert runner._ruff_cache() == initial
    version = b"soldr 2"
    assert runner._ruff_cache() != initial
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    with pytest.raises(ValueError, match="outside"):
        runner._ruff_cache()
