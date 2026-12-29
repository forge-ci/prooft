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
    env = {
        "EVENT_NAME": "pull_request",
        "BASE_SHA": base.commit().sha,
        "HEAD_SHA": feature.commit().sha,
        "FORK": "false",
        "PR_AUTHOR_ASSOCIATION": "MEMBER",
    }
    outputs = run_verify(base, env, tmp_path)
    assert json.loads(outputs["plan"]) == {"run_fast": False, "run_test_linux_x64": True}
    for untrusted in ({"FORK": "true"}, {"PR_AUTHOR_ASSOCIATION": "NONE"}):
        outputs = run_verify(base, {**env, **untrusted}, tmp_path)
        assert json.loads(outputs["plan"]) == {"run_fast": True, "run_test_linux_x64": True}


def test_ci_ok_rejects_test_skip_even_with_legacy_test_receipt() -> None:
    old: dict[str, dict[str, object]] = {
        "verify": {"result": "success", "outputs": {"skip_test-linux-x64": "true"}},
        "test-linux-x64": {"result": "skipped", "outputs": {}},
    }
    assert ci_ok.judge(old) == ["test-linux-x64: skipped"]


def test_queue_only_credits_same_repository_writers() -> None:
    def payload(association: str, repo: str) -> bytes:
        head = {"repo": {"full_name": repo}, "sha": "a" * 40}
        return json.dumps({"author_association": association, "head": head}).encode()

    assert verify_script.parse_pr_head_sha(payload("MEMBER", "org/repo"), 1, "org/repo") == "a" * 40
    with pytest.raises(ValueError):
        verify_script.parse_pr_head_sha(payload("MEMBER", "fork/repo"), 1, "org/repo")
    with pytest.raises(ValueError):
        verify_script.parse_pr_head_sha(payload("NONE", "org/repo"), 1, "org/repo")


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
    conflict = {"jobs": [{"job": "ci.yml:fast", "skip": False}, {"job": "ci.yml:fast", "skip": True}]}
    assert verify_script.plan_from_prooft_report(conflict) == verify_script.VerifyPlan.run_all()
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
    assert "ci.yml:test-linux-x64" not in policy.jobs
    assert sorted(load("sign_attestations").CHECKS["py-static"]) == checks
    assert load("../ci").LANES["py-static"] == ("fmt", "lint", "types")
