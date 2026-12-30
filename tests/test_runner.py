"""The bare ``prooft`` runner: lint first, then tests, then push; and ``check-build``."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import sys

import pytest

from prooft import cli, runner
from prooft.policy import Policy, PolicyError
from prooft.repo import LaneFailed, Repo
from tests.conftest import commit

# Each lane appends its name to .git/order and fails when a file named <LANE>BAD exists.
CHECK = """\
import pathlib, subprocess, sys
lane = sys.argv[1]
git = subprocess.run(["git", "rev-parse", "--absolute-git-dir"], capture_output=True, text=True)
gitdir = pathlib.Path(git.stdout.strip())
with open(gitdir / "order", "a") as fh:
    fh.write(lane + "\\n")
sys.exit(pathlib.Path(lane.upper() + "BAD").exists())
"""

# `tests` is declared first on purpose: the runner must still lint first.
POLICY = f"""\
version: 1
lanes:
  tests:
    run: [{sys.executable}, check.py, tests]
  lint:
    run: [{sys.executable}, check.py, lint]
gates:
  python/all/lint: {{lane: lint}}
  python/linux-x64/test: {{lane: tests}}
jobs:
  ci.yml:lint: [python/all/lint]
  ci.yml:test: [python/linux-x64/test]
"""


@pytest.fixture
def repo(dev: Repo) -> Repo:
    (dev.root / "check.py").write_text(CHECK, encoding="utf-8")
    commit(dev, "ci-attestations.yml", POLICY, "runner policy")
    return dev


def order(repo: Repo) -> list[str]:
    path = repo.git.git_dir() / "order"
    return path.read_text(encoding="utf-8").split() if path.is_file() else []


def go(repo: Repo, opts: runner.Options | None = None) -> int:
    return runner.run(repo, opts or runner.Options(), out=io.StringIO())


# ── policy ───────────────────────────────────────────────────────────────


def test_stage_is_inferred_from_gate_checks_and_can_be_declared() -> None:
    policy = Policy.parse(
        """\
version: 1
lanes:
  rust: {run: soldr}
  unit:
    run: [soldr, cargo, test]
  slowlint:
    run: [./lint]
    stage: test
gates:
  rust/all/fmt: {lane: rust}
  rust/x86_64-unknown-linux-gnu/clippy: {lane: rust}
  rust/x86_64-unknown-linux-gnu/test: {lane: unit}
  general/linux-x64/lint: {lane: slowlint}
"""
    )
    assert policy.runs["rust"] == ("soldr", "lint")
    assert policy.runnable("lint") == ("rust",)
    assert policy.runnable("test") == ("unit", "slowlint")


@pytest.mark.parametrize(
    ("lanes", "needle"),
    [
        ("  lint:\n    run: [x]\n    stage: build", "stage must be one of"),
        ("  lint: {run: 7}", "run must be `soldr`"),
        ("  orphan:\n    run: [x]", "proves no gate"),
    ],
)
def test_bad_run_and_stage_are_policy_errors(lanes: str, needle: str) -> None:
    text = f"version: 1\nlanes:\n{lanes}\ngates:\n  python/all/lint: {{lane: lint}}\n"
    with pytest.raises(PolicyError, match=needle):
        Policy.parse(text)


def test_plan_puts_lint_before_test_before_push_before_pr(repo: Repo) -> None:
    opts = runner.Options(test=True, push=True)
    steps = runner.plan(repo.policy(), opts, branch="feature", base="main")
    assert [(s.stage, s.lane) for s in steps] == [("lint", "lint"), ("test", "tests"), ("push", ""), ("pr", "")]
    assert steps[2].argv == ("git", "push", "--force-with-lease", "-u", "origin", "HEAD:refs/heads/feature")
    assert steps[3].argv[-4:] == ("--base", "main", "--head", "feature")


def test_plan_without_a_lint_lane_says_how_to_declare_one(dev: Repo) -> None:
    with pytest.raises(PolicyError, match="run: soldr"):
        runner.plan(dev.policy(), runner.Options(), branch="feature", base="main")


@pytest.mark.parametrize(("branch", "needle"), [(None, "detached"), ("main", "base branch")])
def test_plan_refuses_to_push_a_detached_head_or_the_base(repo: Repo, branch: str | None, needle: str) -> None:
    with pytest.raises(runner.Refused, match=needle):
        runner.plan(repo.policy(), runner.Options(push=True), branch=branch, base="main")


# ── running ──────────────────────────────────────────────────────────────


def test_bare_runner_lints_attests_and_allows_the_build(repo: Repo) -> None:
    assert runner.check_build(repo)[0] is False
    assert go(repo) == 0
    assert order(repo) == ["lint"]
    verdict = repo.verify()
    assert verdict.ok("python/all/lint")
    assert not verdict.ok("python/linux-x64/test")
    assert runner.check_build(repo)[0] is True


def test_test_flag_runs_lint_first_and_attests_both(repo: Repo) -> None:
    assert go(repo, runner.Options(test=True)) == 0
    assert order(repo) == ["lint", "tests"]
    assert set(repo.verify().valid) == {"python/all/lint", "python/linux-x64/test"}


def test_a_lint_failure_stops_before_the_tests(repo: Repo) -> None:
    commit(repo, "LINTBAD", "", "break lint")
    with pytest.raises(LaneFailed):
        go(repo, runner.Options(test=True))
    assert order(repo) == ["lint"]
    assert runner.check_build(repo) == (False, runner.BUILD_REFUSED)


@pytest.mark.parametrize("directory", ["dist", "widgets", "src/widgets"])
def test_project_lint_proves_committed_imports(dev: Repo, directory: str, capfd: pytest.CaptureFixture[str]) -> None:
    """An ignored, untracked or empty directory must not make bad committed imports pass."""
    project = Path(__file__).resolve().parents[1]
    for name in ("ci.py", "pyproject.toml", "uv.lock", ".gitignore", "ci-attestations.yml", "README.md"):
        shutil.copy(project / name, dev.root)
    for name in ("src", "ci", "tests", ".pyrighter"):
        shutil.copytree(project / name, dev.root / name, ignore=shutil.ignore_patterns("__pycache__"))
    # Exercise isolation even if a tracked configuration restores discovery.
    (dev.root / "ruff.toml").write_text('extend = "pyproject.toml"\nsrc = [".", "src"]\n')
    module = Path(directory).name
    source = f"import pytest\n\nimport {module}\n\nprint(pytest, {module})\n"
    head = commit(dev, "probe.py", source, "imports fail in clean checkout")
    local = dev.root / directory
    local.mkdir()
    if directory != "src/widgets":
        (local / "README").write_text("local")
    assert dev.git.is_clean()
    with pytest.raises(LaneFailed):
        go(dev)
    out, err = capfd.readouterr()
    assert "I001" in out + err
    assert dev.commit().sha == head


@pytest.mark.parametrize("reuse", [False, True])
def test_untracked_code_gets_no_build_credit(repo: Repo, reuse: bool) -> None:
    if reuse:
        go(repo)
    (repo.root / "untracked.py").write_text("invalid python")
    go(repo)
    assert order(repo) == ["lint"]
    assert runner.check_build(repo) == (False, runner.BUILD_REFUSED)


def test_an_attested_lane_is_not_rerun(repo: Repo) -> None:
    go(repo)
    go(repo)
    assert order(repo) == ["lint"]


@pytest.mark.parametrize(
    "path",
    [
        "ruff.toml",
        ".gitignore",
        "probe.py",
        "docs/probe.ipynb",
        "pytest/assets/logo.png",
        "pytest/README",
        "docs/env.json",
        "ci-attestations.yml",
    ],
)
def test_project_proof_rejects_changed_tree(dev: Repo, path: str) -> None:
    """#55: run the project policy with a recording gate and preserve trailers across an amend."""
    policy = Path(__file__).resolve().parents[1] / "ci-attestations.yml"
    (dev.root / "ci.py").write_text(CHECK, encoding="utf-8")
    commit(dev, "ci-attestations.yml", policy.read_text(encoding="utf-8"), "project gates")
    opts = runner.Options(test=True)
    go(dev, opts)
    go(dev, opts)
    assert order(dev) == ["static", "test"]

    changed = dev.root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    with changed.open("ab") as stream:
        stream.write(b"\n")
    dev.git.run("add", "-A")
    dev.git.run("commit", "--amend", "--no-edit")
    go(dev, opts)
    assert order(dev) == ["static", "test", "static", "test"]


@pytest.mark.parametrize("exit_code", [0, 17])
def test_soldr_aggregate_gate_uses_the_lane_exit_code(
    repo: Repo, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    commit(
        repo,
        "ci-attestations.yml",
        "version: 1\nlanes:\n  lint:\n    run: [soldr, lint, --check]\ngates:\n  rust/all/lint: {lane: lint}\n",
        "soldr lint lane",
    )
    # The host binary need not support porcelain to attest its complete exit result.
    bin_dir = repo.root / ".git"
    soldr = bin_dir / "soldr"
    soldr.write_text(f"#!{sys.executable}\nimport sys\nsys.exit({exit_code})\n", encoding="utf-8")
    soldr.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir), prepend=os.pathsep)
    before = repo.commit().sha
    if exit_code:
        with pytest.raises(LaneFailed) as failure:
            go(repo)
        assert failure.value.code == exit_code
        assert repo.commit().sha == before
    else:
        assert go(repo) == 0
        assert repo.verify().ok("rust/all/lint")


def test_a_dirty_tree_is_linted_but_not_attested_and_edits_revoke_the_build(repo: Repo) -> None:
    commit(repo, "src.py", "x = 0\n", "tracked source")
    (repo.root / "src.py").write_text("x = 1\n", encoding="utf-8")
    head = repo.commit().sha
    assert go(repo) == 0
    assert repo.commit().sha == head  # nothing stamped
    assert runner.check_build(repo)[0] is True
    (repo.root / "src.py").write_text("x = 2\n", encoding="utf-8")
    ok, message = runner.check_build(repo)
    assert not ok
    assert "Run `prooft` first" in message


def test_no_lint_warns_and_builds_stay_refused(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    assert go(repo, runner.Options(lint=False, test=True)) == 0
    assert order(repo) == ["tests"]
    assert "discouraged" in capsys.readouterr().err
    assert runner.check_build(repo)[0] is False


def test_push_lints_then_pushes_the_branch(repo: Repo) -> None:
    assert go(repo, runner.Options(push=True, pr=False, base="main")) == 0
    remote = repo.git.run("ls-remote", "origin", "refs/heads/feature").split()
    assert remote[0] == repo.commit().sha
    assert repo.verify().ok("python/all/lint")


def test_push_refuses_a_dirty_tree(repo: Repo) -> None:
    (repo.root / "check.py").write_text("changed\n", encoding="utf-8")
    with pytest.raises(runner.Refused, match="dirty"):
        go(repo, runner.Options(push=True, pr=False, base="main"))
    assert order(repo) == []


def test_dry_run_prints_the_order_and_runs_nothing(repo: Repo) -> None:
    out = io.StringIO()
    runner.run(repo, runner.Options(test=True, dry_run=True), out=out)
    lines = out.getvalue().splitlines()
    assert [line.split()[3] for line in lines] == ["lint", "test"]
    assert order(repo) == []


# ── command line ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("argv", "is_runner"),
    [
        ([], True),
        (["--test"], True),
        (["-C", "x", "--push"], True),
        (["-C", "x"], True),
        (["verify"], False),
        (["-C", "x", "lanes"], False),
        (["--help"], False),
    ],
)
def test_cli_routes_flag_only_invocations_to_the_runner(argv: list[str], is_runner: bool) -> None:
    assert cli._is_runner(argv) is is_runner  # pyright: ignore[reportPrivateUsage]


def test_cli_check_build_exits_3_with_instructions(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["-C", str(repo.root), "check-build"]) == 3
    assert "Run `prooft` first" in capsys.readouterr().err
    assert cli.main(["-C", str(repo.root)]) == 0
    assert cli.main(["-C", str(repo.root), "check-build"]) == 0


def test_cli_lane_failure_exits_1(repo: Repo) -> None:
    commit(repo, "LINTBAD", "", "break lint")
    assert cli.main(["-C", str(repo.root), "--test"]) == 1
    assert order(repo) == ["lint"]


def test_worktree_tree_matches_head_tree_when_clean(repo: Repo) -> None:
    assert repo.git.worktree_tree() == repo.commit().tree
    (repo.root / "new.txt").write_text("n\n", encoding="utf-8")
    assert repo.git.worktree_tree() != repo.commit().tree
    assert Path(repo.root / "new.txt").exists()
    assert "new.txt" not in repo.git.run("diff", "--cached", "--name-only")


# ── a lane that is itself an attester (ci-lint local-gate run) ──────────


AMEND = """\
import subprocess, sys
msg = subprocess.run(["git", "log", "-1", "--format=%B"], capture_output=True, text=True).stdout
if sys.argv[1] == "message":
    subprocess.run(["git", "commit", "-q", "--amend", "-m", msg.rstrip() + "\\n\\nLocal-Gate: tree=x"], check=True)
else:
    open("extra.txt", "w").write("x")
    subprocess.run(["git", "add", "extra.txt"], check=True)
    subprocess.run(["git", "commit", "-q", "-m", "sneaky"], check=True)
"""


def _amend_policy(repo: Repo, mode: str) -> None:
    (repo.root / "amend.py").write_text(AMEND, encoding="utf-8")
    lane = f"  lint:\n    run: [{sys.executable}, amend.py, {mode}]\n"
    policy = f"version: 1\nlanes:\n{lane}gates:\n  python/all/lint: {{lane: lint}}\n"
    commit(repo, "ci-attestations.yml", policy, "amending lane")


def test_a_lane_may_amend_only_the_message_and_its_trailer_survives(repo: Repo) -> None:
    _amend_policy(repo, "message")
    assert go(repo) == 0
    message = repo.commit().message
    assert "Local-Gate: tree=x" in message
    assert repo.verify().ok("python/all/lint")


def test_a_lane_that_commits_new_content_is_refused(repo: Repo) -> None:
    _amend_policy(repo, "content")
    with pytest.raises(RuntimeError, match="changed HEAD"):
        go(repo)


# ── push pins the attested commit; the PR lives where the branch went ────


def test_push_names_the_attested_sha_not_head() -> None:
    argv = ("git", "push", "--force-with-lease", "-u", "origin", "HEAD:refs/heads/feature")
    assert runner._pinned_push(argv, "abc123")[-1] == "abc123:refs/heads/feature"  # pyright: ignore[reportPrivateUsage]


def test_push_refuses_when_head_bytes_moved_after_the_lanes(repo: Repo) -> None:
    step = runner.Step("push", "", ("git", "push", "origin", "HEAD:refs/heads/feature"))
    with pytest.raises(runner.Refused, match="HEAD changed"):
        runner._push(repo, step, "0" * 40)  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize(
    ("url", "want"),
    [
        ("https://github.com/forge-ci/prooft.git", "forge-ci/prooft"),
        ("git@github.com:FastLED/cli.git", "FastLED/cli"),
        ("ssh://git@github.com/FastLED/cli", "FastLED/cli"),
        ("https://ghe.example.com/team/tool.git", "ghe.example.com/team/tool"),
        ("/srv/git/bare.git", None),
    ],
)
def test_gh_repo_reads_the_pushed_remote(url: str, want: str | None) -> None:
    assert runner.gh_repo(url) == want


@pytest.mark.parametrize("suffix", ["", ", --check"])
def test_direct_soldr_python_stamps_log_evidence_once(repo: Repo, monkeypatch: pytest.MonkeyPatch, suffix: str) -> None:
    gates = ["python/all/ruff-format", "python/all/ruff-check", "python/all/pyrighter"]
    commit(
        repo,
        "ci-attestations.yml",
        f"version: 1\nlanes:\n  py-static:\n    stage: lint\n    run: [soldr, lint, python{suffix}]\ngates:\n"
        + "".join(f"  {gate}: {{lane: py-static}}\n" for gate in gates),
        "direct Python lane",
    )
    bin_dir = repo.root / ".git"
    log = bin_dir / "lint.log"
    log.write_text(
        "# --- step python: ruff format: uv run ruff format --check . ---\n"
        "# --- step python: ruff check: uv run ruff check --extend-select I . ---\n"
        "# --- step uv run --no-project --python 3.13 --with https://example.org/pyrighter.whl "
        "pyrighter --threads 4 --baselinemode lock: /bin/uv run ... ---\n"
    )
    output = json.dumps({"schema_version": 2, "status": "ok", "exit_code": 0, "log_path": str(log)})
    soldr = bin_dir / "soldr"
    soldr.write_text(f"#!{sys.executable}\nprint({output!r})\n", encoding="utf-8")
    soldr.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir), prepend=os.pathsep)
    assert go(repo) == 0
    assert repo.verify().ok(*gates)
    head = repo.commit().sha
    assert go(repo) == 0
    assert repo.commit().sha == head
    assert repo.git.run("log", "-1", "--format=%B").count("Ci-Attestation:") == 3
