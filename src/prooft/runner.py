"""The bare ``prooft`` runner: lint first, then tests, then push.

    prooft                  run the lint stage; stamp HEAD when the tree is clean
    prooft --test           lint, then the test stage
    prooft --push           lint (and --test), then push with a lease and open or reuse the PR
    prooft --no-lint ...    skip lint. Discouraged: nothing is attested for lint,
                            `prooft check-build` keeps refusing builds, and hosted CI runs it
    prooft check-build      exit 0 only when lint passed on the current working tree

Lanes come from ``ci-attestations.yml``: a lane with ``run:`` is runnable, and its
``stage`` (``lint`` or ``test``, inferred from its gates when absent) decides
the order. Lint always runs before tests: it fails in seconds on a warm cache,
while tests build and run the whole project. ``run: soldr`` is ``soldr lint`` in
porcelain mode, stamping each Rust gate whose step passed.

A lint pass is also recorded locally against the *working tree* (dirty or not),
so ``prooft check-build`` can tell a build wrapper or command scanner whether
the bytes about to be built were linted. A dirty tree is linted but not
attested: attestations stamp commits.

Exit codes: 0 ok, 1 a lane failed, 2 usage or policy error, 3 refused.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from typing import TextIO

from prooft._env import EnvKey, child_env
from prooft.attestation import TRAILER_KEY, Trailers, Via, strip
from prooft.git import GitError
from prooft.policy import Policy, PolicyError
from prooft.repo import LaneFailed, Repo

LINT_RECORD = "prooft/lint-passes"
_RECORD_KEEP = 200
NO_LINT_WARNING = (
    "prooft: --no-lint skips the lint stage. This is discouraged: lint is the cheapest failure, "
    "builds stay refused until it passes, and hosted CI runs it anyway."
)
BUILD_REFUSED = (
    "prooft: lint has not passed on this working tree, so building is refused.\n"
    "  Run `prooft` first (Rust: `soldr lint` through prooft), fix what it reports, then build.\n"
    "  `prooft --test` runs lint and then the tests. Skipping lint (`--no-lint`) is discouraged."
)


class Refused(RuntimeError):
    """The runner will not proceed (dirty tree for a push, protected branch, nothing to run)."""


@dataclass(frozen=True)
class Options:
    lint: bool = True
    test: bool = False
    push: bool = False
    pr: bool = True
    base: str | None = None
    remote: str = "origin"
    dry_run: bool = False


@dataclass(frozen=True)
class Step:
    stage: str  # lint | test | push | pr
    lane: str
    argv: tuple[str, ...]


# ── the local lint record ────────────────────────────────────────────────


def record_path(repo: Repo) -> Path:
    return repo.git.git_dir() / LINT_RECORD


def lint_passed(repo: Repo, tree: str | None = None) -> bool:
    """Did lint pass on ``tree`` (default: the current working tree)?"""
    path = record_path(repo)
    if not path.is_file():
        return False
    tree = tree or repo.git.worktree_tree()
    return any(line.split(" ", 1)[0] == tree for line in path.read_text(encoding="utf-8").splitlines())


def record_lint(repo: Repo, tree: str) -> None:
    path = record_path(repo)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    lines.append(f"{tree} {int(time.time())}")
    path.write_text("\n".join(lines[-_RECORD_KEEP:]) + "\n", encoding="utf-8")


def check_build(repo: Repo) -> tuple[bool, str]:
    """``(ok, message)``: may the current working tree be built?"""
    if lint_passed(repo):
        return True, "prooft: lint passed on this working tree; building is allowed"
    return False, BUILD_REFUSED


# ── planning ─────────────────────────────────────────────────────────────


def default_base(repo: Repo, remote: str) -> str:
    try:
        ref = repo.git.run("symbolic-ref", "--short", f"refs/remotes/{remote}/HEAD").strip()
    except GitError:
        return "main"
    return ref.split("/", 1)[1] if "/" in ref else ref


def plan(policy: Policy, opts: Options, *, branch: str | None, base: str) -> list[Step]:
    """Every step in order. Pure, so tests pin it: lint, then test, then push, then pr."""
    steps: list[Step] = []
    if opts.lint:
        lint = policy.runnable("lint")
        if not lint:
            raise PolicyError(
                [f"{policy.source}: no lint lane declares `run:` (Rust: `run: soldr`); `--no-lint` skips lint"]
            )
        steps += [Step("lint", lane, policy.runs[lane]) for lane in lint]
    if opts.test:
        tests = policy.runnable("test")
        if not tests:
            raise PolicyError([f"{policy.source}: --test, but no test lane declares `run:`"])
        steps += [Step("test", lane, policy.runs[lane]) for lane in tests]
    if opts.push:
        if branch is None:
            raise Refused("HEAD is detached: check out a branch to push")
        if branch == base:
            raise Refused(f"refusing to push the base branch {base!r}: push a topic branch")
        ref = f"HEAD:refs/heads/{branch}"
        steps.append(Step("push", "", ("git", "push", "--force-with-lease", "-u", opts.remote, ref)))
        if opts.pr:
            steps.append(Step("pr", "", ("gh", "pr", "create", "--base", base, "--head", branch)))
    return steps


# ── running ──────────────────────────────────────────────────────────────


def _is_soldr_lint(argv: Sequence[str]) -> bool:
    return tuple(argv[:2]) == ("soldr", "lint")


def _attested(repo: Repo, policy: Policy, lane: str) -> bool:
    valid = set(repo.verify(policy=policy).valid)
    return all(g.path in valid for g in policy.lane_gates(lane))


def _run_dirty(repo: Repo, step: Step) -> None:
    """Run a lane on a dirty tree: judged by exit code, nothing stamped."""
    before = repo.git.worktree_tree()
    env = child_env({EnvKey.SOLDR_PORCELAIN: "1"}) if _is_soldr_lint(step.argv) else None
    code = subprocess.run(list(step.argv), cwd=repo.root, env=env, check=False).returncode
    if code != 0:
        raise LaneFailed(step.lane, code)
    if repo.git.worktree_tree() != before:
        raise Refused(f"lane {step.lane!r} changed files; review the changes and rerun")


def _run_lane(repo: Repo, policy: Policy, step: Step) -> str:
    """Run one lane; return what happened, for the log."""
    if not repo.git.is_clean():
        _run_dirty(repo, step)
        return f"{step.stage} {step.lane}: passed on the working tree (dirty: commit to attest)"
    if _attested(repo, policy, step.lane):
        return f"{step.stage} {step.lane}: already attested on HEAD"
    # An aggregate lint gate proves the outcome of the whole command.
    # The adapter instead stamps individual steps from Soldr's report.
    gates = tuple(g.path for g in policy.lane_gates(step.lane))
    if _is_soldr_lint(step.argv) and gates != ("rust/all/lint",):
        result = repo.soldr(step.argv)
        if not result.ok:
            raise LaneFailed(step.lane, result.exit_code)
        return f"{step.stage} {step.lane}: attested {', '.join(result.gates) or 'no declared gate'}"
    sha = repo.lane(step.lane, policy=policy).run(step.argv)
    return f"{step.stage} {step.lane}: attested on {sha[:12]}"


def _pinned_push(argv: Sequence[str], sha: str) -> list[str]:
    """Push the attested commit by SHA, never whatever ``HEAD`` names at push time."""
    return [f"{sha}:{a[len('HEAD:') :]}" if a.startswith("HEAD:") else a for a in argv]


def _push(repo: Repo, step: Step, tree: str) -> str:
    """Push the commit the lanes attested; refuse if HEAD's bytes moved since lint."""
    head = repo.commit()
    if head.tree != tree:
        raise Refused("HEAD changed after the lanes ran; rerun prooft to attest it")
    code = subprocess.run(_pinned_push(step.argv, head.sha), cwd=repo.root, check=False).returncode
    if code != 0:
        raise LaneFailed("push", code)
    return head.sha


def gh_repo(url: str) -> str | None:
    """``OWNER/REPO`` (``HOST/OWNER/REPO`` off github.com) from a remote URL, else None."""
    m = re.match(r"^(?:[a-z+]+://)?(?:[^@/]+@)?([^/:]+)[:/]([^/]+)/([^/]+?)(?:\.git)?/?$", url.strip())
    if not m:
        return None
    host, owner, name = m.groups()
    return f"{owner}/{name}" if host == "github.com" else f"{host}/{owner}/{name}"


def _remote_repo(repo: Repo, remote: str) -> list[str]:
    try:
        found = gh_repo(repo.git.run("remote", "get-url", remote))
    except GitError:
        return []
    return ["--repo", found] if found else []


def pr_create_argv(base: str, head: str, title: str, body: str) -> list[str]:
    """``gh pr create`` with an explicit title and body (never ``--fill``)."""
    return ["gh", "pr", "create", "--base", base, "--head", head, "--title", title, "--body", body]


def _subject_and_body(message: str) -> tuple[str, str]:
    text = strip(message).strip("\n")
    subject, _, rest = text.partition("\n")
    return subject.strip(), rest.strip("\n")


def _result(gate: str, via: Via | str) -> str:
    if gate.endswith("/unchanged"):
        return "unchanged, skipped"
    label = via.value if isinstance(via, Via) else via
    return "passed" if label in ("", Via.RUN.value) else f"passed ({label})"


def pr_text(messages: Sequence[str]) -> tuple[str, str]:
    """``(title, body)`` for a PR from its commit messages, oldest first.

    The body is the human description (every commit's body, trailers removed),
    then a readable table of the newest commit's ``Ci-Attestation`` trailers,
    with the raw trailers folded away for tooling.
    """
    parts = [_subject_and_body(m) for m in messages] or [("", "")]
    title = parts[-1][0] or "Untitled change"
    if len(parts) == 1:
        described = parts[0][1]
    else:
        listing = "\n".join(f"- {subject}" for subject, _ in parts)
        bodies = "\n\n".join(f"### {subject}\n\n{body}" for subject, body in parts if body)
        described = f"Commits:\n\n{listing}" + (f"\n\n{bodies}" if bodies else "")
    if not described:
        described = "_No description: the commit message has only a subject. Add a body to explain the change._"
    newest = messages[-1] if messages else ""
    found = Trailers.parse(newest).attestations
    lines = [described.rstrip("\n"), "", "## Attestation", ""]
    if not found:
        lines.append(f"No `{TRAILER_KEY}` trailers on the head commit: CI runs every gate.")
        return title, "\n".join(lines) + "\n"
    trees = sorted({a.tree for a in found})
    lines.append(f"prooft attested tree {', '.join(f'`{t}`' for t in trees)} before pushing:")
    lines += ["", "| Gate | Lane | Result | Time |", "|---|---|---|---|"]
    for a in found:
        secs = f"{a.secs} s" if a.secs is not None else "-"
        lines.append(f"| `{a.gate}` | `{a.lane}` | {_result(a.gate, a.via)} | {secs} |")
    raw = "\n".join(line for line in newest.splitlines() if line.startswith(f"{TRAILER_KEY}:"))
    lines += [
        "",
        "<details>",
        f"<summary>Raw {TRAILER_KEY} trailers</summary>",
        "",
        "```",
        raw,
        "```",
        "",
        "</details>",
    ]
    return title, "\n".join(lines) + "\n"


def _branch_messages(repo: Repo, remote: str, step: Step) -> list[str]:
    """Messages of the commits this PR adds, oldest first (HEAD alone if the base is unknown)."""
    base = step.argv[step.argv.index("--base") + 1] if "--base" in step.argv else ""
    try:
        out = repo.git.run("log", "--reverse", "--format=%B%x00", f"{remote}/{base}..HEAD")
    except GitError:
        return [repo.commit().message]
    messages = [m.strip("\n") + "\n" for m in out.split("\x00") if m.strip()]
    return messages or [repo.commit().message]


def _pr(repo: Repo, step: Step, branch: str, remote: str) -> str:
    """Reuse or open the PR in the repository the branch was pushed to, not ``GH_REPO``'s."""
    where = _remote_repo(repo, remote)
    found = subprocess.run(
        ["gh", "pr", "view", branch, *where, "--json", "url", "-q", ".url"],
        cwd=repo.root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if found.returncode == 0 and found.stdout.strip():
        return f"pr: {found.stdout.strip()} (existing)"
    title, body = pr_text(_branch_messages(repo, remote, step))
    argv = [*step.argv, "--title", title, "--body", body]
    code = subprocess.run([*argv, *where], cwd=repo.root, check=False).returncode
    if code != 0:
        raise LaneFailed("pr", code)
    return "pr: opened"


def run(repo: Repo, opts: Options, *, out: TextIO | None = None) -> int:
    policy = repo.policy()
    branch = repo.git.branch()
    base = opts.base or default_base(repo, opts.remote)
    steps = plan(policy, opts, branch=branch, base=base)
    stream = out or sys.stdout

    def say(line: str) -> None:
        print(f"prooft: {line}", file=stream, flush=True)

    if not opts.lint:
        print(NO_LINT_WARNING, file=sys.stderr, flush=True)
    if opts.dry_run:
        for step in steps:
            say(f"would run {step.stage}{' ' + step.lane if step.lane else ''}: {shlex.join(step.argv)}")
        return 0
    clean = repo.git.is_clean()
    if opts.push and not clean:
        raise Refused("working tree is dirty: commit first, prooft attests commits")
    tree = repo.git.worktree_tree()
    # A clean lane may reuse a commit proof or run in an isolated checkout.
    # Neither proves untracked files included by worktree_tree().
    lint_tree = repo.commit().tree if clean else tree
    last_lint = max((i for i, s in enumerate(steps) if s.stage == "lint"), default=-1)
    for i, step in enumerate(steps):
        if step.stage == "push":
            sha = _push(repo, step, tree)
            say(f"pushed {sha[:12]} to {branch}")
        elif step.stage == "pr":
            say(_pr(repo, step, str(branch), opts.remote))
        else:
            say(_run_lane(repo, policy, step))
        if i == last_lint:
            record_lint(repo, lint_tree)  # a failing lane raised before this: every lint lane passed
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="prooft", description="Lint first, then tests, then push.")
    p.add_argument("-C", dest="path", default=".", help="repository path (default: .)")
    lint = p.add_mutually_exclusive_group()
    lint.add_argument("--lint", dest="lint", action="store_true", default=True, help="run the lint stage (default)")
    lint.add_argument("--no-lint", dest="lint", action="store_false", help="skip lint (discouraged)")
    p.add_argument("--test", action="store_true", help="run the test stage after lint")
    p.add_argument("--push", action="store_true", help="push the branch with a lease and open or reuse its PR")
    p.add_argument("--no-pr", dest="pr", action="store_false", help="with --push: do not open a PR")
    p.add_argument("--base", help="PR base (default: the remote's HEAD branch)")
    p.add_argument("--remote", default="origin")
    p.add_argument("--dry-run", action="store_true", help="print the steps and run nothing")
    return p


def main(argv: Sequence[str], open_repo: Callable[[str], Repo]) -> int:
    ns = parser().parse_args(list(argv))
    opts = Options(
        lint=ns.lint,
        test=ns.test,
        push=ns.push,
        pr=ns.pr,
        base=ns.base,
        remote=ns.remote,
        dry_run=ns.dry_run,
    )
    try:
        return run(open_repo(str(ns.path)), opts)
    except Refused as exc:
        print(f"prooft: refused: {exc}", file=sys.stderr)
        return 3
