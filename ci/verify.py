#!/usr/bin/env python3
# pyright: strict
"""The `verify` job: decide which jobs this run must execute (stdlib only).

The job checks out the *base* (the PR base, or the merge group's base), so
this script, the prooft verifier under ``src/`` and ``ci-attestations.yml``
all come from the base: a change cannot edit what judges it. Heads are
fetched only as data.

- ``pull_request``: ``prooft plan --json`` on the PR head.
- ``merge_group``: ``prooft queue --json`` -- the queue commit inherits the PR
  head's proofs when it is one commit on the base and its tree, or a lane's
  declared inputs, match. The PR head is found from the queue ref
  (``gh-readonly-queue/<base>/pr-<N>-<sha>``) via the REST API.
- anything else (main pushes, dispatches) and forks skip nothing: the
  default-branch run is what keeps a forged trailer from going unnoticed.

Emits a single typed JSON ``plan`` output matching :class:`VerifyPlan`
(``# ci-plan: ci/verify.py::VerifyPlan``).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import TypedDict, cast
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
_SRC = str(ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from prooft import _env  # noqa: E402
from prooft._env import EnvKey  # noqa: E402

QUEUE_PR = re.compile(r"/pr-(?P<number>\d+)-[0-9a-f]{40}$")
_JOB_FAST = "ci.yml:fast"
_WRITERS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})


class VerifyEvent(Enum):
    PULL_REQUEST = "pull_request"
    MERGE_GROUP = "merge_group"
    OTHER = "other"


_EVENT_BY_WIRE: dict[str, VerifyEvent] = {
    "pull_request": VerifyEvent.PULL_REQUEST,
    "merge_group": VerifyEvent.MERGE_GROUP,
}


def parse_verify_event(raw: str) -> VerifyEvent:  # pyrighter: edge
    return _EVENT_BY_WIRE.get(raw.strip().lower(), VerifyEvent.OTHER)


class VerifyPlanWire(TypedDict):
    run_fast: bool
    run_test_linux_x64: bool


@dataclass(frozen=True)
class VerifyPlan:
    """Typed Stage-1 plan emitted by `verify` (`# ci-plan: ci/verify.py::VerifyPlan`)."""

    run_fast: bool
    run_test_linux_x64: bool

    @classmethod
    def run_all(cls) -> VerifyPlan:
        return cls(run_fast=True, run_test_linux_x64=True)

    def to_wire(self) -> VerifyPlanWire:
        return {
            "run_fast": self.run_fast,
            "run_test_linux_x64": self.run_test_linux_x64,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_wire(), separators=(",", ":"), sort_keys=True)


def plan_from_prooft_report(payload: object) -> VerifyPlan:
    """Convert decoded ``prooft plan/queue --json`` data into a fail-closed :class:`VerifyPlan`."""
    if not isinstance(payload, Mapping):
        return VerifyPlan.run_all()
    raw_jobs = cast(Mapping[object, object], payload).get("jobs")
    if not isinstance(raw_jobs, list):
        return VerifyPlan.run_all()
    skip_by_job: dict[str, bool] = {}
    for item in cast(list[object], raw_jobs):
        if not isinstance(item, Mapping):
            continue
        item_map = cast(Mapping[object, object], item)
        job_name = item_map.get("job")
        skip_val = item_map.get("skip")
        if isinstance(job_name, str) and isinstance(skip_val, bool):
            if job_name in skip_by_job:
                return VerifyPlan.run_all()
            skip_by_job[job_name] = skip_val
    skip_fast = skip_by_job.get(_JOB_FAST, False)
    return VerifyPlan(run_fast=not skip_fast, run_test_linux_x64=True)


def parse_prooft_report(raw_json: str) -> VerifyPlan:  # pyrighter: edge
    report: object = json.loads(raw_json)
    return plan_from_prooft_report(report)


def parse_pr_head_sha(raw_json: bytes, number: int, repository: str) -> str:  # pyrighter: edge
    body: object = json.loads(raw_json)
    if not isinstance(body, Mapping):
        raise ValueError(f"PR #{number} returned non-object response")
    pr = cast(Mapping[object, object], body)
    association = pr.get("author_association")
    if not isinstance(association, str) or association not in _WRITERS:
        raise ValueError(f"PR #{number} has no trusted writer association")
    head = pr.get("head")
    repo = cast(Mapping[object, object], head).get("repo") if isinstance(head, Mapping) else None
    if not isinstance(repo, Mapping) or cast(Mapping[object, object], repo).get("full_name") != repository:
        raise ValueError(f"PR #{number} is not from this repository")
    sha = cast(Mapping[object, object], head).get("sha") if isinstance(head, Mapping) else None
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"PR #{number} has no head sha")
    return sha


def write_plan(plan: VerifyPlan) -> None:
    line = f"plan={plan.to_json()}\n"
    print(line, end="")
    out = _env.get_str(EnvKey.GITHUB_OUTPUT)
    if out:
        with open(out, "a", encoding="utf-8") as handle:
            handle.write(line)


def run_all(reason: str) -> int:
    print(f"verify: nothing skips ({reason})")
    write_plan(VerifyPlan.run_all())
    return 0


def queue_pr_number(ref: str) -> int | None:
    match = QUEUE_PR.search(ref)
    return int(match.group("number")) if match else None


def pr_head_sha(repository: str, number: int, token: str) -> str:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repository}/pulls/{number}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = response.read()
    return parse_pr_head_sha(payload, number, repository)


def prooft(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the *base* checkout's prooft, isolated from the environment."""
    src = str(ROOT / "src")
    boot = f"import sys; sys.path.insert(0, {src!r}); from prooft.cli import main; sys.exit(main(sys.argv[1:]))"
    return subprocess.run(
        [sys.executable, "-I", "-c", boot, "-C", str(ROOT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def fetch(*shas: str) -> bool:
    return subprocess.run(["git", "fetch", "-q", "origin", *shas], cwd=ROOT, check=False).returncode == 0


def _emit_from_prooft(*args: str) -> int:
    proc = prooft(*args, "--json")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    if proc.returncode != 0:
        return run_all(f"verifier exited {proc.returncode}")
    try:
        plan = parse_prooft_report(proc.stdout)
    except json.JSONDecodeError as exc:
        return run_all(f"verifier emitted invalid JSON: {exc}")
    write_plan(plan)
    return 0


def pull_request(base: str, head: str) -> int:
    if _env.flag(EnvKey.FORK, default=True):
        return run_all("fork PRs always run remotely")
    if _env.get_str_or(EnvKey.PR_AUTHOR_ASSOCIATION) not in _WRITERS:
        return run_all("PR has no trusted writer association")
    if not fetch(head):
        return run_all(f"could not fetch head {head[:12]}")
    title = _env.get_str_or(EnvKey.PR_TITLE)
    return _emit_from_prooft("plan", "--base", base, "--head", head, "--title", title)


def merge_group(base: str, queue_head: str) -> int:
    number = queue_pr_number(_env.get_str_or(EnvKey.QUEUE_REF))
    if number is None:
        return run_all("queue ref does not name a single PR")
    try:
        pr_head = pr_head_sha(_env.require(EnvKey.REPOSITORY), number, _env.require(EnvKey.GITHUB_TOKEN))
    except (KeyError, OSError, ValueError) as exc:
        return run_all(f"could not resolve PR #{number}'s head: {exc}")
    if not fetch(pr_head, queue_head):
        return run_all("could not fetch the PR and queue heads")
    print(f"verify: merge group for PR #{number}, PR head {pr_head[:12]}, queue head {queue_head[:12]}")
    return _emit_from_prooft("queue", "--base", base, "--pr-head", pr_head, "--queue-head", queue_head)


def main() -> int:
    event_raw = _env.get_str_or(EnvKey.EVENT_NAME)
    event = parse_verify_event(event_raw)
    base = _env.get_str_or(EnvKey.BASE_SHA)
    head = _env.get_str_or(EnvKey.HEAD_SHA)
    if not base or not head:
        return run_all(f"{event_raw or 'this event'} has no base to judge against")
    if event is VerifyEvent.PULL_REQUEST:
        return pull_request(base, head)
    if event is VerifyEvent.MERGE_GROUP:
        return merge_group(base, head)
    return run_all(f"{event_raw} runs everything")


if __name__ == "__main__":
    raise SystemExit(main())
