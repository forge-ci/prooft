"""A commit with an unreadable record never skips a job (#41): the gate it named may be unknowable."""

from __future__ import annotations

from pathlib import Path

import pytest

from prooft.ledger import DirLedger
from prooft.repo import Repo
from tests.conftest import commit

JOBS = ("ci.yml:lint", "ci.yml:test")
#: An unreadable record naming the proven gate, another gate, or no gate at all.
BROKEN = [
    'Ci-Attestation: {"at":1,"gate":"python/all/lint"',  # cut off
    'Ci-Attestation: {"at":1,"gate":"python/linux-x64/test"',
    "Ci-Attestation: {",
    "Ci-Attestation: {not json}",
    'Ci-Attestation: {"gate":"python/all/lint","v":9}',
    'Ci-Remote-Attestation: {"v":1,"gate":"python/all/lint"',
    'Ci-Remote-Attestation: {"v":9}',
]


def proven(repo: Repo, extra: str = "") -> str:
    """HEAD passes both lanes, then carries ``extra``; returns the base sha."""
    base = repo.commit().sha
    commit(repo, "a.txt", "1", "add a")
    repo.lane("lint").run(["true"])
    repo.lane("tests").run(["true"])
    if extra:
        repo.git.amend_message(f"{repo.commit().message.rstrip()}\n{extra}\n")
    return base


def test_both_jobs_skip_without_a_broken_record(dev: Repo) -> None:
    assert dev.plan(proven(dev)).skipped == JOBS


@pytest.mark.parametrize("line", BROKEN)
def test_plan_skips_nothing_and_says_why(dev: Repo, line: str) -> None:
    plan = dev.plan(proven(dev, line))
    assert plan.skipped == ()
    assert all("unreadable record" in job.reason and "trailer" in job.reason for job in plan.jobs)


@pytest.mark.parametrize("line", BROKEN)
def test_queue_skips_nothing_and_says_why(dev: Repo, line: str) -> None:
    base = proven(dev, line)
    plan = dev.queue(pr_head="HEAD", queue_head="HEAD", base=base)
    assert plan.skipped == ()
    assert all("unreadable record" in job.reason for job in plan.jobs)


def test_a_ledger_cannot_skip_a_job_of_such_a_commit(dev: Repo, tmp_path: Path) -> None:
    policy = (dev.root / "ci-attestations.yml").read_text().replace("{max-age-hours: 24}", '\n    inputs: ["*.txt"]')
    commit(dev, "ci-attestations.yml", policy, "lint declares inputs")
    base = dev.commit().sha
    commit(dev, "a.txt", "1", "add a\n\nCi-Attestation: {")
    ledger = DirLedger(tmp_path / "ledger")
    ledger.record("lint", dev.keys(dev.policy(base))["lint"], source="test")
    assert dev.plan(base, ledger=ledger).skipped == ()


def test_prose_naming_the_trailer_blocks_nothing(dev: Repo) -> None:
    assert dev.plan(proven(dev, "Ci-Attestation: trailers are written by prooft run")).skipped == JOBS
