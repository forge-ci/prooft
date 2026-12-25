"""A gate recorded twice is `duplicate` (verify.py rule 2): every decision must run its job."""

from __future__ import annotations

from pathlib import Path

import pytest

from prooft import State
from prooft.ledger import DirLedger
from prooft.repo import Repo
from tests.conftest import commit

LINT = "python/all/lint"


def duplicated(repo: Repo, *, edit_first: bool = False) -> str:
    """HEAD passes lane ``lint`` and carries its record twice; returns the base sha."""
    base = repo.commit().sha
    commit(repo, "a.txt", "1", "add a")
    repo.lane("lint").run(["true"])
    message = repo.commit().message.rstrip()
    record = message.splitlines()[-1]
    if edit_first:  # the first copy is merely bad, the second intact
        message = message.replace('"host":"', '"host":"x')
    repo.git.amend_message(f"{message}\n{record}\n")
    return base


def test_plan_runs_the_job_of_a_duplicated_gate(dev: Repo) -> None:
    plan = dev.plan(duplicated(dev))
    assert plan.verdict.state(LINT) is State.DUPLICATE
    assert not plan.skips("ci.yml:lint")


def test_queue_runs_the_job_of_a_duplicated_gate(dev: Repo) -> None:
    base = duplicated(dev)
    plan = dev.queue(pr_head="HEAD", queue_head="HEAD", base=base)
    assert plan.verdict.state(LINT) is State.DUPLICATE
    assert not plan.skips("ci.yml:lint")


def test_a_bad_record_before_a_good_one_is_still_duplicate(dev: Repo) -> None:
    plan = dev.plan(duplicated(dev, edit_first=True))
    assert plan.verdict.state(LINT) is State.DUPLICATE


def test_a_duplicated_gate_is_neither_valid_nor_emitted(dev: Repo) -> None:
    duplicated(dev)
    assert LINT not in dev.verify().valid
    assert dev.emit()["attestations"] == []


def test_running_the_lane_again_repairs_the_duplicate(dev: Repo) -> None:
    duplicated(dev)
    dev.lane("lint").run(["true"])
    assert dev.verify().ok(LINT)


def test_a_ledger_cannot_credit_over_a_duplicate(dev: Repo, tmp_path: Path) -> None:
    policy = (dev.root / "ci-attestations.yml").read_text().replace("{max-age-hours: 24}", '\n    inputs: ["*.txt"]')
    commit(dev, "ci-attestations.yml", policy, "lint declares inputs")
    base = duplicated(dev)
    ledger = DirLedger(tmp_path / "ledger")
    ledger.record("lint", dev.keys(dev.policy(base))["lint"], source="test")
    assert not dev.plan(base, ledger=ledger).skips("ci.yml:lint")


@pytest.mark.parametrize("copies", [2, 3])
def test_a_repeated_remote_record_is_duplicate(dev: Repo, copies: int) -> None:
    commit(dev, "a.txt", "1", "add a")
    line = f'Ci-Remote-Attestation: {{"evidence":"00","gate":"{LINT}","tree":"00","v":1}}'
    dev.git.amend_message("add a\n\n" + "\n".join([line] * copies) + "\n")
    assert dev.verify().state(LINT) is State.DUPLICATE
