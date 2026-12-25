"""#37: ``prooft verify --require GATE`` is a gate; plain ``verify`` reports, and fails only on a bad record."""

from __future__ import annotations

from collections.abc import Callable
import json
import time

import pytest

from prooft.attestation import Attestation, append
from prooft.cli import main
from prooft.repo import Repo
from tests.conftest import commit

LINT = "python/all/lint"
TEST = "python/linux-x64/test"


@pytest.fixture
def work(dev: Repo) -> Repo:
    commit(dev, "a.txt", "1", "add a")
    return dev


def verify(repo: Repo, *args: str) -> int:
    return main(["-C", str(repo.root), "verify", *args])


def forge(repo: Repo, *, gate: str = LINT, **change: object) -> None:
    """Amend HEAD with a record; ``change`` overrides what it claims (stamped consistently)."""
    head = repo.commit()
    fields: dict[str, object] = {"tree": head.tree, "parents": head.parents, "lane": "lint", "at": int(time.time())}
    fields.update(change)
    record = Attestation.new(gate, **fields)  # pyright: ignore[reportArgumentType]
    repo.git.amend_message(append(head.message, [record]))


def forged(**change: object) -> Callable[[Repo], None]:
    def make(repo: Repo) -> None:
        forge(repo, **change)  # pyright: ignore[reportArgumentType]

    return make


def amend(repo: Repo, line: str) -> None:
    repo.git.amend_message(f"{repo.commit().message.rstrip()}\n\n{line}\n")


def tamper(repo: Repo) -> None:
    repo.lane("lint").run(["true"])
    repo.git.amend_message(repo.commit().message.replace('"host":"', '"host":"x'))


def duplicate(repo: Repo) -> None:
    repo.lane("lint").run(["true"])
    message = repo.commit().message.rstrip()
    repo.git.amend_message(f"{message}\n{message.splitlines()[-1]}\n")


def test_require_passes_when_every_named_gate_is_valid(work: Repo) -> None:
    work.lane("lint").run(["true"])
    assert verify(work, "--require", LINT) == 0
    assert verify(work, "--require", LINT, "--require", LINT, "--json") == 0


@pytest.mark.parametrize("flags", [[], ["--json"]])
def test_require_fails_on_a_missing_gate(work: Repo, flags: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    work.lane("lint").run(["true"])
    assert verify(work, "--require", LINT, "--require", TEST, *flags) == 1
    captured = capsys.readouterr()
    assert f"required gate {TEST} is missing" in captured.err
    if flags:
        assert json.loads(captured.out)  # stdout stays one JSON document


def test_plain_verify_still_passes_with_gates_left_to_ci(work: Repo) -> None:
    assert verify(work) == 0
    assert verify(work, "--json") == 0


@pytest.mark.parametrize(
    ("make", "state"),
    [
        (forged(at=1), "stale"),
        (forged(tree="0" * 40), "wrong-tree"),
        (forged(parents=("0" * 40,)), "wrong-parents"),
        (forged(lane="tests"), "lane-mismatch"),
        (tamper, "bad-stamp"),
        (duplicate, "duplicate"),
    ],
)
def test_an_invalid_record_fails_both_forms(
    work: Repo, make: Callable[[Repo], None], state: str, capsys: pytest.CaptureFixture[str]
) -> None:
    make(work)
    assert verify(work) == 1
    assert verify(work, "--require", LINT) == 1
    assert f"required gate {LINT} is {state}" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["python/all/lnit", ""])
def test_an_unknown_gate_name_is_an_error(work: Repo, name: str, capsys: pytest.CaptureFixture[str]) -> None:
    work.lane("lint").run(["true"])
    assert verify(work, "--require", LINT, "--require", name) == 2
    assert "not a gate" in capsys.readouterr().err


def test_an_attested_but_undeclared_name_cannot_be_required(work: Repo) -> None:
    forge(work, gate="python/all/other")
    assert verify(work, "--require", "python/all/other") == 2


def test_require_signed_rejects_an_unsigned_required_gate(work: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    work.lane("lint").run(["true"])
    (work.root / "owners.json").write_text('{"version": 1, "scopes": {}}')
    flags = ["--scope", "acme", "--require-signed", "--scope-policy", str(work.root / "owners.json")]
    assert verify(work, *flags, "--ledger", str(work.root / "ledger"), "--require", LINT) == 1
    assert f"required gate {LINT} is " in capsys.readouterr().err


@pytest.mark.parametrize(
    "line",
    [
        'Ci-Attestation: {"at":1,"gate":"python/all/lint"',  # cut off
        "Ci-Attestation: {not json}",
        'Ci-Remote-Attestation: {"v":1,"gate":"python/all/lint"',
        'Ci-Remote-Attestation: {"v":9}',
        'Ci-Remote-Attestation: {"evidence":"00","gate":"python/all/nope","tree":"00","v":1}',
    ],
)
def test_a_record_that_cannot_be_read_fails_plain_verify(work: Repo, line: str) -> None:
    amend(work, line)
    assert verify(work) == 1
    assert verify(work, "--require", LINT) == 1


def test_prose_that_only_names_the_trailer_is_not_a_record(work: Repo) -> None:
    amend(work, "Ci-Attestation: trailers are written by prooft run")
    assert verify(work) == 0


def test_help_documents_the_exit_status(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["verify", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "--require" in out and "a gate with no attestation does not fail" in out
