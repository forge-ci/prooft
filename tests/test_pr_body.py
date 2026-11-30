"""``./push`` opens a PR whose body is the change description plus a readable attestation summary."""

from __future__ import annotations

from prooft import runner

TRAILER_LINT = (
    'Ci-Attestation: {"at":1796005934,"gate":"rust/all/lint","host":"linux-x86_64","key":"",'
    '"lane":"ci-lint","parents":["3ce2ed5002c49646e14cc214d357765ca7d4d534"],"secs":461,'
    '"stamp":"a46c6c5b3a9021c59526121ca4dea2e4","tree":"a02ff97044463551e8e732ff0829a1a9f44f1a74",'
    '"v":1,"via":"run"}'
)
TRAILER_PY = (
    'Ci-Attestation: {"at":1796005934,"gate":"python/all/unchanged","host":"linux-x86_64","key":"",'
    '"lane":"py-static","parents":["3ce2ed5002c49646e14cc214d357765ca7d4d534"],"secs":461,'
    '"stamp":"a48b4a4e3d086bcb8a24c1f6279b9672","tree":"a02ff97044463551e8e732ff0829a1a9f44f1a74",'
    '"v":1,"via":"run"}'
)


def test_subject_only_commit_gets_title_placeholder_and_summary_not_raw_json() -> None:
    """The soldr#4449 case: a subject plus trailers must not become a body of raw JSON."""
    msg = f"Keep shared Cargo storage from shadowing resolved tools\n\n{TRAILER_PY}\n{TRAILER_LINT}\n"
    title, body = runner.pr_text([msg])
    assert title == "Keep shared Cargo storage from shadowing resolved tools"
    summary, _, raw = body.partition("<details>")
    assert "Ci-Attestation:" not in summary
    assert '{"at"' not in summary
    assert "## Attestation" in summary
    assert "| `rust/all/lint` | `ci-lint` | passed | 461 s |" in summary
    assert "| `python/all/unchanged` | `py-static` | unchanged, skipped | 461 s |" in summary
    assert "`a02ff97044463551e8e732ff0829a1a9f44f1a74`" in summary
    assert "No description" in summary
    assert TRAILER_LINT in raw and TRAILER_PY in raw


def test_commit_body_is_kept_and_trailers_are_removed_from_it() -> None:
    msg = f"fix: thing\n\nWhy it broke.\n\nHow it is fixed.\n\n{TRAILER_LINT}\n"
    title, body = runner.pr_text([msg])
    assert title == "fix: thing"
    assert body.startswith("Why it broke.\n\nHow it is fixed.\n")
    assert "No description" not in body


def test_several_commits_list_each_and_use_the_newest_attestation() -> None:
    old = "first change\n\nfirst body\n"
    new = f"second change\n\nsecond body\n\n{TRAILER_LINT}\n"
    title, body = runner.pr_text([old, new])
    assert title == "second change"
    assert "- first change" in body and "- second change" in body
    assert "first body" in body and "second body" in body
    assert "| `rust/all/lint` |" in body


def test_no_attestation_says_so() -> None:
    title, body = runner.pr_text(["docs: typo\n"])
    assert title == "docs: typo"
    assert "No `Ci-Attestation` trailers" in body
    assert "<details>" not in body


def test_pr_create_passes_explicit_title_and_body_not_fill() -> None:
    argv = runner.pr_create_argv("main", "topic", "T", "B")
    assert "--fill" not in argv
    assert argv[argv.index("--title") + 1] == "T"
    assert argv[argv.index("--body") + 1] == "B"
    assert argv[argv.index("--base") + 1] == "main"
    assert argv[argv.index("--head") + 1] == "topic"
