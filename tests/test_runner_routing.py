"""#26: which runner each ci.yml job lands on. Forks and an unset switch always mean GitHub-hosted."""

from __future__ import annotations

from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOSTED = "ubuntu-24.04"
SAME_REPO = (
    "(github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)"
)
#: Short administrative jobs: forge-quick, only once the repository is switched on (vars.FORGE_POOL_LABELS).
QUICK = (
    "${{ vars.FORGE_POOL_LABELS != '' && vars.FORGE_QUICK_LABELS != '' && "
    f"{SAME_REPO} && fromJSON(vars.FORGE_QUICK_LABELS) || '{HOSTED}' }}}}"
)


def leased(job: str) -> str:
    return f"${{{{ fromJSON(needs.{job}.outputs.runs-on || '\"{HOSTED}\"') }}}}"


TABLE = {
    "precheck": None,  # reusable workflow call: ci-pre.yml stays hosted (ci-lint needs the system PyYAML)
    "verify": QUICK,
    "fast-pool": QUICK,
    "test-pool": QUICK,
    "fast": leased("fast-pool"),
    "test-linux-x64": leased("test-pool"),
    "ci-ok": QUICK,
    "signed-attestations": HOSTED,  # signs with the hosted job's OIDC identity; main only, gates nothing
    "cache-janitor": HOSTED,  # cleanup after the gate
}


def jobs() -> dict[str, str]:
    """``{job id: its block}`` from ci.yml."""
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z0-9_-]+):\n", text, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def field(block: str, name: str) -> str | None:
    """A job-level value; a folded (``>-``) one comes back as a single line."""
    match = re.search(rf"^    {name}: (>-(?:\n      .*)+|.+)$", block, re.MULTILINE)
    if not match:
        return None
    return " ".join(line.strip() for line in match[1].removeprefix(">-").splitlines()).strip()


def test_the_job_to_runner_table_is_pinned() -> None:
    assert {job: field(block, "runs-on") for job, block in jobs().items()} == TABLE


@pytest.mark.parametrize("job", [job for job, runner in TABLE.items() if runner == QUICK])
def test_quick_jobs_are_short(job: str) -> None:
    assert field(jobs()[job], "timeout-minutes") == "2"


@pytest.mark.parametrize(
    ("pool", "job", "lane"), [("fast-pool", "fast", "fast"), ("test-pool", "test-linux-x64", "test")]
)
def test_a_lease_is_requested_only_for_a_trusted_switched_on_job_that_will_run(pool: str, job: str, lane: str) -> None:
    block = jobs()[pool]
    condition = field(block, "if")
    assert condition is not None
    skip = "skip_fast" if job == "fast" else "skip_test-linux-x64"
    for clause in (f"needs.verify.outputs.{skip} != 'true'", "vars.FORGE_POOL_LABELS != ''", SAME_REPO):
        assert clause in condition
    assert re.findall(r"uses: (\S+)@[0-9a-f]{40}", block) == ["forge-ci/ci.yml/actions/pool-select"]
    assert "source: lease\n" in block and f"lease-job: {lane}\n" in block and f"fallback: {HOSTED}\n" in block
    assert "continue-on-error" not in block  # WF-003; the selector itself falls back to hosted
    assert "run:" not in block  # SEC-002: the OIDC token reaches nothing but the selector


@pytest.mark.parametrize("job", ["fast", "test-linux-x64", "signed-attestations"])
def test_a_skipped_lease_job_does_not_skip_what_follows(job: str) -> None:
    """Without a status function GitHub skips every descendant of a skipped job."""
    condition = field(jobs()[job], "if")
    assert condition and "!cancelled()" in condition
    if job != "signed-attestations":
        assert "needs.verify.result == 'success'" in condition
