"""``prooft remote``: stamp gates from a remote worker's signed result, or not at all.

prooft runs ``soldr lint --check --cross-dylint --remote-only`` and reads the
signed v2 result it downloads (soldr#4490). Gates are stamped only when the
result is signed by a worker key pinned in the *base* policy, is for this
commit and tree (and names no other repository), is newer than the run that asked,
reports exit code 0, and passed every declared Rust lint gate. Anything else,
including a dropped connection, a timeout or a partial file, stamps nothing.

The stamp is a ``Ci-Remote-Attestation`` trailer naming the signed result by its
sha256. It is deliberately not a ``Ci-Attestation`` trailer: a verifier that
cannot check the signature does not see it, so the marker alone skips nothing.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
import re
import shlex
import subprocess
import time

from prooft.evidence import (
    TRAILER_KEY,
    RemoteRecord,
    RemoteRefused,
    check_run,
    evidence_dir,
    open_evidence,
    proven_gates,
    records,
    signed_at_of,
)
from prooft.git import Commit, Git
from prooft.ledger import DirLedger
from prooft.repo import Repo

__all__ = ["COMMAND", "DEFAULT_TIMEOUT", "EVIDENCE_PATH", "TRAILER_KEY", "RemoteRefused", "attest", "run_soldr"]

EVIDENCE_PATH = "target/attestation-v2.json"
COMMAND = ("soldr", "lint", "--check", "--cross-dylint", "--remote-only")
DEFAULT_TIMEOUT = 3600.0
CLOCK_SKEW_SECONDS = 60.0

#: ``(argv, cwd, timeout_seconds) -> exit code``; leaves ``EVIDENCE_PATH`` behind.
Transport = Callable[[Sequence[str], Path, float], int]


def run_soldr(argv: Sequence[str], cwd: Path, timeout: float) -> int:
    """The real transport: soldr's own remote-only client, output streamed."""
    return subprocess.run(list(argv), cwd=cwd, timeout=timeout, check=False).returncode


def _clean(git: Git) -> bool:
    # untracked files count: the worker's snapshot includes them, the commit does not
    return not git.run("status", "--porcelain", "--untracked-files=all").strip()


def _fetch(repo: Repo, transport: Transport, timeout: float) -> bytes:
    """Run the remote lint and return the result file *this* run wrote."""
    out = repo.root / EVIDENCE_PATH
    out.unlink(missing_ok=True)
    try:
        code = transport(COMMAND, repo.root, timeout)
    except subprocess.TimeoutExpired as exc:
        raise RemoteRefused(f"the remote run timed out after {timeout:.0f}s") from exc
    except OSError as exc:
        raise RemoteRefused(f"the remote run failed: {exc}") from exc
    if code != 0:
        raise RemoteRefused(f"`{shlex.join(COMMAND)}` exited {code}")
    try:
        return out.read_bytes()
    except OSError as exc:
        raise RemoteRefused(f"the run left no signed result at {EVIDENCE_PATH}") from exc


def attest(
    repo: Repo,
    base: str,
    *,
    transport: Transport | None = None,
    ledger: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[str, ...]:
    """Lint HEAD remotely and stamp every gate the signed result proves. Returns those gates.

    The pinned keys and the required gates come from ``base``. No local Rust
    compilation is ever started: ``--remote-only`` fails instead.
    """
    policy = repo.policy(base)
    pinned = policy.remote
    if pinned is None:
        raise RemoteRefused(f"{policy.source} has no `remote:` section pinning worker keys")
    if not _clean(repo.git):
        raise RemoteRefused("working tree is dirty (modified or untracked files): commit first")
    before = repo.commit()
    started = time.time()
    data = _fetch(repo, transport or run_soldr, timeout)
    head = repo.commit()
    if (head.tree, head.parents) != (before.tree, before.parents):
        raise RemoteRefused("HEAD moved during the remote run")
    if not _clean(repo.git):
        raise RemoteRefused("working tree became dirty during the remote run")
    statement = open_evidence(data, pinned)
    check_run(statement, pinned, head.tree)
    commit = statement.commit or statement.base_commit
    if commit != before.sha:
        raise RemoteRefused(f"the result is for commit {commit!r}, not {before.sha[:12]}")
    if signed_at_of(statement) < started - CLOCK_SKEW_SECONDS:
        raise RemoteRefused("the signed result is older than this run")
    gates = proven_gates(statement, policy)
    sha = DirLedger(evidence_dir(repo.git)).record_evidence(data)
    if ledger is not None:
        DirLedger(ledger).record_evidence(data)
    _stamp(repo, head, [RemoteRecord(gate, head.tree, sha) for gate in gates])
    return gates


def _stamp(repo: Repo, head: Commit, new: list[RemoteRecord]) -> None:
    replaced = {record.gate for record in new}
    old = {r.to_trailer() for r in records(head.message) if r.gate in replaced}
    body = "\n".join(line for line in head.message.rstrip("\n").splitlines() if line not in old).rstrip("\n")
    last = body.split("\n\n")[-1].splitlines()
    joined = "\n\n" in body and all(re.match(r"[A-Za-z][A-Za-z0-9-]*: ", line) for line in last)
    trailers = "\n".join(record.to_trailer() for record in new)
    repo.git.amend_message(body + ("\n" if joined else "\n\n") + trailers + "\n")
