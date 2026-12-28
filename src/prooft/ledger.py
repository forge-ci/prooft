"""Ledgers: hosted proofs that a lane's exact inputs passed.

A trailer proves a lane on the commit that carries it. A *ledger* proves it
for an input key, wherever that key turns up again: a merge-queue entry, a
rebased head, a PR whose author never ran the lane. Both answer one question,
"did these exact lane inputs pass?", so prooft reads both.

    ledger = DirLedger(".prooft/ledger")            # tests, build farms, caches
    ledger = GitHubArtifacts("obs-rust/obs-studio", token)  # obs-studio #699
    plan = prooft.open().queue(pr, q, base, ledger=ledger)

Only lanes that declare ``inputs`` have a key, so only they can use a ledger.
A ledger entry counts only within the lane's ``max-age-hours``.

A ledger may be asked for a ``scope``. A scoped entry lives under a scoped name
(``prooft-v2-{scope}-{lane}-{key}``), so one scope never satisfies another's
lookup, and an unscoped entry never satisfies a scoped lookup. Like the
attestation scope this is a correctness guard, not a security boundary:
without signing, whoever can write an entry can write any scope.

A ``DirLedger`` also holds the Sigstore bundles of signed (version 3) records,
content-addressed as ``prooft-v3-{sig}.sigstore.json``: a v3 trailer names its
bundle by sha256, so a newer pass of the same lane never overwrites the bundle
an older commit points at. Bundles are verified by ``prooft.signing``, never
trusted for being in the ledger.
"""

from __future__ import annotations

import calendar
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Protocol, TypedDict, cast
import urllib.parse
import urllib.request

from prooft.attestation import check_scope, check_sig
from prooft.policy import Policy
from prooft.verify import GateStatus, State, Verdict, fresh

DEFAULT_NAME = "prooft-v1-{lane}-{key}"
"""Ledger entry name; obs-studio's hosted proofs use ``lane-proof-v1-{lane}-{key}``."""
BUNDLE_NAME = "prooft-v3-{sig}.sigstore.json"
REMOTE_NAME = "prooft-remote-{sig}.json"
SCOPED_NAME = "prooft-v2-{scope}-{lane}-{key}"
"""What ``DEFAULT_NAME`` becomes for a scoped lookup (obs-studio: ``lane-proof-v2-{scope}-{lane}-{key}``)."""


class LedgerEntryJson(TypedDict, total=False):
    lane: str
    key: str
    at: float
    source: str
    scope: str


@dataclass(frozen=True)
class _ArtifactRecord:
    name: object
    expired: object
    created_at: float | None
    workflow_run_id: object

    @classmethod
    def from_raw(cls, value: object) -> _ArtifactRecord:
        m = _as_map(value)
        wf = _as_map(m.get("workflow_run"))
        return cls(
            name=m.get("name"),
            expired=m.get("expired"),
            created_at=_epoch(m.get("created_at")),
            workflow_run_id=wf.get("id"),
        )


@dataclass(frozen=True)
class WorkflowRunInfo:
    path: object
    event: object
    head_branch: object
    head_repository: object

    @classmethod
    def from_raw(cls, value: object) -> WorkflowRunInfo:
        m = _as_map(value)
        head_repo = _as_map(m.get("head_repository"))
        return cls(
            path=m.get("path"),
            event=m.get("event"),
            head_branch=m.get("head_branch"),
            head_repository=head_repo.get("full_name"),
        )


def entry_name(name: str, lane: str, key: str, scope: str = "") -> str | None:
    """The entry name for ``(lane, key, scope)``; None if ``name`` cannot express a scope."""
    if not scope:
        return name.format(lane=lane, key=key, scope="")
    check_scope(scope)
    if name == DEFAULT_NAME:
        name = SCOPED_NAME
    return name.format(lane=lane, key=key, scope=scope) if "{scope}" in name else None


@dataclass(frozen=True)
class Proof:
    lane: str
    key: str
    at: float
    source: str
    scope: str = ""


class Ledger(Protocol):
    def lookup(self, lane: str, key: str, scope: str = "") -> Proof | None:
        """The newest trusted proof for ``(lane, key)`` in ``scope`` ("" = unscoped), or None."""
        ...


@dataclass(frozen=True)
class DirLedger:
    """One JSON file per proof in a directory."""

    root: Path
    name: str = DEFAULT_NAME

    def _path(self, lane: str, key: str, scope: str) -> Path | None:
        name = entry_name(self.name, lane, key, scope)
        return None if name is None else Path(self.root) / (name + ".json")

    def record(self, lane: str, key: str, *, source: str, at: float | None = None, scope: str = "") -> Proof:
        proof = Proof(lane, key, time.time() if at is None else at, source, scope)
        path = self._path(lane, key, scope)
        if path is None:
            raise ValueError(f"ledger name {self.name!r} has no {{scope}}: it cannot hold scope {scope!r}")
        path.parent.mkdir(parents=True, exist_ok=True)
        body: LedgerEntryJson = {"lane": lane, "key": key, "at": proof.at, "source": source}
        if scope:
            body["scope"] = scope
        path.write_text(json.dumps(body) + "\n")
        return proof

    def bundle_path(self, sig: str) -> Path:
        return Path(self.root) / BUNDLE_NAME.format(sig=check_sig(sig))

    def record_bundle(self, bundle: bytes) -> str:
        """Store a Sigstore bundle; return its ``sig`` (sha256 of the bytes)."""
        sig = hashlib.sha256(bundle).hexdigest()
        path = self.bundle_path(sig)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bundle)
        return sig

    def bundle(self, sig: str) -> bytes | None:
        try:
            return self.bundle_path(sig).read_bytes()
        except (OSError, ValueError):
            return None

    def record_evidence(self, evidence: bytes) -> str:
        """Store a remote worker's signed result; return its sha256."""
        sig = hashlib.sha256(evidence).hexdigest()
        path = Path(self.root) / REMOTE_NAME.format(sig=sig)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(evidence)
        return sig

    def evidence(self, sig: str) -> bytes | None:
        """A stored remote result. Its signature is checked by ``prooft.remote``, not trusted for being here."""
        try:
            return (Path(self.root) / REMOTE_NAME.format(sig=check_sig(sig))).read_bytes()
        except (OSError, ValueError):
            return None

    def lookup(self, lane: str, key: str, scope: str = "") -> Proof | None:
        try:
            path = self._path(lane, key, scope)
            raw: Mapping[object, object] = _as_map(json.loads(path.read_text())) if path else {}
        except (OSError, ValueError):
            return None
        at = raw.get("at")
        if raw.get("lane") != lane or raw.get("key") != key or not isinstance(at, int | float):
            return None
        if raw.get("scope", "") != scope:
            return None
        return Proof(lane, key, float(at), str(raw.get("source", "")), scope)


def _as_map(value: object) -> Mapping[object, object]:
    """``value`` as a JSON object (empty if it is not one)."""
    return cast(Mapping[object, object], value) if isinstance(value, Mapping) else {}


def _as_list(value: object) -> list[object]:
    return list(cast(list[object], value)) if isinstance(value, list) else []


Fetch = Callable[[str], object]


def _github_fetch(token: str) -> Fetch:
    def fetch(url: str) -> object:
        request = urllib.request.Request(
            url, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)

    return fetch


_ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


def _epoch(stamp: object) -> float | None:
    if not isinstance(stamp, str) or not _ISO.match(stamp):
        return None
    return float(calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")))


@dataclass(frozen=True)
class GitHubArtifacts:
    """Artifacts named after the key, uploaded by a passing run (obs-studio #699).

    A proof counts only if the artifact is unexpired and the run that uploaded
    it is ``workflow`` (the CI workflow, not any workflow a comment or a
    dispatch can start), on a ``pull_request`` or ``merge_group`` event, from
    a branch of *this* repository (a fork's run executes the fork's workflow,
    so it proves nothing).
    """

    repository: str
    token: str = ""
    name: str = DEFAULT_NAME
    workflow: str = ".github/workflows/ci.yml"
    events: tuple[str, ...] = ("pull_request", "merge_group")
    fetch: Fetch | None = None

    def lookup(self, lane: str, key: str, scope: str = "") -> Proof | None:
        fetch = self.fetch or _github_fetch(self.token)
        api = f"https://api.github.com/repos/{self.repository}/actions"
        name = entry_name(self.name, lane, key, scope)
        if name is None:
            return None
        query = urllib.parse.urlencode({"name": name, "per_page": 20})
        best: Proof | None = None
        try:
            for item in _as_list(_as_map(fetch(f"{api}/artifacts?{query}")).get("artifacts")):
                art = _ArtifactRecord.from_raw(item)
                if (
                    art.name != name
                    or art.expired is not False
                    or art.created_at is None
                    or art.workflow_run_id is None
                ):
                    continue
                if best is not None and art.created_at <= best.at:
                    continue
                run = WorkflowRunInfo.from_raw(fetch(f"{api}/runs/{art.workflow_run_id}"))
                if self.trusted(run):
                    best = Proof(
                        lane,
                        key,
                        art.created_at,
                        f"run {art.workflow_run_id} ({run.event}, {run.head_branch})",
                        scope,
                    )
        except (OSError, ValueError):
            return None
        return best

    def trusted(self, run: WorkflowRunInfo | Mapping[object, object]) -> bool:
        info = run if isinstance(run, WorkflowRunInfo) else WorkflowRunInfo.from_raw(run)
        return info.path == self.workflow and info.event in self.events and info.head_repository == self.repository


def credit(
    verdict: Verdict,
    policy: Policy,
    keys: Mapping[str, str],
    ledger: Ledger,
    *,
    now: float | None = None,
    scope: str = "",
) -> Verdict:
    """Mark gates VALID when the ledger proves their lane's current input key.

    Only gates a trailer did not already prove, and never gates with a
    hard error (bad stamp, undeclared, duplicate, lane mismatch): those
    point at tampering, not at a missing proof.
    """
    current = time.time() if now is None else now
    replaceable = {
        State.MISSING,
        State.WRONG_TREE,
        State.WRONG_PARENTS,
        State.STALE,
        State.UNSCOPED,
        State.SCOPE_MISMATCH,
    }
    hits: dict[str, Proof | None] = {}
    statuses: list[GateStatus] = []
    for status in verdict.statuses:
        gate = policy.gates.get(status.gate)
        key = keys.get(gate.lane, "") if gate else ""
        if gate is None or status.state not in replaceable or not key:
            statuses.append(status)
            continue
        if gate.lane not in hits:
            hits[gate.lane] = ledger.lookup(gate.lane, key, scope) if scope else ledger.lookup(gate.lane, key)
        proof = hits[gate.lane]
        if proof is None or not fresh(proof.at, current, policy.max_age_seconds(gate.lane)):
            statuses.append(status)
            continue
        statuses.append(replace(status, state=State.VALID, detail=f"ledger: lane {gate.lane} passed ({proof.source})"))
    return replace(verdict, statuses=tuple(statuses))
