"""Signed remote results and the ``Ci-Remote-Attestation`` records that name them (see ``prooft.remote``)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import re
from typing import cast

from prooft.git import Commit, Git
from prooft.policy import Policy, RemotePolicy

TRAILER_KEY = "Ci-Remote-Attestation"
SCHEMA = 2
DOMAIN = "soldr-remote-attestation-v2"
FMT_GATE = "rust/all/fmt"
LINT_GATE = "rust/all/lint"
_TARGET_GATE = re.compile(r"rust/(?P<target>[^/]+)/(?P<tool>clippy|dylint)")
_TRAILER = re.compile(rf"^{TRAILER_KEY}:\s*(?P<body>\{{.*\}})\s*$", re.MULTILINE)
_STARTED = re.compile(rf"^{TRAILER_KEY}:[ \t]*\{{", re.MULTILINE)


class RemoteRefused(RuntimeError):
    """The remote result does not prove this commit."""


@dataclass(frozen=True)
class RemoteStep:
    """One verified step reported inside a signed remote lint statement."""

    label: object
    status: object
    exit_code: object
    tool: object
    target: object
    args: tuple[object, ...]


@dataclass(frozen=True)
class RemoteStatement:
    """Typed view of a verified remote worker lint statement."""

    schema_version: object
    tree_id: str | None
    repository: str | None
    action: str | None
    args: tuple[object, ...]
    work_dir: object | None
    exit_code: object
    command_exit_code: object
    issued_at_unix_ms: object
    arch: str | None
    steps: tuple[RemoteStep, ...]
    commit: str | None = None
    base_commit: str | None = None


Statement = RemoteStatement


@dataclass(frozen=True)
class RemoteRecord:
    gate: str
    tree: str
    evidence: str

    def to_trailer(self) -> str:
        body = {"v": 1, "gate": self.gate, "tree": self.tree, "evidence": self.evidence}
        return f"{TRAILER_KEY}: {json.dumps(body, sort_keys=True, separators=(',', ':'))}"


def _as_map(value: object) -> Mapping[object, object]:
    return cast(Mapping[object, object], value) if isinstance(value, Mapping) else {}


def _as_tuple(value: object) -> tuple[object, ...]:
    return tuple(cast(list[object], value)) if isinstance(value, list) else ()


def _parse_step(raw: object) -> RemoteStep:
    m = _as_map(raw)
    return RemoteStep(
        label=m.get("label"),
        status=m.get("status"),
        exit_code=m.get("exit_code"),
        tool=m.get("tool"),
        target=m.get("target"),
        args=_as_tuple(m.get("args")),
    )


def _as_opt_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _parse_statement(raw: Mapping[object, object]) -> RemoteStatement:
    return RemoteStatement(
        schema_version=raw.get("schema_version"),
        tree_id=_as_opt_str(raw.get("tree_id")),
        repository=_as_opt_str(raw.get("repository")),
        action=_as_opt_str(raw.get("action")),
        args=_as_tuple(raw.get("args")),
        work_dir=raw.get("work_dir"),
        exit_code=raw.get("exit_code"),
        command_exit_code=raw.get("command_exit_code"),
        issued_at_unix_ms=raw.get("issued_at_unix_ms"),
        arch=_as_opt_str(raw.get("arch")),
        steps=tuple(_parse_step(item) for item in _as_tuple(raw.get("steps"))),
        commit=_as_opt_str(raw.get("commit")),
        base_commit=_as_opt_str(raw.get("base_commit")),
    )


def records(message: str) -> tuple[RemoteRecord, ...]:
    """The well-formed remote records; a malformed one is ignored, so its gate runs."""
    out: list[RemoteRecord] = []
    for match in _TRAILER.finditer(message):
        try:
            raw = _as_map(json.loads(match.group("body")))
        except ValueError:
            continue
        gate, tree, evidence = (raw.get(name) for name in ("gate", "tree", "evidence"))
        if raw.get("v") == 1 and isinstance(gate, str) and isinstance(tree, str) and isinstance(evidence, str):
            out.append(RemoteRecord(gate, tree, evidence))
    return tuple(out)


def unreadable(message: str) -> tuple[str, ...]:
    """Remote records that were started but cannot be read (cut off, bad JSON, unknown version)."""
    count = len(_STARTED.findall(message)) - len(records(message))
    return (f"malformed {TRAILER_KEY} trailer",) * count


def _check_signature(key: str, message: bytes, signature: str) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature  # noqa: PLC0415  (optional extra)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415  (optional extra)
            Ed25519PublicKey,
        )
    except ImportError as exc:
        raise RemoteRefused("checking a remote result needs cryptography: install prooft[remote]") from exc
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(signature), message)
    except (InvalidSignature, ValueError):
        return False
    return True


def open_evidence(data: bytes, pinned: RemotePolicy) -> RemoteStatement:
    """The signed statement, once a pinned worker key vouches for it."""
    try:
        envelope = _as_map(json.loads(data))
    except ValueError as exc:
        raise RemoteRefused(f"the remote result is truncated or malformed: {exc}") from exc
    if not envelope:
        raise RemoteRefused("the remote result is truncated or malformed: not a JSON object")
    if envelope.get("schema_version") != SCHEMA:
        raise RemoteRefused(f"unsigned or unsupported result (schema {envelope.get('schema_version')!r}, want 2)")
    if envelope.get("domain") != DOMAIN:
        raise RemoteRefused(f"unexpected signature domain {envelope.get('domain')!r}")
    payload, signature = envelope.get("payload_canonical_json"), envelope.get("signature_hex")
    if not isinstance(payload, str) or not isinstance(signature, str):
        raise RemoteRefused("the remote result is truncated or malformed: no signed payload")
    if hashlib.sha256(payload.encode()).hexdigest() != envelope.get("payload_sha256"):
        raise RemoteRefused("payload_sha256 does not match the signed payload")
    message = DOMAIN.encode() + b"\0" + payload.encode()
    if not any(_check_signature(key, message, signature) for key in pinned.worker_keys):
        raise RemoteRefused("signature does not verify against any worker key pinned by the base policy")
    try:
        raw_statement = _as_map(json.loads(payload))
    except ValueError as exc:
        raise RemoteRefused(f"the signed payload is malformed: {exc}") from exc
    if raw_statement != envelope.get("statement") or raw_statement.get("schema_version") != SCHEMA:
        raise RemoteRefused("the displayed statement differs from the signed payload")
    return _parse_statement(raw_statement)


def signed_at_of(statement: RemoteStatement) -> float:
    issued = statement.issued_at_unix_ms
    if type(issued) is not int:
        raise RemoteRefused("the signed result has no issue time")
    return issued / 1000


def _exit_ok(value: object) -> bool:
    return type(value) is int and value == 0


def check_run(statement: RemoteStatement, pinned: RemotePolicy, tree: str) -> None:
    """The result is one successful full lint of ``tree`` in the pinned repository."""
    if statement.tree_id != tree:
        raise RemoteRefused(f"the worker linted tree {statement.tree_id!r}, not {tree[:12]}")
    repository = statement.repository
    # soldr signs no repository for a worktree session (it carries no manifest), so an
    # absent name is accepted: the tree id above already binds every byte that was linted.
    if repository is not None and str(repository).lower() != pinned.repository.lower():
        raise RemoteRefused(f"the result is for repository {repository!r}, not {pinned.repository!r}")
    words = statement.args
    full = bool(words) and words[0] == "rust" and "--check" in words and "--cross-dylint" in words
    if statement.action != "lint" or not full or statement.work_dir is not None:
        raise RemoteRefused(f"the result is not a full remote lint: {statement.action!r} {list(words)}")
    codes = (statement.exit_code, statement.command_exit_code)
    if not all(_exit_ok(code) for code in codes):
        raise RemoteRefused(f"the worker did not report exit code 0 (got {codes})")


def _in_scope(args: tuple[object, ...], tool: str, target: str, host: str) -> bool:
    """soldr's ``step_matches_push_scope``: the exact Clippy/Dylint scope ``./push`` lints."""
    words = [str(a) for a in args]
    named = f"--target={target}" in words or ("--target", target) in itertools.pairwise(words)
    other = any(w == "--target" or w.startswith("--target=") for w in words)
    if not (named or (target == host and not other)):
        return False
    if words[:1] != [tool] or "--workspace" not in words or "--all-targets" not in words:
        return False
    if tool == "clippy":
        return ["--", "-D", "warnings"] in [words[i : i + 3] for i in range(len(words))]
    return "--all" in words


def _steps(statement: RemoteStatement) -> tuple[RemoteStep, ...]:
    """Every step the worker recorded, all of which passed with exit code 0."""
    for step in statement.steps:
        if step.status != "passed":
            raise RemoteRefused(f"step {step.label!r} is {step.status!r}, not passed")
        if not _exit_ok(step.exit_code):
            raise RemoteRefused(f"step {step.label!r} has no exit code 0")
    return statement.steps


def _proves(step: RemoteStep, gate: str, host: str) -> bool:
    match = _TARGET_GATE.fullmatch(gate)
    if match is None:  # FMT_GATE
        return step.tool == "fmt" and "--all" in step.args and "--check" in step.args
    named = (step.tool, step.target) == (match["tool"], match["target"])
    return named and _in_scope(step.args, match["tool"], match["target"], host)


def proven_gates(statement: RemoteStatement, policy: Policy) -> tuple[str, ...]:
    """Every declared gate a remote lint covers, all passed; refuses a partial matrix.

    ``rust/all/fmt``, each ``rust/<target>/{clippy,dylint}`` and the aggregate
    ``rust/all/lint``. Other gates (tests, guards, Python) are never remote.
    """
    steps = _steps(statement)
    host = f"{statement.arch}-unknown-linux-gnu"
    matrix = [g for g in policy.gates if _TARGET_GATE.fullmatch(g)]
    if not matrix:
        raise RemoteRefused(f"{policy.source} declares no rust/<target>/clippy or dylint gate to prove remotely")
    needed = matrix + ([FMT_GATE] if FMT_GATE in policy.gates or LINT_GATE in policy.gates else [])
    absent = [g for g in needed if not any(_proves(s, g, host) for s in steps)]
    if absent:
        raise RemoteRefused(f"required steps absent or out of scope: {', '.join(absent)}")
    return tuple(g for g in policy.gates if g in needed or g == LINT_GATE)


@dataclass(frozen=True)
class RemoteCheck:
    """Re-check a stamped record against its signed evidence (``load``: sha256 -> bytes)."""

    policy: Policy
    load: Callable[[str], bytes | None]

    def check(self, record: RemoteRecord, commit: Commit) -> float:
        """When the worker signed the proof of ``record.gate`` on ``commit``; else ``RemoteRefused``."""
        pinned = self.policy.remote
        data = self.load(record.evidence)
        if pinned is None or data is None:
            raise RemoteRefused(f"signed result {record.evidence[:12]} is not available")
        if hashlib.sha256(data).hexdigest() != record.evidence:
            raise RemoteRefused("the stored result does not hash to the record's evidence")
        statement = open_evidence(data, pinned)
        if record.tree != commit.tree:
            raise RemoteRefused(f"the record proves tree {record.tree[:12]}, commit has {commit.tree[:12]}")
        check_run(statement, pinned, commit.tree)
        if record.gate not in proven_gates(statement, self.policy):
            raise RemoteRefused("the signed result does not cover this gate")
        return signed_at_of(statement)


def evidence_dir(git: Git) -> Path:
    return git.git_dir() / "prooft" / "remote"
