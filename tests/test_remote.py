"""``prooft remote``: stamp only what a signed, worker-derived result proves. Fake transport, no network."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import hashlib
import json
from pathlib import Path
import subprocess
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from prooft import State, cli, remote
from prooft.attestation import Trailers
from prooft.ledger import DirLedger
from prooft.policy import Policy, PolicyError
from prooft.repo import Repo
from tests.conftest import commit

HOST = "x86_64-unknown-linux-gnu"
WIN = "x86_64-pc-windows-msvc"
GATES = (*(f"rust/{t}/{c}" for t in (HOST, WIN) for c in ("clippy", "dylint")), "rust/all/fmt")


def public_hex(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw.hex()


WORKER = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()


def policy_text(key: str = "") -> str:
    key = key or public_hex(WORKER)
    gates = "".join(f"  {g}: {{lane: rust}}\n" for g in GATES)
    return (
        "version: 1\n"
        f"remote:\n  repository: forge-ci/soldr\n  worker-keys: [{key}]\n"
        f"gates:\n{gates}"
        f"jobs:\n  ci.yml:lint: [{', '.join(GATES)}]\n"
    )


def step(tool: str, target: str) -> dict[str, Any]:
    cross = [] if target == HOST else ["--target", target]
    args = {
        "fmt": ["fmt", "--all", "--", "--check"],
        "clippy": ["clippy", "--workspace", "--all-targets", *cross, "--", "-D", "warnings"],
        "dylint": ["dylint", "--all", "--", "--workspace", "--all-targets", *cross],
    }[tool]
    return {"label": tool, "tool": tool, "target": target, "args": args, "status": "passed", "exit_code": 0}


def statement(repo: Repo) -> dict[str, Any]:
    head = repo.commit()
    return {
        "schema_version": 2,
        "session": "a" * 32,
        "repository": "forge-ci/soldr",
        "tree_id": head.tree,
        "base_commit": head.sha,
        "action": "lint",
        "args": ["rust", "--check", "--cross-dylint"],
        "exit_code": 0,
        "command_exit_code": 0,
        "steps": [step("fmt", HOST), *(step(t, p) for p in (HOST, WIN) for t in ("clippy", "dylint"))],
        "os": "linux",
        "arch": "x86_64",
        "issued_at_unix_ms": int(time.time() * 1000),
    }


def envelope(body: dict[str, Any], key: Ed25519PrivateKey = WORKER) -> dict[str, Any]:
    signer = public_hex(key)
    key_id = hashlib.sha256(bytes.fromhex(signer)).hexdigest()[:16]
    body = {**body, "signer": {"algorithm": "ed25519", "key_id": key_id, "public_key_hex": signer}}
    payload = json.dumps(body)
    return {
        "schema_version": 2,
        "domain": "soldr-remote-attestation-v2",
        "payload_canonical_json": payload,
        "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
        "signature_hex": key.sign(b"soldr-remote-attestation-v2\0" + payload.encode()).hex(),
        "statement": body,
    }


Edit = Callable[[dict[str, Any]], object]


class Worker:
    """A fake transport: what ``soldr lint --remote-only`` would leave behind, with one thing wrong."""

    def __init__(
        self,
        repo: Repo,
        *,
        edit: Edit | None = None,
        key: Ed25519PrivateKey = WORKER,
        tamper: Edit | None = None,
        text: Callable[[str], str] | None = None,
        code: int = 0,
        raises: BaseException | None = None,
        side_effect: Callable[[], object] | None = None,
    ) -> None:
        self.repo: Repo = repo
        self.edit: Edit | None = edit
        self.key: Ed25519PrivateKey = key
        self.tamper: Edit | None = tamper
        self.text: Callable[[str], str] | None = text
        self.code: int = code
        self.raises: BaseException | None = raises
        self.side_effect: Callable[[], object] | None = side_effect
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str], cwd: Path, timeout: float) -> int:
        self.calls.append(list(argv))
        body = statement(self.repo)
        if self.edit:
            self.edit(body)
        env = envelope(body, self.key)
        if self.tamper:
            self.tamper(env)
        if self.side_effect:
            self.side_effect()
        out = cwd / remote.EVIDENCE_PATH
        out.parent.mkdir(exist_ok=True)
        data = json.dumps(env)
        out.write_text(self.text(data) if self.text else data)
        if self.raises:
            raise self.raises
        return self.code


@pytest.fixture
def rust(dev: Repo) -> Repo:
    commit(dev, ".gitignore", "target/\n", "ignore target")
    commit(dev, "ci-attestations.yml", policy_text(), "remote policy")
    return dev


def run(repo: Repo, worker: Worker, **kwargs: Any) -> tuple[str, ...]:
    return remote.attest(repo, "HEAD", transport=worker, **kwargs)


def refused(repo: Repo, worker: Worker, match: str) -> None:
    before = repo.commit()
    with pytest.raises(remote.RemoteRefused, match=match):
        run(repo, worker)
    after = repo.commit()
    assert remote.TRAILER_KEY not in after.message
    if worker.side_effect is None:
        assert after.sha == before.sha


def test_a_verified_matrix_stamps_exactly_the_declared_gates(rust: Repo) -> None:
    worker = Worker(rust)
    assert set(run(rust, worker)) == set(GATES)
    assert worker.calls == [["soldr", "lint", "--check", "--cross-dylint", "--remote-only"]]
    assert rust.verify().ok(*GATES)


def test_a_worktree_result_without_a_repository_name_is_bound_by_its_tree(rust: Repo) -> None:
    """soldr's worktree sessions carry no manifest, so their signed `repository` is absent."""
    assert set(run(rust, Worker(rust, edit=without("repository")))) == set(GATES)


def test_a_remote_stamp_is_not_a_plain_attestation(rust: Repo) -> None:
    """GATE-010 verifiers (ci-lint, older prooft) must not credit the marker alone."""
    run(rust, Worker(rust))
    assert Trailers.parse(rust.commit().message).attestations == ()


def put(**change: Any) -> Edit:
    def edit(target: dict[str, Any]) -> None:
        target.update(change)

    return edit


def without(name: str) -> Edit:
    def edit(body: dict[str, Any]) -> None:
        del body[name]

    return edit


def extra_step(body: dict[str, Any]) -> None:
    body["steps"].append({**step("clippy", WIN), "status": "failed"})


def pad_payload(env: dict[str, Any]) -> None:
    env["payload_canonical_json"] += " "


def edit_shown(env: dict[str, Any]) -> None:
    env["statement"]["tree_id"] = "0" * 40


def halve(data: str) -> str:
    return data[: len(data) // 2]


def always(replacement: str) -> Callable[[str], str]:
    def text(_: str) -> str:
        return replacement

    return text


def drop(tool: str, target: str) -> Edit:
    def edit(body: dict[str, Any]) -> None:
        body["steps"] = [s for s in body["steps"] if (s["tool"], s["target"]) != (tool, target)]

    return edit


def patch_step(index: int, **change: Any) -> Edit:
    def edit(body: dict[str, Any]) -> None:
        body["steps"][index].update(change)

    return edit


@pytest.mark.parametrize(
    ("edit", "match"),
    [
        (put(tree_id="0" * 40), "tree"),
        (put(base_commit="0" * 40), "commit"),
        (without("base_commit"), "commit"),
        (put(repository="evil/soldr"), "repository"),
        (put(action="test"), "not a full"),
        (put(args=["rust", "--check"]), "not a full"),
        (put(exit_code=1), "exit code"),
        (put(command_exit_code=101), "exit code"),
        (without("command_exit_code"), "exit code"),
        (put(issued_at_unix_ms=int((time.time() - 3600) * 1000)), "older than this run"),
        (drop("clippy", WIN), f"rust/{WIN}/clippy"),
        (drop("fmt", HOST), "rust/all/fmt"),
        (patch_step(1, status="failed", exit_code=101), "failed"),
        (patch_step(1, status="skipped"), "skipped"),
        (patch_step(1, status="missing"), "missing"),
        (patch_step(1, exit_code=None), "exit code"),
        (patch_step(1, args=["clippy", "-p", "one"]), f"rust/{HOST}/clippy"),
        (extra_step, "failed"),
    ],
)
def test_wrong_evidence_is_refused(rust: Repo, edit: Edit, match: str) -> None:
    refused(rust, Worker(rust, edit=edit), match)


@pytest.mark.parametrize(
    ("tamper", "match"),
    [
        (put(schema_version=1), "schema"),
        (put(domain="other"), "domain"),
        (pad_payload, "sha256"),
        (put(signature_hex="0" * 128), "signature"),
        (edit_shown, "differs"),
    ],
)
def test_tampering_is_refused(rust: Repo, tamper: Edit, match: str) -> None:
    refused(rust, Worker(rust, tamper=tamper), match)


def test_a_worker_whose_key_is_not_pinned_is_refused(rust: Repo) -> None:
    refused(rust, Worker(rust, key=OTHER), "signature")


@pytest.mark.parametrize(
    ("options", "match"),
    [
        ({"code": 1}, "exited 1"),
        ({"code": 255}, "exited 255"),
        ({"code": -9}, "exited -9"),
        ({"raises": ConnectionResetError("connection dropped")}, "connection dropped"),
        ({"raises": subprocess.TimeoutExpired("soldr", 5)}, "timed out"),
        ({"text": halve}, "truncated or malformed"),
        ({"text": always("")}, "truncated or malformed"),
        ({"text": always("[]")}, "truncated or malformed"),
        ({"text": always('{"schema_version": 1, "exit_code": 0}')}, "schema"),
    ],
)
def test_transport_failures_fail_closed(rust: Repo, options: dict[str, Any], match: str) -> None:
    refused(rust, Worker(rust, **options), match)


def test_a_result_left_by_an_earlier_run_is_never_read(rust: Repo) -> None:
    out = rust.root / remote.EVIDENCE_PATH
    out.parent.mkdir()
    out.write_text(json.dumps(envelope(statement(rust))))
    with pytest.raises(remote.RemoteRefused, match="no signed result"):
        remote.attest(rust, "HEAD", transport=lambda argv, cwd, timeout: 0)
    assert remote.TRAILER_KEY not in rust.commit().message


@pytest.mark.parametrize("path", [".gitignore", "untracked.rs"])
def test_a_dirty_worktree_is_refused_before_the_run(rust: Repo, path: str) -> None:
    (rust.root / path).write_text("target/\nchanged\n")
    worker = Worker(rust)
    refused(rust, worker, "dirty")
    assert worker.calls == []


def test_a_worktree_dirtied_during_the_run_is_refused(rust: Repo) -> None:
    worker = Worker(rust, side_effect=lambda: (rust.root / "new.rs").write_text("x"))
    refused(rust, worker, "dirty")


def test_a_head_moved_during_the_run_is_refused(rust: Repo) -> None:
    worker = Worker(rust, side_effect=lambda: commit(rust, "new.rs", "x", "moved"))
    refused(rust, worker, "HEAD moved")


def test_a_policy_without_pinned_keys_is_refused(dev: Repo) -> None:
    commit(dev, "ci-attestations.yml", f"version: 1\ngates:\n  rust/{HOST}/clippy: {{lane: rust}}\n", "no remote")
    refused(dev, Worker(dev), "remote")


def test_the_pinned_key_comes_from_the_base_not_the_head(rust: Repo) -> None:
    base = rust.commit().sha
    commit(rust, "ci-attestations.yml", policy_text(public_hex(OTHER)), "swap key")
    with pytest.raises(remote.RemoteRefused, match="signature"):
        remote.attest(rust, base, transport=Worker(rust, key=OTHER))


@pytest.mark.parametrize("value", ["remote:\n  repository: a/b\n  worker-keys: [zz]", "remote: {repository: a/b}"])
def test_a_bad_remote_section_is_a_policy_error(value: str) -> None:
    with pytest.raises(PolicyError, match="worker-keys"):
        Policy.parse(f"version: 1\n{value}\n")


def test_hosted_plan_needs_the_signed_evidence(rust: Repo, tmp_path: Path) -> None:
    base = rust.commit().sha
    commit(rust, "lib.rs", "x", "work")
    store = tmp_path / "evidence"
    run(rust, Worker(rust), ledger=store)
    bare = rust.plan(base)
    assert bare.skipped == ()
    assert bare.verdict.state("rust/all/fmt") is State.UNPROVEN
    assert rust.plan(base, ledger=DirLedger(store)).skipped == ("ci.yml:lint",)
    assert rust.plan(base, ledger=DirLedger(tmp_path / "empty")).skipped == ()


def test_evidence_does_not_carry_to_another_tree(rust: Repo, tmp_path: Path) -> None:
    base = rust.commit().sha
    commit(rust, "lib.rs", "x", "work")
    store = tmp_path / "evidence"
    run(rust, Worker(rust), ledger=store)
    stamped = rust.commit().message
    commit(rust, "lib.rs", "y", "more")
    rust.git.amend_message(stamped)
    assert rust.plan(base, ledger=DirLedger(store)).skipped == ()


def test_cli_exits_nonzero_and_names_the_cause(
    rust: Repo, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(remote, "run_soldr", Worker(rust, code=75))
    assert cli.main(["-C", str(rust.root), "remote", "--base", "HEAD"]) == 1
    assert "exited 75" in capsys.readouterr().err
    monkeypatch.setattr(remote, "run_soldr", Worker(rust))
    assert cli.main(["-C", str(rust.root), "remote", "--base", "HEAD"]) == 0
    assert "attested rust/all/fmt" in capsys.readouterr().out
