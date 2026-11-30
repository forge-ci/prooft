"""Signed scoped attestations (forge-ci/prooft#23): record v3 + a Sigstore bundle in the ledger.

Every test here is offline: a self-signed test CA plays Fulcio and a fake
(unsigned) OIDC token plays GitHub's. The real Sigstore path is the opt-in
``test_live_sigstore_roundtrip`` (``PROOFT_LIVE_SIGSTORE=1`` inside a GitHub
Actions job with ``id-token: write``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import time

import pytest

pytest.importorskip("cryptography")

from prooft.attestation import Attestation, Trailers, append
from prooft.cli import main
from prooft.ledger import DirLedger
from prooft.repo import Repo
from prooft.signing import ScopeOwners, SignedCheck, SigstorePublic, SigstoreSigner, bundle_digest
from prooft.sim.fulcio import FakeFulcio, fake_token
from prooft.verify import State
from tests.conftest import commit

GATE = "python/all/lint"
WORKFLOW = "acme/app/.github/workflows/ci.yml@refs/heads/main"
OWNERS_HOUSE_WF = "forge-ci/house/.github/workflows/ci.yml@refs/heads/main"
OWNERS = {
    "version": 1,
    "scopes": {
        "acme": {"repository_owner_id": "100", "repository_ids": ["200"], "job_workflow_refs": [WORKFLOW]},
        "house": {"repository_owner_id": "300", "job_workflow_refs": [OWNERS_HOUSE_WF]},
    },
}


@pytest.fixture
def fulcio() -> FakeFulcio:
    return FakeFulcio.create()


def acme_token(**claims: str) -> str:
    return fake_token(
        repository_owner_id=claims.get("owner", "100"),
        repository_id=claims.get("repo", "200"),
        job_workflow_ref=claims.get("workflow", WORKFLOW),
    )


def check(fulcio: FakeFulcio, ledger: DirLedger) -> SignedCheck:
    return SignedCheck(trust=fulcio.trust_root(), owners=ScopeOwners.from_mapping(OWNERS), bundles=ledger)


def signed_pass(dev: Repo, fulcio: FakeFulcio, ledger: DirLedger, scope: str = "acme", token: str = "") -> str:
    return dev.lane("lint").record(scope=scope, signer=fulcio.signer(token or acme_token()), bundles=ledger)


def state(dev: Repo, fulcio: FakeFulcio, ledger: DirLedger, scope: str = "acme", rev: str = "HEAD") -> State:
    return dev.verify(rev, scope=scope, signed=check(fulcio, ledger)).state(GATE)


def forge(dev: Repo, sig: str, *, scope: str = "acme", gate: str = GATE) -> None:
    """What a tenant can do without a key: write any v3 trailer with a correct stamp."""
    head = dev.commit()
    att = Attestation.new(gate, tree=head.tree, parents=head.parents, lane="lint", scope=scope, sig=sig)
    assert att.intact
    dev.git.amend_message(append(head.message, [att]))


def bundle_of(dev: Repo, ledger: DirLedger) -> bytes:
    (att,) = Trailers.parse(dev.commit().message).attestations
    data = ledger.bundle(att.sig)
    assert data is not None
    return data


# ── the happy path ───────────────────────────────────────────────────────


def test_signed_pass_is_v3_and_verifies(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger)
    (att,) = Trailers.parse(dev.commit().message).attestations
    assert '"v":3' in att.to_json() and att.sig and att.intact
    assert bundle_digest(bundle_of(dev, ledger)) == att.sig
    statement = json.loads(base64.b64decode(json.loads(bundle_of(dev, ledger))["dsseEnvelope"]["payload"]))
    tree = dev.commit().tree
    assert statement["subject"][0] == {
        "name": f"git-tree:{tree}",
        "digest": {"sha256": hashlib.sha256(tree.encode()).hexdigest()},
    }
    assert statement["predicateType"] == "https://forge-ci.com/prooft/attestation/v3"
    assert state(dev, fulcio, ledger) is State.VALID


# ── 1. forged stamps ─────────────────────────────────────────────────────


def test_forged_v3_record_without_a_bundle_is_unsigned(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    forge(dev, "f" * 64)
    assert state(dev, fulcio, DirLedger(tmp_path)) is State.UNSIGNED


def test_bundle_whose_signature_does_not_cover_the_payload_is_bad(
    dev: Repo, fulcio: FakeFulcio, tmp_path: Path
) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger, scope="acme")
    bundle = json.loads(bundle_of(dev, ledger))
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    statement["predicate"]["scope"] = "house"  # re-point a valid signature at another payload
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    sig = ledger.record_bundle(json.dumps(bundle).encode())
    forge(dev, sig, scope="house")
    assert state(dev, fulcio, ledger, scope="house") is State.BAD_SIGNATURE


def test_bundle_from_another_ca_is_bad(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    rogue = FakeFulcio.create()  # the tenant runs its own "Fulcio"
    signed_pass(dev, rogue, ledger, scope="house", token=acme_token(owner="300", workflow=OWNERS_HOUSE_WF))
    assert state(dev, fulcio, ledger, scope="house") is State.BAD_SIGNATURE


def test_swapped_bundle_does_not_match_the_record_sig(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger)
    real = bundle_of(dev, ledger)
    (att,) = Trailers.parse(dev.commit().message).attestations
    ledger.bundle_path(att.sig).write_bytes(real.replace(b'"', b' "', 1))  # same JSON, other bytes
    assert state(dev, fulcio, ledger) is State.BAD_SIGNATURE


def test_unsigned_v2_pass_is_still_valid_locally_but_unsigned_when_required(
    dev: Repo, fulcio: FakeFulcio, tmp_path: Path
) -> None:
    dev.lane("lint").record(scope="acme")
    assert dev.verify(scope="acme").state(GATE) is State.VALID
    assert dev.verify().state(GATE) is State.VALID
    assert state(dev, fulcio, DirLedger(tmp_path)) is State.UNSIGNED


def test_v1_pass_is_unsigned_when_required(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    dev.lane("lint").record()
    assert '"v":1' in dev.commit().message
    assert state(dev, fulcio, DirLedger(tmp_path)) is State.UNSIGNED


# ── 2. other-scope stamps ────────────────────────────────────────────────


def test_owner_a_signing_for_scope_b_is_not_owned(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger, scope="house")  # acme's identity, house's scope
    assert state(dev, fulcio, ledger, scope="house") is State.SCOPE_NOT_OWNED


def test_unlisted_workflow_of_the_owner_is_not_owned(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger, token=acme_token(workflow="acme/app/.github/workflows/evil.yml@refs/heads/x"))
    assert state(dev, fulcio, ledger) is State.SCOPE_NOT_OWNED


def test_other_repository_of_the_owner_is_not_owned(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger, token=acme_token(repo="999"))
    assert state(dev, fulcio, ledger) is State.SCOPE_NOT_OWNED


def test_bundle_replayed_onto_another_tree_is_a_subject_mismatch(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger)
    (att,) = Trailers.parse(dev.commit().message).attestations
    commit(dev, "src/new.py", "x = 1\n", "new tree")
    forge(dev, att.sig)
    assert state(dev, fulcio, ledger) is State.SUBJECT_MISMATCH


def test_bundle_replayed_onto_another_gate_is_a_subject_mismatch(dev: Repo, fulcio: FakeFulcio, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger)
    (att,) = Trailers.parse(dev.commit().message).attestations
    head = dev.commit()
    other = Attestation.new(
        "python/linux-x64/test", tree=head.tree, parents=head.parents, lane="tests", scope="acme", sig=att.sig
    )
    dev.git.amend_message(append(head.message, [other]))
    assert (
        dev.verify(scope="acme", signed=check(fulcio, ledger)).state("python/linux-x64/test") is State.SUBJECT_MISMATCH
    )


def test_bundle_replayed_under_another_lease_scope_is_a_scope_mismatch(
    dev: Repo, fulcio: FakeFulcio, tmp_path: Path
) -> None:
    ledger = DirLedger(tmp_path)
    signed_pass(dev, fulcio, ledger)
    (att,) = Trailers.parse(dev.commit().message).attestations
    forge(dev, att.sig, scope="house")  # the trailer lies about the scope; the signed predicate does not
    assert state(dev, fulcio, ledger, scope="house") is State.SCOPE_MISMATCH


# ── 3. replay past max-age ───────────────────────────────────────────────


def test_old_signature_is_stale_even_if_the_record_claims_now(dev: Repo, tmp_path: Path) -> None:
    ledger = DirLedger(tmp_path)
    old = FakeFulcio.create(now=time.time() - 3 * 24 * 3600)  # certificate minted three days ago
    signed_pass(dev, old, ledger)
    (att,) = Trailers.parse(dev.commit().message).attestations
    forge(dev, att.sig)  # fresh `at` in the trailer
    assert dev.verify(scope="acme", signed=check(old, ledger)).state(GATE) is State.STALE


# ── policy file + CLI ────────────────────────────────────────────────────


def test_scope_owner_policy_rejects_names_instead_of_ids() -> None:
    with pytest.raises(ValueError, match="repository_owner_id"):
        ScopeOwners.from_mapping(
            {"version": 1, "scopes": {"a": {"repository_owner_id": "acme", "job_workflow_refs": ["x"]}}}
        )
    with pytest.raises(ValueError, match="job_workflow_refs"):
        ScopeOwners.from_mapping({"version": 1, "scopes": {"a": {"repository_owner_id": "1", "job_workflow_refs": []}}})


def test_cli_verify_require_signed(
    dev: Repo, fulcio: FakeFulcio, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger = DirLedger(tmp_path / "ledger")
    policy = tmp_path / "owners.json"
    policy.write_text(json.dumps(OWNERS))
    ca = tmp_path / "ca.pem"
    ca.write_bytes(fulcio.ca_pem)
    base = ["-C", str(dev.root), "verify", "--scope", "acme", "--require-signed"]
    flags = ["--scope-policy", str(policy), "--trust-root", str(ca), "--ledger", str(ledger.root)]
    dev.lane("lint").record(scope="acme")
    assert main([*base, *flags]) == 1
    assert "unsigned" in capsys.readouterr().out
    signed_pass(dev, fulcio, ledger)
    assert main([*base, *flags]) == 0
    assert main(base) == 2  # --require-signed needs a policy and a ledger


@pytest.mark.skipif(os.environ.get("PROOFT_LIVE_SIGSTORE") != "1", reason="opt-in: real Sigstore + GitHub OIDC")
def test_live_sigstore_roundtrip(dev: Repo, tmp_path: Path) -> None:  # pragma: no cover - network
    ledger = DirLedger(tmp_path)
    dev.lane("lint").record(scope="live", signer=SigstoreSigner(), bundles=ledger)
    signed = SigstorePublic().open(bundle_of(dev, ledger))
    owners = ScopeOwners.from_mapping(
        {
            "version": 1,
            "scopes": {
                "live": {
                    "repository_owner_id": signed.identity.repository_owner_id,
                    "job_workflow_refs": [signed.identity.job_workflow_ref],
                }
            },
        }
    )
    assert dev.verify(scope="live", signed=SignedCheck(SigstorePublic(), owners, ledger)).state(GATE) is State.VALID


@pytest.mark.parametrize(
    ("overrides", "tamper", "error"),
    [
        ({}, False, ""),
        ({"--repository": "other/app"}, False, "certificate"),
        ({"--ref": "refs/heads/other"}, False, "certificate"),
        ({"--workflow": "acme/app/.github/workflows/other.yml@refs/heads/main"}, False, "certificate"),
        ({"--head": "0" * 40}, False, "head"),
        ({"--check": "python/all/types"}, False, "check set"),
        ({}, True, "payload"),
    ],
)
def test_verify_signed_ci(
    dev: Repo,
    fulcio: FakeFulcio,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    overrides: dict[str, str],
    tamper: bool,
    error: str,
) -> None:
    head = dev.commit().sha
    token = fake_token(
        repository_owner_id="100", repository_id="200", job_workflow_ref=WORKFLOW, repository="acme/app", sha=head
    )
    monkeypatch.setattr("prooft.cli.SigstoreSigner", lambda: fulcio.signer(token))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_SHA", head)
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "200")
    output = tmp_path / "lint"
    prefix = ["-C", str(dev.root)]
    assert main([*prefix, "sign-ci", "lint", str(output)]) == 0
    assert dev.commit().sha == head
    payload = output / "attestation.json"
    if tamper:
        payload.write_bytes(payload.read_bytes() + b" ")
    ca = tmp_path / "ca.pem"
    ca.write_bytes(fulcio.ca_pem)
    expected = {
        "--repository": "acme/app",
        "--workflow": WORKFLOW,
        "--ref": "refs/heads/main",
        "--head": head,
        "--check": GATE,
        **overrides,
    }
    argv = [*prefix, "verify-signed", str(payload), str(output / "attestation.sigstore.json"), "--trust-root", str(ca)]
    for flag, value in expected.items():
        argv.extend([flag, value])
    assert main(argv) == (1 if error else 0)
    assert error in capsys.readouterr().err
