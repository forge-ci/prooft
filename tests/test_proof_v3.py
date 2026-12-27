"""Tests for compact ``Ci-Proof:`` v3 trailers, auth modes, byte size, and dual v1/v2 + v3 support."""

# pyright: strict

from __future__ import annotations

import json
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
import pytest

from prooft.attestation import Attestation, Trailers, append
from prooft.cli import main
from prooft.ledger import DirLedger
from prooft.policy import Policy
from prooft.proof_v3 import (
    PROOF_TRAILER_KEY,
    AuthKind,
    CiProof,
    Ed25519Auth,
    OidcAuth,
    ProofTrailers,
    StampAuth,
    append_proofs,
    auth_kind,
    ed25519_key_id,
    read_commit_records,
    sign_ed25519,
    strip_proofs,
    verify_ed25519,
)
from prooft.repo import Repo
from prooft.signing import ScopeOwners, SignedCheck, bundle_digest, open_proof_bundle
from prooft.sim.fulcio import FakeFulcio, fake_token
from prooft.verify import State, decide
from tests.conftest import commit

TREE = "242bfa9514d09b4bb8861299d91726c7e3af09fd"
PARENT = "3383281ae79e1fb1a9945f5c7a50f0056e270db2"
THREE_DOMAINS = {
    "guards": "9f1a4c8e2b7d0134a56f8901bcde2345",
    "python": "7c0291ab44ef120987654321fedcba98",
    "rust": "4e8b1029cdef567890123456789abcde",
}

V3_POLICY = """\
version: 1
lanes:
  lint: {max-age-hours: 24}
gates:
  python/all/lint: {lane: lint}
  rust/all/fmt: {lane: lint}
jobs:
  ci.yml:lint: [python/all/lint, rust/all/fmt]
domains:
  rust:
    include-mandatory: rust-workspace
  python:
    include-mandatory: python-static
  guards:
    include-mandatory: repo-all
surfaces:
  soldr-lint:
    cmd: [soldr, lint]
    stage: lint
    proves-domains: [rust, python, guards]
    proves-jobs: [ci.yml:lint]
  py-static:
    cmd: [soldr, lint, --only, python]
    stage: lint
    proves-domains: [python]
    proves-gates: [python/all/lint]
"""


def _ed25519_pair() -> tuple[bytes, str]:
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, pub_hex


def test_compact_trailer_byte_size_under_500_bytes() -> None:
    single = CiProof.new_stamp(
        surface="py-static",
        cmd="soldr lint --only python",
        domains={"python": THREE_DOMAINS["python"]},
        tree=TREE,
        parents=[PARENT],
        scope="forge-ci/soldr",
        host="linux-x86_64",
        secs=5,
        at=1798236615,
    )
    three = CiProof.new_stamp(
        surface="soldr-lint",
        cmd="soldr lint",
        domains=THREE_DOMAINS,
        tree=TREE,
        parents=[PARENT],
        scope="forge-ci/soldr",
        host="linux-x86_64",
        secs=12,
        at=1798236615,
    )
    single_trailer = single.to_trailer()
    three_trailer = three.to_trailer()
    assert single_trailer.startswith(f"{PROOF_TRAILER_KEY}: ")
    assert "\n" not in three_trailer
    assert len(single_trailer.encode("utf-8")) < 400
    assert len(three_trailer.encode("utf-8")) < 500
    # Verify >= 10x reduction vs 21 per-target legacy Ci-Attestation lines (~6.3 KB)
    legacy_21 = "\n".join(
        Attestation.new(
            f"rust/target-{i:02d}/clippy",
            tree=TREE,
            parents=[PARENT],
            lane="rust",
            host="linux-x86_64",
            secs=12,
            at=1798236615,
        ).to_trailer()
        for i in range(21)
    )
    assert len(legacy_21.encode("utf-8")) / len(three_trailer.encode("utf-8")) >= 10.0


def test_stamp_roundtrip_and_tamper_detection() -> None:
    proof = CiProof.new_stamp(
        surface="soldr-lint",
        cmd="soldr lint",
        domains=THREE_DOMAINS,
        tree=TREE,
        parents=[PARENT],
        scope="forge-ci/soldr",
        host="linux-x86_64",
        secs=12,
        at=1798236615,
    )
    assert auth_kind(proof.auth) is AuthKind.STAMP
    assert isinstance(proof.auth, StampAuth)
    assert proof.intact
    parsed = CiProof.from_json(proof.to_json())
    assert parsed == proof
    assert parsed.intact

    # T1: Editing any field invalidates the stamp
    tampered = CiProof.from_json(proof.to_json().replace('"secs":12', '"secs":13'))
    assert not tampered.intact


def test_ed25519_sign_and_verify() -> None:
    priv, pub_hex = _ed25519_pair()
    _, other_pub = _ed25519_pair()
    proof = sign_ed25519(
        surface="soldr-lint",
        cmd="soldr lint",
        domains=THREE_DOMAINS,
        tree=TREE,
        parents=[PARENT],
        private_key_bytes=priv,
        scope="forge-ci/soldr",
        host="linux-x86_64",
        secs=12,
        at=1798236615,
    )
    assert auth_kind(proof.auth) is AuthKind.ED25519
    assert isinstance(proof.auth, Ed25519Auth)
    assert proof.auth.kid == ed25519_key_id(pub_hex)
    assert len(proof.auth.val) == 86
    assert verify_ed25519(proof, [pub_hex])
    assert not verify_ed25519(proof, [other_pub])

    # Roundtrip + tamper rejection
    reparsed = CiProof.from_json(proof.to_json())
    assert verify_ed25519(reparsed, [pub_hex])
    tampered = CiProof.from_json(proof.to_json().replace('"secs":12', '"secs":99'))
    assert not verify_ed25519(tampered, [pub_hex])


@pytest.mark.parametrize(
    "line",
    [
        'Ci-Proof: {"v":3,"surface":"soldr-lint"',  # cut off
        "Ci-Proof: {",
        "Ci-Proof: {not json}",
        'Ci-Proof: {"v":2,"surface":"soldr-lint"}',
        'Ci-Proof: {"v":3,"surface":"soldr-lint","cmd":"soldr lint","domains":{},"tree":"'
        + TREE
        + '","parents":[],"scope":"","host":"","secs":1,"at":1,"auth":{"kind":"stamp","val":"'
        + "a" * 32
        + '"}}',
        'Ci-Proof: {"v":3,"surface":"soldr-lint","cmd":"soldr lint","domains":{"rust":"bad"},"tree":"'
        + TREE
        + '","parents":[],"scope":"","host":"","secs":1,"at":1,"auth":{"kind":"stamp","val":"'
        + "a" * 32
        + '"}}',
        'Ci-Proof: {"v":3,"surface":"soldr-lint","cmd":"soldr lint","domains":{"rust":"'
        + "a" * 32
        + '"},"tree":"'
        + TREE
        + '","parents":[],"scope":"","host":"","secs":1,"at":1,"auth":{"kind":"unknown","val":"x"}}',
    ],
)
def test_malformed_ci_proof_fails_closed(line: str) -> None:
    parsed = ProofTrailers.parse(f"feat: change\n\n{line}\n")
    assert parsed.proofs == ()
    assert len(parsed.malformed) >= 1


def test_t8_pre_v3_legacy_parser_ignores_ci_proof_cleanly() -> None:
    proof = CiProof.new_stamp(
        surface="soldr-lint",
        cmd="soldr lint",
        domains=THREE_DOMAINS,
        tree=TREE,
        parents=[PARENT],
        scope="forge-ci/soldr",
        at=1798236615,
    )
    msg = append_proofs("feat: compact v3 only\n", [proof])
    # Pre-v3 legacy Ci-Attestation parser sees zero malformed trailers (T8)
    legacy = Trailers.parse(msg)
    assert legacy.attestations == ()
    assert legacy.malformed == ()
    # Dual reader reads v3 cleanly
    both = read_commit_records(msg)
    assert len(both.proofs_v3) == 1
    assert both.legacy_attestations == ()
    assert not both.has_unreadable


def test_append_and_strip_preserve_other_surfaces_and_legacy_trailers() -> None:
    att = Attestation.new("python/all/lint", tree=TREE, parents=[PARENT], lane="lint", at=1798236615)
    p1 = CiProof.new_stamp(
        surface="soldr-lint", cmd="soldr lint", domains=THREE_DOMAINS, tree=TREE, parents=[PARENT], at=1798236615
    )
    p2 = CiProof.new_stamp(
        surface="py-static",
        cmd="soldr lint --only python",
        domains={"python": THREE_DOMAINS["python"]},
        tree=TREE,
        parents=[PARENT],
        at=1798236615,
    )
    msg = append("feat: dual emit\n", [att])
    msg = append_proofs(msg, [p1])
    msg = append_proofs(msg, [p2])
    dual = read_commit_records(msg)
    assert len(dual.legacy_attestations) == 1
    assert {p.surface for p in dual.proofs_v3} == {"soldr-lint", "py-static"}
    stripped = strip_proofs(msg)
    assert "Ci-Proof:" not in stripped
    assert "Ci-Attestation:" in stripped


def test_dual_verify_accepts_both_v1_and_v3_and_rejects_tampered_v3(dev: Repo) -> None:
    base = commit(dev, "ci-attestations.yml", V3_POLICY, "declare v3 policy")
    commit(dev, "src/app.py", "x = 1\n", "add python")

    # 1. Pure v3 Ci-Proof satisfies legacy gates mapped via proves-jobs
    dev.stamp_proof("soldr-lint", scope="forge-ci/soldr")
    verdict = dev.verify(policy=dev.policy(base))
    assert verdict.ok("python/all/lint", "rust/all/fmt")
    assert dev.plan(base).skipped == ("ci.yml:lint",)
    assert main(["-C", str(dev.root), "verify", "--require", "python/all/lint"]) == 0

    # 2. Tampering with the Ci-Proof trailer fails closed in both verify and plan
    bad_msg = dev.commit().message.replace('"host":"', '"host":"tampered-')
    dev.git.amend_message(bad_msg)
    tampered_verdict = dev.verify(policy=dev.policy(base))
    assert tampered_verdict.state("python/all/lint") is State.BAD_STAMP
    assert decide(dev.policy(base), tampered_verdict).skipped == ()
    assert main(["-C", str(dev.root), "verify"]) == 1


def test_run_v3_and_emit_compat_cli(dev: Repo) -> None:
    base = commit(dev, "ci-attestations.yml", V3_POLICY, "declare v3 policy")
    commit(dev, "src/app.py", "x = 2\n", "change python")
    code = main(
        [
            "-C",
            str(dev.root),
            "run",
            "soldr-lint",
            "--format",
            "v3",
            "--emit-compat",
            "--scope",
            "forge-ci/soldr",
            "--",
            "true",
        ]
    )
    assert code == 0
    recs = read_commit_records(dev.commit().message)
    assert len(recs.proofs_v3) == 1
    assert recs.proofs_v3[0].surface == "soldr-lint"
    assert len(recs.legacy_attestations) == 2
    assert not recs.has_unreadable
    assert dev.plan(base).skipped == ("ci.yml:lint",)


def test_oidc_proof_v3_and_sign_ci_format_v3(dev: Repo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = commit(dev, "ci-attestations.yml", V3_POLICY, "declare v3 policy")
    commit(dev, "src/app.py", "x = 3\n", "add app")

    now = time.time()
    fulcio = FakeFulcio.create(now=now)
    token = fake_token(
        repository_owner_id="100",
        repository_id="200",
        job_workflow_ref="forge-ci/soldr/.github/workflows/ci.yml@refs/heads/main",
        repository="forge-ci/soldr",
        sha=dev.commit().sha,
    )
    ledger = DirLedger(tmp_path / "ledger")
    owners = ScopeOwners.from_mapping(
        {
            "version": 1,
            "scopes": {
                "200": {
                    "repository_owner_id": "100",
                    "repository_ids": ["200"],
                    "job_workflow_refs": ["forge-ci/soldr/.github/workflows/ci.yml@refs/heads/main"],
                }
            },
        }
    )

    # Stamp OIDC v3 proof and verify under --require-signed / SignedCheck
    dev.stamp_proof(
        "soldr-lint",
        policy=dev.policy(base),
        scope="200",
        signer=fulcio.signer(token),
        bundles=ledger,
        at=int(now),
    )
    recs = read_commit_records(dev.commit().message)
    assert len(recs.proofs_v3) == 1
    assert isinstance(recs.proofs_v3[0].auth, OidcAuth)
    signed_check = SignedCheck(fulcio.trust_root(), owners, ledger)
    verdict = dev.verify(policy=dev.policy(base), now=now, scope="200", signed=signed_check)
    assert verdict.ok("python/all/lint", "rust/all/fmt")

    # Test `prooft sign-ci --format v3 --emit-compat`
    head = dev.commit()
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_SHA", head.sha)
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "200")
    monkeypatch.setattr("prooft.cli.SigstoreSigner", lambda: fulcio.signer(token))
    out_dir = tmp_path / "ci-signed"
    rc = main(["-C", str(dev.root), "sign-ci", "--format", "v3", "--emit-compat", "soldr-lint", str(out_dir)])
    assert rc == 0
    bundle_bytes = (out_dir / "proof-v3.sigstore.json").read_bytes()
    trailer_line = (out_dir / "proof-v3.trailer.txt").read_text(encoding="utf-8").strip()
    opened = open_proof_bundle(fulcio.trust_root(), bundle_bytes)
    assert opened.claim.surface == "soldr-lint"
    assert opened.claim.tree == head.tree
    parsed_trailer = ProofTrailers.parse(trailer_line).proofs[0]
    assert isinstance(parsed_trailer.auth, OidcAuth)
    assert parsed_trailer.auth.bundle == bundle_digest(bundle_bytes)
    assert json.loads((out_dir / "proof-v3.json").read_bytes())["predicateType"] == (
        "https://forge-ci.com/prooft/proof/v3"
    )


def test_policy_parses_domains_and_surfaces() -> None:
    policy = Policy.parse(V3_POLICY)
    assert set(policy.domains) == {"rust", "python", "guards"}
    assert set(policy.surfaces) == {"soldr-lint", "py-static"}
    assert policy.surfaces["soldr-lint"].canonical_cmd == "soldr lint"
    assert policy.surface_gates("soldr-lint") == ("python/all/lint", "rust/all/fmt")
    assert policy.surface_gates("py-static") == ("python/all/lint",)
