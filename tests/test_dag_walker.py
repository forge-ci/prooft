"""Adversarial T1-T9 RED -> GREEN tests for the Git-DAG compositional walker (``prooft.dag``)."""

# pyright: strict

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
import time

import pytest

from prooft.attestation import Attestation, append
from prooft.cli import main
from prooft.dag import (
    BaseAnchorKind,
    CompositeBaseAnchorVerifier,
    DagFailureCode,
    DecisiveRunBaseAnchorVerifier,
    DomainStatus,
    HostedOidcProofProvider,
    OidcBaseAnchorVerifier,
    OptimisticLocalBaseAnchor,
    ProofSourceKind,
    TrustContext,
    TrustMode,
    resolve_proofs,
)
from prooft.domains import compute_all_domain_digests
from prooft.ledger import DirLedger
from prooft.policy import Policy
from prooft.repo import Repo
from prooft.signing import ScopeOwners, SignedCheck, proof_statement
from prooft.sim.fulcio import FakeFulcio, fake_token
from tests.conftest import commit

DAG_POLICY = """\
version: 1
lanes:
  rust: {max-age-hours: 24}
  py: {max-age-hours: 24}
gates:
  rust/all/fmt: {lane: rust}
  python/all/lint: {lane: py}
jobs:
  ci.yml:lint: [rust/all/fmt, python/all/lint]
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
  guards:
    cmd: [soldr, lint, --only, guards]
    stage: lint
    proves-domains: [guards]
"""


def _init_base_repo(repo: Repo) -> tuple[str, Policy]:
    commit(repo, "ci-attestations.yml", DAG_POLICY, "policy")
    commit(repo, "Cargo.toml", '[workspace]\nmembers = ["crates/app"]\n', "cargo")
    commit(
        repo,
        "crates/app/src/lib.rs",
        'pub const EMBED: &str = include_str!("../../../src/soldr/_env.py");\n',
        "rust lib with include_str",
    )
    commit(repo, "src/soldr/_env.py", "KEY = 1\n", "embedded py")
    commit(repo, "src/soldr/helper.py", "HELPER = 1\n", "helper py")
    base = commit(repo, "docs/guide.md", "# v1\n", "base commit")
    return base, repo.policy(base)


def _signed_env(
    tmp_path: Path,
    *,
    now: float,
    sha: str,
    scope: str = "200",
    workflow: str = "forge-ci/soldr/.github/workflows/ci.yml@refs/heads/main",
) -> tuple[FakeFulcio, str, ScopeOwners, DirLedger, SignedCheck]:
    fulcio = FakeFulcio.create(now=now)
    token = fake_token(
        repository_owner_id="100",
        repository_id="200",
        job_workflow_ref=workflow,
        repository="forge-ci/soldr",
        sha=sha,
    )
    owners = ScopeOwners.from_mapping(
        {
            "version": 1,
            "scopes": {
                scope: {
                    "repository_owner_id": "100",
                    "repository_ids": ["200"],
                    "job_workflow_refs": [workflow],
                }
            },
        }
    )
    ledger = DirLedger(tmp_path / "ledger")
    return fulcio, token, owners, ledger, SignedCheck(fulcio.trust_root(), owners, ledger)


def _mint_v3_bundle(
    repo: Repo,
    policy: Policy,
    rev: str,
    *,
    surface: str,
    scope: str,
    fulcio: FakeFulcio,
    token: str,
    now: float,
) -> bytes:
    c = repo.commit(rev)
    digests = compute_all_domain_digests(repo.git, c.sha, policy)
    spec = policy.surfaces[surface]
    payload = proof_statement(
        tree=c.tree,
        parents=c.parents,
        predicate={
            "v": 3,
            "scope": scope,
            "head": c.sha,
            "surface": surface,
            "cmd": spec.canonical_cmd,
            "domains": {d: digests[d] for d in spec.proves_domains},
            "at": int(now),
        },
    )
    return fulcio.signer(token).sign(payload)


# ── Stacked commit compositional inheritance ─────────────────────────────


def test_stacked_commit_inheritance_c1_rust_python_to_c2_python_only(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    # C1 edits Rust + Python and attests full soldr-lint
    commit(
        dev,
        "crates/app/src/lib.rs",
        'pub const EMBED: &str = include_str!("../../../src/soldr/_env.py");\n// 1\n',
        "c1",
    )
    c1 = dev.stamp_proof("soldr-lint", policy=policy, scope="forge-ci/soldr")
    # C2 edits only non-embedded Python + docs and attests only py-static + guards
    commit(dev, "src/soldr/helper.py", "HELPER = 2\n", "c2")
    dev.stamp_proof("py-static", policy=policy, scope="forge-ci/soldr")
    c2 = dev.stamp_proof("guards", policy=policy, scope="forge-ci/soldr")

    res = resolve_proofs(dev, base, c2, policy, trust_ctx=TrustContext(scope="forge-ci/soldr"))
    assert res.ok
    assert res.failure is DagFailureCode.NONE
    assert res.domains["rust"].proven
    assert res.domains["rust"].proved_at_commit == c1
    assert res.domains["rust"].source is ProofSourceKind.CI_PROOF_V3
    assert res.domains["python"].proved_at_commit == c2
    assert res.domains["guards"].proved_at_commit == c2


# ── T1: Forged / tampered / malformed trailers & fork stamp rejection ────


def test_t1_forged_or_tampered_ci_proof_fails_closed(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    commit(dev, "src/soldr/helper.py", "HELPER = 2\n", "c1")
    dev.stamp_proof("soldr-lint", policy=policy, scope="forge-ci/soldr")
    # Edit trailer after stamping
    dev.git.amend_message(dev.commit().message.replace('"host":"', '"host":"evil-'))
    c1_bad = dev.commit().sha

    res = resolve_proofs(dev, base, c1_bad, policy, trust_ctx=TrustContext(scope="forge-ci/soldr"))
    assert res.failed_closed
    assert res.failure is DagFailureCode.TAMPERED_PROOF
    assert not res.ok

    # Even if C2 on top is clean, walking past tampered C1 fails closed (never skips tampered PR commits)
    commit(dev, "docs/guide.md", "# v2\n", "c2")
    dev.stamp_proof("py-static", policy=policy, scope="forge-ci/soldr")
    c2 = dev.stamp_proof("guards", policy=policy, scope="forge-ci/soldr")
    res2 = resolve_proofs(dev, base, c2, policy, trust_ctx=TrustContext(scope="forge-ci/soldr"))
    assert res2.failed_closed
    assert res2.failure is DagFailureCode.TAMPERED_PROOF


def test_t1_malformed_trailer_fails_closed(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    c1 = commit(dev, "docs/guide.md", "# broken\n", 'c1\n\nCi-Proof: {"v":3,"surface":"soldr-lint"')
    res = resolve_proofs(dev, base, c1, policy)
    assert res.failed_closed
    assert res.failure is DagFailureCode.MALFORMED_TRAILER


def test_t1_fork_pr_rejects_local_stamp_trailer(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    commit(dev, "src/soldr/helper.py", "HELPER = 99\n", "fork c1")
    c1 = dev.stamp_proof("soldr-lint", policy=policy, scope="forge-ci/soldr")
    res = resolve_proofs(
        dev,
        base,
        c1,
        policy,
        trust_ctx=TrustContext(mode=TrustMode.EXTERNAL_FORK, scope="forge-ci/soldr"),
    )
    assert not res.ok
    assert res.proven_domains == frozenset()
    assert res.domains["rust"].status is DomainStatus.UNPROVEN


# ── T2: Domain invalidation on build.rs / Cargo.toml / include_str! ──────


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("build.rs", 'fn main() { println!("hi"); }\n'),
        ("Cargo.toml", '[workspace]\nmembers = ["crates/app"]\n# bumped\n'),
        ("dylints/my_lint/src/lib.rs", "pub fn check() {}\n"),
        ("src/soldr/_env.py", "KEY = 999\n"),  # GATE-022 include_str! target!
    ],
)
def test_t2_stacked_commit_rust_input_invalidates_c1_rust_proof(dev: Repo, path: str, content: str) -> None:
    base, policy = _init_base_repo(dev)
    commit(
        dev,
        "crates/app/src/lib.rs",
        'pub const EMBED: &str = include_str!("../../../src/soldr/_env.py");\n// 2\n',
        "c1",
    )
    dev.stamp_proof("soldr-lint", policy=policy)

    # C2 touches a Rust / build.rs / include_str! file and only attests py-static + guards
    commit(dev, path, content, f"c2 edits {path}")
    dev.stamp_proof("py-static", policy=policy)
    c2 = dev.stamp_proof("guards", policy=policy)

    res = resolve_proofs(dev, base, c2, policy)
    assert not res.ok
    assert not res.is_domain_proven("rust")
    assert res.domains["rust"].status is DomainStatus.UNPROVEN
    assert res.is_domain_proven("python")
    assert res.is_domain_proven("guards")


# ── T3: Trust-surface edits fail closed immediately ──────────────────────


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("ci-attestations.yml", DAG_POLICY + "# tampered\n"),
        ("local-gate.toml", "[gate]\n"),
        (".github/workflows/ci.yml", "name: evil\n"),
    ],
)
def test_t3_trust_surface_change_fails_closed(dev: Repo, path: str, content: str) -> None:
    base, policy = _init_base_repo(dev)
    commit(dev, path, content, f"edit {path}")
    head = dev.stamp_proof("soldr-lint", policy=policy)
    res = resolve_proofs(dev, base, head, policy)
    assert res.failed_closed
    assert res.failure is DagFailureCode.TRUST_SURFACE_CHANGED
    assert res.proven_domains == frozenset()


# ── T4: External/fork PR hosted workflow_run OIDC receipt ────────────────


def test_t4_external_fork_verified_by_hosted_oidc_receipt_and_composed(dev: Repo, tmp_path: Path) -> None:
    base, policy = _init_base_repo(dev)
    now = time.time()

    # Fork commit C1 carries forged local stamp (must be rejected)
    commit(
        dev,
        "crates/app/src/lib.rs",
        'pub const EMBED: &str = include_str!("../../../src/soldr/_env.py");\n// fork\n',
        "fork c1",
    )
    c1 = dev.stamp_proof("soldr-lint", policy=policy, scope="200")
    # Follow-up commit C2 touches docs only
    c2 = commit(dev, "docs/guide.md", "# fork docs\n", "fork c2")

    fulcio, token, _owners, _ledger, signed_check = _signed_env(tmp_path, now=now, sha=c1)
    good_bundle = _mint_v3_bundle(
        dev, policy, c1, surface="soldr-lint", scope="200", fulcio=fulcio, token=token, now=now
    )

    # A receipt signed for a DIFFERENT tree (e.g., base) cannot spoof C1
    wrong_tree_bundle = _mint_v3_bundle(
        dev, policy, base, surface="soldr-lint", scope="200", fulcio=fulcio, token=token, now=now
    )
    bad_provider = HostedOidcProofProvider(signed_check, "200", bundles_by_sha={c1: wrong_tree_bundle})
    res_bad = resolve_proofs(
        dev,
        base,
        c2,
        policy,
        trust_ctx=TrustContext(mode=TrustMode.EXTERNAL_FORK, scope="200", now=now, hosted_proofs=bad_provider),
    )
    assert res_bad.proven_domains == frozenset()

    # Valid workflow_run OIDC bundle bound to real git tree proves Rust & Python on C2!
    good_provider = HostedOidcProofProvider(signed_check, "200", bundles_by_tree={dev.commit(c1).tree: good_bundle})
    res_good = resolve_proofs(
        dev,
        base,
        c2,
        policy,
        trust_ctx=TrustContext(mode=TrustMode.EXTERNAL_FORK, scope="200", now=now, hosted_proofs=good_provider),
    )
    assert res_good.is_domain_proven("rust")
    assert res_good.is_domain_proven("python")
    assert res_good.domains["rust"].source is ProofSourceKind.HOSTED_OIDC_BUNDLE
    assert res_good.domains["rust"].proved_at_commit == c1
    # guards hashes repo-all, so docs edit invalidated guards on C2 (fail-closed)
    assert not res_good.is_domain_proven("guards")


# ── T5: Squash-merged origin/main base anchors (OIDC + decisive CI run) ──


def test_t5_squash_merged_main_anchor_with_stale_legacy_trailers(dev: Repo, tmp_path: Path) -> None:
    _base, policy = _init_base_repo(dev)
    now = time.time()

    # Simulate squash-merged origin/main commit M0 carrying copied stale legacy Ci-Attestation trailers!
    stale_att = Attestation.new("rust/all/fmt", tree="0" * 40, parents=("1" * 40,), lane="rust", at=int(now))
    m0 = commit(dev, "docs/changelog.md", "squash\n", append("squash merge (#123)\n", [stale_att]))

    # PR commit C1 edits only docs + non-embedded Python and attests py-static + guards
    commit(dev, "src/soldr/helper.py", "HELPER = 3\n", "pr c1")
    dev.stamp_proof("py-static", policy=policy)
    c1 = dev.stamp_proof("guards", policy=policy)

    # 1. Without a verified base anchor, hosted CI refuses to credit M0 (fail-closed)
    res_unverified = resolve_proofs(dev, m0, c1, policy, trust_ctx=TrustContext(now=now))
    assert not res_unverified.is_domain_proven("rust")
    assert not res_unverified.failed_closed  # stale copied pre-squash trailer on M0 is NOT a PR tamper error

    # 2. Red / in-progress main CI run fails closed (credits zero domains)
    def fetch_red(_url: str) -> Mapping[str, object]:
        return {
            "workflow_runs": [
                {
                    "id": 10,
                    "path": ".github/workflows/ci.yml",
                    "event": "push",
                    "head_sha": m0,
                    "status": "completed",
                    "conclusion": "failure",
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                    "head_repository": {"full_name": "forge-ci/soldr"},
                }
            ]
        }

    red_verifier = DecisiveRunBaseAnchorVerifier("forge-ci/soldr", fetch=fetch_red)
    res_red = resolve_proofs(dev, m0, c1, policy, trust_ctx=TrustContext(now=now, base_verifier=red_verifier))
    assert not res_red.is_domain_proven("rust")
    assert res_red.base_anchor is None

    # 3. Decisive green push/merge_group CI run verifies M0 anchor -> C1 inherits rust cleanly!
    def fetch_green(_url: str) -> Mapping[str, object]:
        return {
            "workflow_runs": [
                {
                    "id": 11,
                    "path": ".github/workflows/ci.yml",
                    "event": "merge_group",
                    "head_sha": m0,
                    "status": "completed",
                    "conclusion": "success",
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                    "head_repository": {"full_name": "forge-ci/soldr"},
                }
            ]
        }

    green_verifier = DecisiveRunBaseAnchorVerifier("forge-ci/soldr", fetch=fetch_green)
    res_green = resolve_proofs(dev, m0, c1, policy, trust_ctx=TrustContext(now=now, base_verifier=green_verifier))
    assert res_green.ok
    assert res_green.base_anchor is not None
    assert res_green.base_anchor.kind is BaseAnchorKind.DECISIVE_CI_RUN
    assert res_green.domains["rust"].source is ProofSourceKind.BASE_ANCHOR
    assert res_green.domains["rust"].proved_at_commit == m0

    # 4. OIDC signed-lint bundle on M0 also verifies M0 anchor
    fulcio, token, _owners, _ledger, signed_check = _signed_env(tmp_path, now=now, sha=m0)
    m0_bundle = _mint_v3_bundle(dev, policy, m0, surface="soldr-lint", scope="200", fulcio=fulcio, token=token, now=now)
    oidc_anchor = OidcBaseAnchorVerifier(signed_check, "200", bundles_by_sha={m0: m0_bundle})
    combo = CompositeBaseAnchorVerifier((oidc_anchor, red_verifier))
    res_oidc = resolve_proofs(dev, m0, c1, policy, trust_ctx=TrustContext(now=now, base_verifier=combo))
    assert res_oidc.ok
    assert res_oidc.base_anchor is not None
    assert res_oidc.base_anchor.kind is BaseAnchorKind.OIDC_BUNDLE

    # 5. OptimisticLocalBaseAnchor works ONLY in LOCAL_WRITER mode (ignored in HOSTED_WRITER!)
    opt = OptimisticLocalBaseAnchor("origin/main")
    res_hosted_opt = resolve_proofs(
        dev, m0, c1, policy, trust_ctx=TrustContext(mode=TrustMode.HOSTED_WRITER, now=now, base_verifier=opt)
    )
    assert not res_hosted_opt.is_domain_proven("rust")
    res_local_opt = resolve_proofs(
        dev, m0, c1, policy, trust_ctx=TrustContext(mode=TrustMode.LOCAL_WRITER, now=now, base_verifier=opt)
    )
    assert res_local_opt.ok
    assert res_local_opt.base_anchor is not None
    assert res_local_opt.base_anchor.kind is BaseAnchorKind.OPTIMISTIC_REMOTE_REF


# ── T6: Clean 2-parent merge vs Evil 2-parent merge ──────────────────────


def test_t6_clean_merge_composes_and_evil_merge_fails_closed(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    now = time.time()

    # PR branch edits Rust and attests soldr-lint
    dev.git.run("checkout", "-q", "-b", "pr-branch")
    commit(
        dev,
        "crates/app/src/lib.rs",
        'pub const EMBED: &str = include_str!("../../../src/soldr/_env.py");\n// pr\n',
        "pr rust",
    )
    c_pr = dev.stamp_proof("soldr-lint", policy=policy, at=int(now))

    # Main branch moves forward with a docs-only commit
    dev.git.run("checkout", "-q", base)
    dev.git.run("checkout", "-q", "-b", "moved-main")
    m_main = commit(dev, "docs/other.md", "# main docs\n", "main docs")

    # 1. Clean 2-parent merge of moved-main into pr-branch -> inherits Rust from c_pr!
    dev.git.run("checkout", "-q", "pr-branch")
    dev.git.run("merge", "-q", "--no-ff", "moved-main", "-m", "clean merge")
    m_clean = dev.commit().sha
    res_clean = resolve_proofs(dev, m_main, m_clean, policy, trust_ctx=TrustContext(now=now))
    assert not res_clean.failed_closed
    assert res_clean.is_domain_proven("rust")
    assert res_clean.domains["rust"].proved_at_commit == c_pr

    # 2. Evil merge: smuggles an edit to a file untouched by either parent!
    dev.git.run("checkout", "-q", "-B", "evil-pr", c_pr)
    dev.git.run("merge", "-q", "--no-commit", "--no-ff", "moved-main")
    (dev.root / "src/soldr/helper.py").write_text("SMUGGLED = True\n", encoding="utf-8")
    dev.git.run("add", "-A")
    dev.git.run("commit", "-q", "-m", "evil merge")
    m_evil = dev.commit().sha
    res_evil = resolve_proofs(dev, m_main, m_evil, policy, trust_ctx=TrustContext(now=now))
    assert res_evil.failed_closed
    assert res_evil.failure is DagFailureCode.EVIL_MERGE
    assert res_evil.proven_domains == frozenset()


# ── T7: Stale proofs, cross-repo scope replay, and REL-007 release mode ──


def test_t7_stale_scope_mismatch_and_release_mode(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    now = time.time()

    commit(dev, "src/soldr/helper.py", "HELPER = 7\n", "c1")
    # Expired (48h old vs 24h max-age)
    c_old = dev.stamp_proof("soldr-lint", policy=policy, scope="forge-ci/soldr", at=int(now - 48 * 3600))
    res_old = resolve_proofs(dev, base, c_old, policy, trust_ctx=TrustContext(scope="forge-ci/soldr", now=now))
    assert not res_old.ok
    assert res_old.proven_domains == frozenset()

    # Cross-repo scope replay
    c_other = dev.stamp_proof("soldr-lint", policy=policy, scope="other-org/other-repo", at=int(now))
    res_scope = resolve_proofs(dev, base, c_other, policy, trust_ctx=TrustContext(scope="forge-ci/soldr", now=now))
    assert res_scope.failed_closed
    assert res_scope.failure is DagFailureCode.TAMPERED_PROOF

    # REL-007 release ignores all attestations even when fresh and valid
    c_fresh = dev.stamp_proof("soldr-lint", policy=policy, scope="forge-ci/soldr", at=int(now))
    res_rel = resolve_proofs(
        dev, base, c_fresh, policy, trust_ctx=TrustContext(mode=TrustMode.RELEASE, scope="forge-ci/soldr", now=now)
    )
    assert res_rel.failed_closed
    assert res_rel.failure is DagFailureCode.RELEASE_IGNORES_ATTESTATIONS
    assert res_rel.proven_domains == frozenset()


# ── T8: Dual-read legacy Ci-Attestation composed with Ci-Proof v3 ────────


def test_t8_dag_composes_legacy_v1_on_c1_with_v3_on_c2(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    # C1 uses legacy Ci-Attestation v1 for Rust
    commit(
        dev,
        "crates/app/src/lib.rs",
        'pub const EMBED: &str = include_str!("../../../src/soldr/_env.py");\n// leg\n',
        "c1",
    )
    c1 = dev.stamp(["rust/all/fmt"], policy=policy)
    # C2 uses compact Ci-Proof v3 for Python + guards
    commit(dev, "src/soldr/helper.py", "HELPER = 8\n", "c2")
    dev.stamp_proof("py-static", policy=policy)
    c2 = dev.stamp_proof("guards", policy=policy)

    res = resolve_proofs(dev, base, c2, policy)
    assert res.ok
    assert res.domains["rust"].source is ProofSourceKind.LEGACY_ATTESTATION
    assert res.domains["rust"].proved_at_commit == c1
    assert res.domains["python"].source is ProofSourceKind.CI_PROOF_V3
    assert res.domains["guards"].source is ProofSourceKind.CI_PROOF_V3


# ── T9: Bounded BFS on deep chains and diamond graphs ────────────────────


def test_t9_bounded_bfs_depth_and_diamond_dedup(dev: Repo) -> None:
    base, policy = _init_base_repo(dev)
    # Build a chain of 6 unattested commits and cap max_depth=3
    head = base
    for i in range(6):
        head = commit(dev, "docs/guide.md", f"# step {i}\n", f"step {i}")
    res_deep = resolve_proofs(dev, base, head, policy, trust_ctx=TrustContext(max_depth=3, max_nodes=64))
    assert res_deep.failed_closed
    assert res_deep.failure is DagFailureCode.DEPTH_EXCEEDED
    assert res_deep.max_depth_reached == 3
    assert res_deep.nodes_visited == 4

    # Cap max_nodes=3
    res_nodes = resolve_proofs(dev, base, head, policy, trust_ctx=TrustContext(max_depth=32, max_nodes=3))
    assert res_nodes.failed_closed
    assert res_nodes.failure is DagFailureCode.NODE_BUDGET_EXCEEDED
    assert res_nodes.nodes_visited == 3

    # Build a diamond merge graph and confirm each node is visited at most once
    dev.git.run("checkout", "-q", "-B", "d-left", base)
    c_left = commit(dev, "docs/left.md", "left\n", "left")
    dev.git.run("checkout", "-q", "-B", "d-right", base)
    c_right = commit(dev, "docs/right.md", "right\n", "right")
    dev.git.run("checkout", "-q", "d-left")
    dev.git.run("merge", "-q", "--no-ff", "d-right", "-m", "diamond")
    diamond_head = dev.commit().sha
    res_diamond = resolve_proofs(dev, base, diamond_head, policy)
    # Nodes: diamond_head, c_left, c_right, base = 4 unique nodes
    assert res_diamond.nodes_visited == 4
    assert c_left != c_right


# ── CLI: prooft verify-dag & alias prooft dag-verify ─────────────────────


@pytest.mark.parametrize("subcmd", ["verify-dag", "dag-verify"])
def test_cli_verify_dag_and_alias(dev: Repo, subcmd: str, capsys: pytest.CaptureFixture[str]) -> None:
    base, policy = _init_base_repo(dev)
    commit(
        dev,
        "crates/app/src/lib.rs",
        'pub const EMBED: &str = include_str!("../../../src/soldr/_env.py");\n// cli\n',
        "c1",
    )
    dev.stamp_proof("soldr-lint", policy=policy)
    commit(dev, "docs/guide.md", "# cli docs\n", "c2")
    dev.stamp_proof("guards", policy=policy)

    rc = main(["-C", str(dev.root), subcmd, "--base", base, "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["domains"]["rust"]["status"] == "proven"
    assert report["domains"]["python"]["status"] == "proven"
    assert report["domains"]["guards"]["status"] == "proven"

    # Unproven head fails with exit 1
    commit(dev, "crates/app/src/lib.rs", "// changed rust without attestation\n", "c3")
    rc_fail = main(["-C", str(dev.root), subcmd, "--base", base, "--require-domain", "rust"])
    assert rc_fail == 1
