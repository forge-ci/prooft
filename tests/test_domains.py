"""Tests for deterministic domain input digests and GATE-022 Rust include_str!/include_bytes! scanning."""

# pyright: strict

from __future__ import annotations

import re

import pytest

from prooft.domains import (
    compute_all_domain_digests,
    compute_domain_digest,
    extract_embedded_paths_from_source,
    is_owner_fixed_surface,
    scan_rust_embedded_paths,
)
from prooft.policy import DomainPolicy, DomainPreset, Policy, PolicyError
from prooft.repo import Repo
from tests.conftest import commit

POLYGLOT_POLICY = """\
version: 1
domains:
  rust:
    include-mandatory: rust-workspace
    exclude: ["src/**", "docs/**"]
  python:
    include-mandatory: python-static
  guards:
    include-mandatory: repo-all
  docs:
    include-mandatory: docs
  workflows:
    include-mandatory: workflows
surfaces:
  soldr-lint:
    cmd: [soldr, lint]
    stage: lint
    proves-domains: [rust, python, guards]
"""


def _seed_polyglot(repo: Repo) -> Policy:
    commit(repo, "ci-attestations.yml", POLYGLOT_POLICY, "policy")
    commit(repo, "Cargo.toml", '[workspace]\nmembers = ["crates/app"]\n', "cargo root")
    commit(repo, "crates/app/Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\n', "crate manifest")
    commit(
        repo,
        "crates/app/src/wheel_bundle.rs",
        (
            'const ENV_PY: &str = include_str!("../../../src/soldr/_env.py");\n'
            'const SCHEMA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/data/schema.bin"));\n'
        ),
        "rust with include_str and include_bytes",
    )
    commit(repo, "crates/app/data/schema.bin", "schema-v1\n", "embedded data")
    commit(repo, "src/soldr/_env.py", "ENV = 1\n", "embedded python")
    commit(repo, "src/soldr/other.py", "OTHER = 1\n", "ordinary python")
    commit(repo, "docs/guide.md", "# Guide\n", "docs")
    return repo.policy()


def test_domain_digests_are_deterministic_32_hex(dev: Repo) -> None:
    policy = _seed_polyglot(dev)
    d1 = compute_all_domain_digests(dev.git, "HEAD", policy)
    d2 = compute_all_domain_digests(dev.git, "HEAD", policy)
    assert d1 == d2
    assert set(d1) == {"rust", "python", "guards", "docs", "workflows"}
    for val in d1.values():
        assert re.fullmatch(r"[0-9a-f]{32}", val)


def test_docs_and_non_embedded_python_do_not_change_rust_digest(dev: Repo) -> None:
    policy = _seed_polyglot(dev)
    before = compute_all_domain_digests(dev.git, "HEAD", policy)

    commit(dev, "docs/guide.md", "# Updated Guide\n", "docs edit")
    after_docs = compute_all_domain_digests(dev.git, "HEAD", policy)
    assert after_docs["rust"] == before["rust"]
    assert after_docs["python"] == before["python"]
    assert after_docs["docs"] != before["docs"]
    assert after_docs["guards"] != before["guards"]

    commit(dev, "src/soldr/other.py", "OTHER = 2\n", "non-embedded python edit")
    after_py = compute_all_domain_digests(dev.git, "HEAD", policy)
    assert after_py["rust"] == before["rust"]
    assert after_py["python"] != after_docs["python"]


def test_gate_022_include_str_and_include_bytes_invalidate_rust_digest_fail_closed(dev: Repo) -> None:
    policy = _seed_polyglot(dev)
    embedded = scan_rust_embedded_paths(dev.git, "HEAD")
    assert "src/soldr/_env.py" in embedded
    assert "crates/app/data/schema.bin" in embedded

    before = compute_all_domain_digests(dev.git, "HEAD", policy)
    # Even though `src/**` is listed in `domains.rust.exclude`, GATE-022 include_str! overrides fail-closed!
    commit(dev, "src/soldr/_env.py", "ENV = 2\n", "edit embedded python")
    after_embed_py = compute_all_domain_digests(dev.git, "HEAD", policy)
    assert after_embed_py["rust"] != before["rust"]

    commit(dev, "crates/app/data/schema.bin", "schema-v2\n", "edit embedded bytes")
    after_embed_bin = compute_all_domain_digests(dev.git, "HEAD", policy)
    assert after_embed_bin["rust"] != after_embed_py["rust"]


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("build.rs", "fn main() {}\n"),
        ("Cargo.toml", '[workspace]\nmembers = ["crates/app"]\n# change\n'),
        ("dylints/custom/src/lib.rs", "pub fn lint() {}\n"),
    ],
)
def test_mandatory_rust_inputs_invalidate_rust_digest(dev: Repo, path: str, content: str) -> None:
    policy = _seed_polyglot(dev)
    before = compute_domain_digest(dev.git, "HEAD", policy.domains["rust"])
    commit(dev, path, content, f"touch {path}")
    after = compute_domain_digest(dev.git, "HEAD", policy.domains["rust"])
    assert after != before


def test_extract_embedded_paths_handles_raw_strings_and_ignores_out_dir() -> None:
    source = (
        'const A: &str = include_str!(r#"../../src/a.py"#);\n'
        'const B: &str = include_str!(concat!(env!("OUT_DIR"), "/gen.rs"));\n'
        'const C: &str = include_str!(concat!("sub/", "c.txt"));\n'
    )
    paths = extract_embedded_paths_from_source(
        "crates/x/src/lib.rs",
        source,
        {"crates/x/Cargo.toml": "0" * 40, "src/a.py": "1" * 40},
    )
    assert paths == frozenset({"crates/src/a.py", "crates/x/src/sub/c.txt"})


def test_owner_fixed_surfaces_detection() -> None:
    assert is_owner_fixed_surface("ci-attestations.yml")
    assert is_owner_fixed_surface("local-gate.toml")
    assert is_owner_fixed_surface("ci.toml")
    assert is_owner_fixed_surface(".github/workflows/ci.yml")
    assert is_owner_fixed_surface(".github/scripts/ci_plan.py")
    assert not is_owner_fixed_surface("src/soldr/app.py")
    assert not is_owner_fixed_surface("crates/app/src/lib.rs")


def test_policy_rejects_invalid_domain_and_surface_declarations() -> None:
    with pytest.raises(PolicyError, match="include-mandatory"):
        Policy.parse("version: 1\ndomains:\n  rust: {include-mandatory: bogus}\n")
    with pytest.raises(PolicyError, match="not declared under 'domains'"):
        Policy.parse(
            "version: 1\n"
            "domains:\n"
            "  rust: {include-mandatory: rust-workspace}\n"
            "surfaces:\n"
            "  s:\n"
            "    cmd: [soldr, lint]\n"
            "    proves-domains: [python]\n"
        )
    custom = DomainPolicy(name="custom", include_mandatory=DomainPreset.PYTHON_STATIC)
    assert custom.name == "custom"
