"""Fail-closed domain input classification and deterministic 32-hex SHA-256 digests.

Implements WP1.2 of ``forge-ci/soldr#5579``:

* Deterministic, cross-platform 32-hex SHA-256 domain digests computed strictly
  from ``git ls-tree -r <rev>`` (POSIX paths + git blob SHAs — never filesystem
  mtimes or platform-dependent path separators).
* Fail-closed ``GATE-022`` Rust ``include_str!`` / ``include_bytes!`` /
  ``include!`` scanner so modifying an embedded Python or data file immediately
  invalidates the ``rust`` domain digest even if it lives outside ``crates/``.
* Base-policy ``OWNER_FIXED_SURFACES`` trust-surface detection.
"""

# pyright: strict

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import posixpath
import re

from prooft.git import Git
from prooft.keys import matches as glob_matches
from prooft.policy import POLICY_FILE, DomainPolicy, DomainPreset, Policy

DOMAIN_DIGEST_VERSION = "prooft-domain-v3"
DOMAIN_DIGEST_HEX = 32

OWNER_FIXED_SURFACES: frozenset[str] = frozenset({POLICY_FILE, "local-gate.toml", "ci.toml"})
OWNER_FIXED_PREFIXES: tuple[str, ...] = (".github/",)

MANDATORY_RUST_INPUTS: frozenset[str] = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "rust-toolchain",
        "deny.toml",
        "clippy.toml",
        "rustfmt.toml",
        ".rustfmt.toml",
        "build.rs",
        "ci.toml",
        "local-gate.toml",
        POLICY_FILE,
    }
)
MANDATORY_RUST_PREFIXES: tuple[str, ...] = ("crates/", "dylints/", "_vender/", ".cargo/")
MANDATORY_RUST_GLOBS: tuple[str, ...] = (
    "**/*.rs",
    "**/Cargo.toml",
    "**/build.rs",
    "**/clippy.toml",
    "**/rustfmt.toml",
    "**/*.proto",
)

MANDATORY_PYTHON_INPUTS: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "ruff.toml",
        ".ruff.toml",
        "pyrightconfig.json",
        "mypy.ini",
        "setup.cfg",
        "setup.py",
        "ci.toml",
        "local-gate.toml",
        POLICY_FILE,
    }
)
MANDATORY_PYTHON_GLOBS: tuple[str, ...] = ("**/*.py", "**/*.pyi", "ci/**")

DOCS_GLOBS: tuple[str, ...] = ("**/*.md", "docs/**", "README*", "CHANGELOG*", "LICENSE*")
WORKFLOWS_GLOBS: tuple[str, ...] = (".github/**", "ci.toml", "local-gate.toml", POLICY_FILE)

_INCLUDE_MACRO_START_RE = re.compile(r"\b(?:include_str|include_bytes|include)\s*!\s*\(")
_RAW_STR_RE = re.compile(r'r(#*)"(?P<val>.*?)"\1', re.DOTALL)
_PLAIN_STR_RE = re.compile(r'"(?P<val>(?:[^"\\]|\\.)*)"')
_CONCAT_MANIFEST_RE = re.compile(
    r'concat\s*!\s*\(\s*env\s*!\s*\(\s*"CARGO_MANIFEST_DIR"\s*\)\s*,\s*(?P<rest>.+)\)', re.DOTALL
)
_CONCAT_RE = re.compile(r"concat\s*!\s*\((?P<rest>.+)\)", re.DOTALL)

_PRESET_WIRE: dict[DomainPreset, str] = {
    DomainPreset.RUST_WORKSPACE: "rust-workspace",
    DomainPreset.PYTHON_STATIC: "python-static",
    DomainPreset.REPO_ALL: "repo-all",
    DomainPreset.DOCS: "docs",
    DomainPreset.WORKFLOWS: "workflows",
}


def normalize_posix(path: str) -> str:
    """Normalize a repo-relative path to clean POSIX form."""
    cleaned = path.strip().replace("\\", "/").removeprefix("./")
    return posixpath.normpath(cleaned) if cleaned else ""


def is_owner_fixed_surface(path: str, extra_surfaces: Sequence[str] = ()) -> bool:
    """True if editing ``path`` modifies a policy/workflow trust surface (T3)."""
    norm = normalize_posix(path)
    if not norm or norm in OWNER_FIXED_SURFACES:
        return True
    if any(norm.startswith(prefix) for prefix in OWNER_FIXED_PREFIXES):
        return True
    return any(norm == s or (s.endswith("/") and norm.startswith(s)) for s in extra_surfaces)


def _matches_preset(path: str, preset: DomainPreset, embedded_rust: frozenset[str]) -> bool:
    if preset is DomainPreset.REPO_ALL:
        return True
    if preset is DomainPreset.RUST_WORKSPACE:
        return (
            path in MANDATORY_RUST_INPUTS
            or path in embedded_rust
            or path.startswith(MANDATORY_RUST_PREFIXES)
            or glob_matches(path, MANDATORY_RUST_GLOBS)
        )
    if preset is DomainPreset.PYTHON_STATIC:
        return path in MANDATORY_PYTHON_INPUTS or glob_matches(path, MANDATORY_PYTHON_GLOBS)
    if preset is DomainPreset.DOCS:
        return glob_matches(path, DOCS_GLOBS)
    return glob_matches(path, WORKFLOWS_GLOBS)


_EMPTY_PATHS: frozenset[str] = frozenset()


def matches_domain_path(
    path: str,
    domain: DomainPolicy,
    *,
    embedded_rust: frozenset[str] = _EMPTY_PATHS,
) -> bool:
    """Fail-closed domain classifier for one repo-relative path.

    Mandatory preset inputs and ``GATE-022`` Rust ``include_str!`` /
    ``include_bytes!`` targets always match even if an ``exclude`` glob overlaps.
    """
    norm = normalize_posix(path)
    if not norm:
        return True
    if domain.include_mandatory is not None and _matches_preset(norm, domain.include_mandatory, embedded_rust):
        return True
    if domain.exclude and glob_matches(norm, domain.exclude):
        return False
    return bool(domain.inputs) and glob_matches(norm, domain.inputs)


def _extract_string_literals(expr: str) -> list[str]:
    """Extract ordered Rust string / raw-string literals from a macro argument."""
    found: list[tuple[int, str]] = []
    occupied: list[tuple[int, int]] = []
    for match in _RAW_STR_RE.finditer(expr):
        found.append((match.start(), match.group("val")))
        occupied.append((match.start(), match.end()))
    for match in _PLAIN_STR_RE.finditer(expr):
        if any(start <= match.start() < end for start, end in occupied):
            continue
        found.append((match.start(), match.group("val")))
    found.sort(key=lambda item: item[0])
    return [val for _, val in found]


def _nearest_manifest_dir(rs_path: str, tree_paths: Mapping[str, str]) -> str:
    cur = posixpath.dirname(rs_path)
    while cur:
        if f"{cur}/Cargo.toml" in tree_paths:
            return cur
        parent = posixpath.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return ""


def _resolve_include_arg(rs_path: str, arg: str, tree_paths: Mapping[str, str]) -> str | None:
    stripped = arg.strip()
    if "OUT_DIR" in stripped:
        return None
    manifest_match = _CONCAT_MANIFEST_RE.fullmatch(stripped)
    if manifest_match is not None:
        parts = _extract_string_literals(manifest_match.group("rest"))
        if not parts:
            return None
        base_dir = _nearest_manifest_dir(rs_path, tree_paths)
        rel = "".join(parts).lstrip("/")
        joined = posixpath.join(base_dir, rel) if base_dir else rel
        return _clean_repo_path(joined)
    concat_match = _CONCAT_RE.fullmatch(stripped)
    if concat_match is not None:
        parts = _extract_string_literals(concat_match.group("rest"))
        rel = "".join(parts)
    else:
        parts = _extract_string_literals(stripped)
        rel = parts[0] if len(parts) == 1 else ""
    if not rel:
        return None
    base_dir = posixpath.dirname(rs_path)
    joined = posixpath.join(base_dir, rel) if base_dir else rel
    return _clean_repo_path(joined)


def _clean_repo_path(path: str) -> str | None:
    norm = posixpath.normpath(path.replace("\\", "/")).lstrip("/")
    if not norm or norm == "." or norm.startswith("../"):
        return None
    return norm


def _iter_macro_args(source: str) -> list[str]:
    """Extract balanced-parenthesis argument substrings of ``include_str!`` / ``include_bytes!`` / ``include!``."""
    args_list: list[str] = []
    for match in _INCLUDE_MACRO_START_RE.finditer(source):
        end = _find_matching_paren(source, match.end())
        if end is not None:
            args_list.append(source[match.end() : end])
    return args_list


def _find_matching_paren(source: str, start: int) -> int | None:
    depth = 1
    pos = start
    in_string = False
    escaped = False
    while pos < len(source):
        ch = source[pos]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return None


def extract_embedded_paths_from_source(
    rs_path: str,
    source: str,
    tree_paths: Mapping[str, str],
) -> frozenset[str]:
    """Scan one Rust source file for ``include_str!`` / ``include_bytes!`` / ``include!`` targets."""
    embedded: set[str] = set()
    for args in _iter_macro_args(source):
        resolved = _resolve_include_arg(rs_path, args, tree_paths)
        if resolved is not None:
            embedded.add(resolved)
    return frozenset(embedded)


def scan_rust_embedded_paths(
    git: Git,
    rev: str,
    *,
    files: Mapping[str, str] | None = None,
) -> frozenset[str]:
    """Scan every ``.rs`` file at ``rev`` for ``GATE-022`` embedded file targets."""
    tree_files = git.ls_tree(rev) if files is None else files
    rs_entries = [(path, sha) for path, sha in sorted(tree_files.items()) if path.endswith(".rs")]
    if not rs_entries:
        return frozenset()
    blobs = git.cat_blobs([sha for _, sha in rs_entries])
    embedded: set[str] = set()
    for path, sha in rs_entries:
        raw = blobs.get(sha)
        if raw is None:
            continue
        text = raw.decode("utf-8", errors="ignore")
        if "include" not in text:
            continue
        embedded.update(extract_embedded_paths_from_source(path, text, tree_files))
    return frozenset(embedded)


def compute_domain_digest(
    git: Git,
    rev: str,
    domain: DomainPolicy,
    *,
    files: Mapping[str, str] | None = None,
    embedded_rust: frozenset[str] | None = None,
) -> str:
    """Compute a deterministic, cross-platform 32-hex SHA-256 input digest for ``domain`` at ``rev``."""
    tree_files = git.ls_tree(rev) if files is None else files
    needs_rust_scan = domain.include_mandatory is DomainPreset.RUST_WORKSPACE
    embedded: frozenset[str] = (
        embedded_rust
        if embedded_rust is not None
        else (scan_rust_embedded_paths(git, rev, files=tree_files) if needs_rust_scan else _EMPTY_PATHS)
    )
    matched_lines = [
        f"{path}\t{blob}"
        for path, blob in sorted(tree_files.items())
        if matches_domain_path(path, domain, embedded_rust=embedded)
    ]
    embed_lines = [f"embed\t{path}" for path in sorted(embedded)] if needs_rust_scan else []
    preset_tag = _PRESET_WIRE[domain.include_mandatory] if domain.include_mandatory is not None else "custom"
    header = [
        DOMAIN_DIGEST_VERSION,
        domain.name,
        preset_tag,
        ",".join(domain.inputs),
        ",".join(domain.exclude),
        "",
    ]
    payload = "\n".join([*header, *matched_lines, "", *embed_lines])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:DOMAIN_DIGEST_HEX]


def compute_all_domain_digests(
    git: Git,
    rev: str,
    policy: Policy,
    *,
    files: Mapping[str, str] | None = None,
    embedded_rust: frozenset[str] | None = None,
) -> dict[str, str]:
    """Compute live 32-hex digests for every domain declared in ``policy`` at ``rev``."""
    if not policy.domains:
        return {}
    tree_files = git.ls_tree(rev) if files is None else files
    has_rust = any(d.include_mandatory is DomainPreset.RUST_WORKSPACE for d in policy.domains.values())
    embedded: frozenset[str] = (
        embedded_rust
        if embedded_rust is not None
        else (scan_rust_embedded_paths(git, rev, files=tree_files) if has_rust else _EMPTY_PATHS)
    )
    return {
        name: compute_domain_digest(git, rev, spec, files=tree_files, embedded_rust=embedded)
        for name, spec in sorted(policy.domains.items())
    }
