#!/usr/bin/env python3
"""prooft's gate runner: ``./ci.py <gate> [...]`` (stdlib only).

    ./ci.py --list              show gates
    ./ci.py fmt                 soldr lint python --check (ruff format)
    ./ci.py lint                soldr lint python --check (ruff check)
    ./ci.py types               pyrighter (--baselinemode lock)
    ./ci.py static              project lint lane, isolated when attesting HEAD
    ./ci.py test [pytest args]  pytest
    ./ci.py fix                 soldr lint python --fix
    ./ci.py precheck            ci-lint precheck at ci.toml's linter pin
    ./ci.py all                 py-static (soldr lint) + test
    ./ci.py attest LANE         run LANE's gates, then stamp HEAD with prooft

Lanes (see ci-attestations.yml): ``py-static`` = fmt + lint + types, ``tests`` = test.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from functools import cache
import hashlib
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
_SRC = str(ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from prooft import _env  # noqa: E402
from prooft._env import EnvKey  # noqa: E402

UV = ["uv", "run", "--frozen"]
LINTER_REPO = "https://github.com/forge-ci/ci.yml"


@cache
def _job_temp() -> tempfile.TemporaryDirectory[str]:
    """Keep an isolated directory alive for CI runners without RUNNER_TEMP."""
    return tempfile.TemporaryDirectory(prefix="prooft-")


def _ruff_cache() -> Path:
    """Namespace Soldr's native Ruff cache by content, even for restored mtimes.

    Ruff additionally keys on its own version and resolved settings. Never
    accept a checkout cache or a cached exit status as proof of a gate.
    """
    temp = _env.get_str(EnvKey.RUNNER_TEMP)
    if temp:
        base = Path(temp)
    elif _env.flag(EnvKey.CI):
        base = Path(_job_temp().name)
    else:
        base = Path.home() / ".cache"
    version = subprocess.check_output(["soldr", "--version"], cwd=ROOT, timeout=30)
    key = hashlib.sha256(version)
    ignored = {".git", ".venv", ".ci-lint", "__pycache__", ".pytest_cache", ".ruff_cache", ".cache", "dist"}
    for parent, dirs, files in os.walk(ROOT):
        # Even ignored directories such as dist/ affect import discovery.
        dirs.sort()
        for directory in dirs:
            key.update(os.fsencode((Path(parent) / directory).relative_to(ROOT)) + b"/\0")
        dirs[:] = [name for name in dirs if name not in ignored]
        for name in sorted(files):
            path = Path(parent) / name
            if path.is_symlink():
                # Don't read arbitrary symlink targets to construct a cache key.
                key.update(os.urandom(32))
            elif path.is_file():
                key.update(os.fsencode(path.relative_to(ROOT)) + b"\0")
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(65536), b""):
                        digest.update(chunk)
                key.update(digest.digest())
    directory = (base / "prooft-ruff" / key.hexdigest()).resolve()
    if directory.is_relative_to(ROOT):
        raise ValueError("Ruff cache must be outside the checkout")
    return directory


def sh(cmd: Sequence[str], *, timeout: int = 300) -> int:
    print(f"$ {shlex.join(cmd)}", flush=True)
    env = None
    if cmd[:3] == ["soldr", "lint", "python"]:
        env = _env.child_env({EnvKey.RUFF_CACHE_DIR: str(_ruff_cache())})
    return subprocess.run(list(cmd), cwd=ROOT, env=env, timeout=timeout, check=False).returncode


def _ensure_venv() -> int:
    if (ROOT / ".venv").exists():
        return 0
    return sh(["uv", "sync", "--frozen"], timeout=300)


def _run_soldr_python_lint() -> int:
    rc = _ensure_venv()
    if rc == 0:
        rc = sh(
            [
                "soldr",
                "lint",
                "python",
                "--check",
                "--only",
                "python: ruff format",
                "--only",
                "python: ruff check",
            ],
            timeout=120,
        )
    if rc == 0:
        rc = gate_types([])
    return rc


def gate_fmt(_: list[str]) -> int:
    return sh(["soldr", "lint", "python", "--check", "--only", "python: ruff format"], timeout=120)


def gate_lint(_: list[str]) -> int:
    return sh(["soldr", "lint", "python", "--check", "--only", "python: ruff check"], timeout=120)


def gate_types(_: list[str]) -> int:
    cmd = [*UV, "pyrighter", "--baselinemode", "lock", "--threads"]  # ci-lint: allow GEN-039 soldr#5777
    return _ensure_venv() or sh(cmd, timeout=120)


def gate_test(extra: list[str]) -> int:
    return sh([*UV, "pytest", "-q", "-n", "auto", *extra], timeout=300)


def gate_fix(_: list[str]) -> int:
    return sh(["soldr", "lint", "python", "--fix"], timeout=120)


def _linter_checkout() -> Path:
    """Clone/fetch forge-ci/ci.yml at ci.toml's pinned SHA into .ci-lint/ (gitignored)."""
    match = re.search(r'^linter\s*=\s*"[^@"]+@([0-9a-f]{40})"', (ROOT / "ci.toml").read_text(), re.MULTILINE)
    if not match:
        raise SystemExit('ci.toml has no linter = "<repo>@<sha>" pin')
    sha = match.group(1)
    dest = ROOT / ".ci-lint"
    if not dest.exists():
        subprocess.run(["git", "clone", "-q", LINTER_REPO, str(dest)], timeout=120, check=True)
    head = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    )
    if head.stdout.strip() != sha:
        subprocess.run(["git", "-C", str(dest), "fetch", "-q", "origin", sha], timeout=120, check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "--detach", sha], timeout=30, check=True)
    return dest


def gate_precheck(_: list[str]) -> int:
    checkout = _linter_checkout()
    env = _env.child_env({EnvKey.PYTHONPATH: str(checkout)})
    cmd = [
        "uv",
        "run",
        "--no-project",
        "--with",
        "pyyaml",
        "python3",
        "-m",
        "ci_lint",
        "precheck",
        "--repo",
        ".",
        "--local",
    ]
    print(f"$ {shlex.join(cmd)}", flush=True)
    return subprocess.run(cmd, cwd=ROOT, env=env, timeout=180, check=False).returncode


STATIC_GATES = ("fmt", "lint", "types")
LANES: dict[str, tuple[str, ...]] = {"py-static": ("static",), "tests": ("test",)}


def gate_static(_: list[str]) -> int:
    """Prove the committed files without local imports, ignored files or empty directories."""
    status = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, timeout=30)
    if status:
        # The runner checks dirty edits in place and never stamps them.
        return _run_soldr_python_lint()

    with tempfile.TemporaryDirectory(prefix="prooft-static-") as tmp:
        checkout = Path(tmp) / "project"
        if rc := sh(["git", "clone", "--quiet", "--local", str(ROOT), str(checkout)]):
            return rc
        return sh([sys.executable, str(checkout / "ci.py"), *STATIC_GATES])


def gate_attest(extra: list[str]) -> int:
    if len(extra) != 1 or extra[0] not in LANES:
        print(f"usage: ./ci.py attest {{{'|'.join(LANES)}}}", file=sys.stderr)
        return 2
    lane = extra[0]
    inner = [sys.executable, str(Path(__file__).resolve()), *LANES[lane]]
    return sh([*UV, "prooft", "run", lane, "--", *inner], timeout=300)


def gate_all(_: list[str]) -> int:
    failed: list[str] = []
    if _run_soldr_python_lint():
        failed.append("py-static")
    if gate_test([]):
        failed.append("test")
    print("all gates passed" if not failed else f"failed: {', '.join(failed)}")
    return 1 if failed else 0


GATES: dict[str, Callable[[list[str]], int]] = {
    "fmt": gate_fmt,
    "lint": gate_lint,
    "types": gate_types,
    "test": gate_test,
    "fix": gate_fix,
    "precheck": gate_precheck,
    "attest": gate_attest,
    "static": gate_static,
    "all": gate_all,
}


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[0] == "--list":
        print("\n".join(GATES))
        return 0
    if tuple(argv) == STATIC_GATES:
        return _run_soldr_python_lint()
    # several plain gates in one call: ./ci.py fmt lint
    if all(a in GATES and a not in ("test", "attest") for a in argv) and len(argv) > 1:
        return max(GATES[a]([]) for a in argv)
    gate = GATES.get(argv[0])
    if gate is None:
        print(f"unknown gate {argv[0]!r}; try --list", file=sys.stderr)
        return 2
    return gate(argv[1:])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
