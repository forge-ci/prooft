#!/usr/bin/env python3
"""prooft's gate runner: ``./ci.py <gate> [...]`` (stdlib only).

    ./ci.py --list              show gates
    ./ci.py fmt                 soldr lint python --check (ruff format)
    ./ci.py lint                soldr lint python --check (ruff check)
    ./ci.py types               pyrighter (--baselinemode lock)
    ./ci.py test [pytest args]  pytest
    ./ci.py fix                 soldr lint python --fix
    ./ci.py precheck            ci-lint precheck at ci.toml's linter pin
    ./ci.py all                 py-static (soldr lint) + test
    ./ci.py attest LANE         run LANE's gates, then stamp HEAD with prooft

Lanes (see ci-attestations.yml): ``py-static`` = fmt + lint + types, ``tests`` = test.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
_SRC = str(ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from prooft import _env  # noqa: E402
from prooft._env import EnvKey  # noqa: E402

UV = ["uv", "run", "--frozen"]
LINTER_REPO = "https://github.com/forge-ci/ci.yml"
FP_CACHE_FILE = ROOT / ".cache" / "soldr-lint-fp.json"
FP_EXTENSIONS = ("py", "pyi", "toml", "md", "json")
FP_EXCLUDES = (".cache", ".git", ".venv", ".ci-lint", "dist", "__pycache__", ".pytest_cache", ".ruff_cache")


def sh(cmd: Sequence[str], *, timeout: int = 300) -> int:
    print(f"$ {shlex.join(cmd)}", flush=True)
    return subprocess.run(list(cmd), cwd=ROOT, timeout=timeout, check=False).returncode


def _fp_check(zccache: str) -> int:
    FP_CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    cmd = [zccache, "fp", "--cache-file", str(FP_CACHE_FILE), "check", "--root", str(ROOT)]
    for ext in FP_EXTENSIONS:
        cmd.extend(["--ext", ext])
    for exc in FP_EXCLUDES:
        cmd.extend(["--exclude", exc])
    return subprocess.run(cmd, cwd=ROOT, timeout=30, check=False).returncode


def _fp_mark(zccache: str, ok: bool) -> None:
    verb = "mark-success" if ok else "mark-failure"
    subprocess.run([zccache, "fp", "--cache-file", str(FP_CACHE_FILE), verb], cwd=ROOT, timeout=30, check=False)


def _ensure_venv() -> int:
    if (ROOT / ".venv").exists():
        return 0
    return sh(["uv", "sync", "--frozen"], timeout=300)


def _run_soldr_python_lint(*, use_cache: bool) -> int:
    zccache = shutil.which("zccache") if use_cache and not _env.flag(EnvKey.CI) else None
    if zccache is not None:
        fp_rc = _fp_check(zccache)
        if fp_rc == 1:
            print("soldr lint python --check: cache hit (zccache fp unchanged)", flush=True)
            return 0
        if fp_rc != 0:
            zccache = None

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
    if zccache is not None:
        _fp_mark(zccache, rc == 0)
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


LANES: dict[str, tuple[str, ...]] = {"py-static": ("fmt", "lint", "types"), "tests": ("test",)}


def gate_attest(extra: list[str]) -> int:
    if len(extra) != 1 or extra[0] not in LANES:
        print(f"usage: ./ci.py attest {{{'|'.join(LANES)}}}", file=sys.stderr)
        return 2
    lane = extra[0]
    inner = [sys.executable, str(Path(__file__).resolve()), *LANES[lane]]
    return sh([*UV, "prooft", "run", lane, "--", *inner], timeout=300)


def gate_all(_: list[str]) -> int:
    failed: list[str] = []
    if _run_soldr_python_lint(use_cache=True):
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
    "all": gate_all,
}


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[0] == "--list":
        print("\n".join(GATES))
        return 0
    if tuple(argv) == LANES["py-static"]:
        return _run_soldr_python_lint(use_cache=True)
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
