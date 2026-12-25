"""The policy: which gates exist, which lane proves each, which jobs they cover.

Read from ``ci-attestations.yml`` (the GATE-010 definition file):

    version: 1
    lanes:                                  # optional (prooft extension)
      rust: {max-age-hours: 24, run: soldr}  # `run`: what the bare `prooft` runner executes
      tests:                                # `stage`: lint | test (inferred from the gates)
        stage: test
        run: [soldr, cargo, test, --workspace]
    gates:
      rust/all/fmt: {lane: rust}
      rust/x86_64-unknown-linux-gnu/test: {lane: tests}
    jobs:
      ci.yml:fast: [rust/all/fmt, rust/x86_64-unknown-linux-gnu/test]

CI must read the policy from the PR *base*, never the head, so a PR cannot
loosen the rules it is judged by.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re

from prooft.miniyaml import MiniYamlError, parse

POLICY_FILE = "ci-attestations.yml"
DEFAULT_MAX_AGE_HOURS = 24.0
ECOSYSTEMS = ("rust", "python", "cpp", "general", "data", "swift")
FIDELITIES = ("native", "vm", "emulation")
STAGES = ("lint", "test")
#: Checks that make a lane a lint lane when it declares no ``stage``.
LINT_CHECKS = frozenset({"fmt", "lint", "clippy", "dylint", "types", "check", "static"})
#: ``run: soldr`` runs ``soldr lint`` in porcelain mode and stamps the Rust gates it proved.
SOLDR_RUN = ("soldr", "lint")
MODES = ("shadow", "enforce")  # shadow: an unattested push warns; enforce: the pre-push hook refuses it

_GATE = re.compile(r"^(?P<eco>[a-z]+)/(?P<platform>[A-Za-z0-9_.-]+)/(?P<check>[a-z0-9][a-z0-9-]*)$")
_JOB = re.compile(r"^[^/:]+:[^:]+$")
_KEY = re.compile(r"[0-9a-f]{64}")
_SLUG = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class PolicyError(ValueError):
    """The policy file is invalid. ``problems`` lists every issue found."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems: list[str] = problems


@dataclass(frozen=True)
class Gate:
    path: str
    lane: str
    fidelity: str = "native"

    @property
    def ecosystem(self) -> str:
        return self.path.split("/", 1)[0]

    @property
    def check(self) -> str:
        return self.path.rsplit("/", 1)[1]


@dataclass(frozen=True)
class RemotePolicy:
    """Who may sign a remote result (``prooft remote``), and for which repository."""

    repository: str
    #: Ed25519 public keys (64 hex digits) of the approved workers.
    worker_keys: tuple[str, ...]


@dataclass(frozen=True)
class Policy:
    gates: dict[str, Gate]
    jobs: dict[str, tuple[str, ...]]
    max_age_hours: dict[str, float] = field(default_factory=dict[str, float])
    source: str = POLICY_FILE
    mode: str = "shadow"
    #: lane -> input globs. A lane with inputs gets an input key (see keys.py).
    inputs: dict[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])
    #: lane -> the argv the runner executes (``SOLDR_RUN`` for ``run: soldr``), in declaration order.
    runs: dict[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])
    #: lane -> declared stage; see ``stage()`` for the inferred default.
    stages: dict[str, str] = field(default_factory=dict[str, str])
    #: ``remote:``; None means no remote result can prove anything here.
    remote: RemotePolicy | None = None

    # ── loading ──────────────────────────────────────────────────────────

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        path = Path(path)
        if path.is_dir():
            path = path / POLICY_FILE
        return cls.parse(path.read_text(encoding="utf-8"), source=str(path))

    @classmethod
    def parse(cls, text: str, *, source: str = POLICY_FILE) -> Policy:  # noqa: C901
        try:
            raw = parse(text)
        except MiniYamlError as exc:
            raise PolicyError([f"{source}: {exc}"]) from exc
        problems: list[str] = []
        if not isinstance(raw, dict):
            raise PolicyError([f"{source}: top level must be a mapping"])
        doc: dict[str, object] = raw  # pyright: ignore[reportUnknownVariableType]
        unknown = set(doc) - {"version", "mode", "lanes", "gates", "jobs", "remote"}
        if unknown:
            problems.append(f"unknown top-level keys: {', '.join(sorted(unknown))}")
        if doc.get("version") != 1:
            problems.append("version must be 1")

        mode = doc.get("mode", "shadow")
        if mode not in MODES:
            problems.append(f"mode must be one of {', '.join(MODES)}")
        mode = str(mode)
        max_age, inputs, runs, stages = _lanes(doc.get("lanes"), problems)
        remote = _remote(doc["remote"], problems) if "remote" in doc else None

        gates: dict[str, Gate] = {}
        for gate_path, spec in _mapping(doc.get("gates"), "gates", problems).items():
            error = validate_gate_path(gate_path)
            if error:
                problems.append(error)
                continue
            spec_map = _mapping(spec, f"gates.{gate_path}", problems)
            lane = spec_map.get("lane")
            fidelity = spec_map.get("fidelity", "native")
            if not isinstance(lane, str) or not lane:
                problems.append(f"gate {gate_path}: 'lane' is required")
                continue
            if fidelity not in FIDELITIES:
                problems.append(f"gate {gate_path}: fidelity must be one of {', '.join(FIDELITIES)}")
                continue
            if fidelity == "emulation" and gate_path.endswith("/test"):
                problems.append(f"gate {gate_path}: an emulation lane cannot prove a 'test' check (GATE-011)")
                continue
            gates[gate_path] = Gate(gate_path, lane, str(fidelity))

        jobs: dict[str, tuple[str, ...]] = {}
        for job, listed in _mapping(doc.get("jobs"), "jobs", problems).items():
            if not _JOB.match(job):
                problems.append(f"job {job!r} must be '<workflow file>:<job id>'")
                continue
            if not isinstance(listed, list) or not listed:
                problems.append(f"job {job}: must list at least one gate")
                continue
            names = tuple(str(g) for g in listed)  # pyright: ignore[reportUnknownArgumentType, reportUnknownVariableType]
            for name in names:
                if name not in gates:
                    problems.append(f"job {job}: gate {name} is not declared under 'gates'")
            jobs[job] = names
        for lane in runs:
            if not any(g.lane == lane for g in gates.values()):
                problems.append(f"lanes.{lane}.run: the lane proves no gate, so running it attests nothing")
        if problems:
            raise PolicyError([f"{source}: {p}" for p in problems])
        return cls(gates, jobs, max_age, source, mode, inputs, runs, stages, remote)

    # ── queries ──────────────────────────────────────────────────────────

    def lane_gates(self, lane: str) -> tuple[Gate, ...]:
        return tuple(g for g in self.gates.values() if g.lane == lane)

    @property
    def lanes(self) -> tuple[str, ...]:
        return tuple(sorted({g.lane for g in self.gates.values()}))

    def stage(self, lane: str) -> str:
        """``lint`` or ``test``: declared, else lint when every gate of the lane is a lint check."""
        if lane in self.stages:
            return self.stages[lane]
        gates = self.lane_gates(lane)
        return "lint" if gates and all(g.check in LINT_CHECKS for g in gates) else "test"

    def runnable(self, stage: str) -> tuple[str, ...]:
        """Lanes of ``stage`` that declare a ``run`` command, in declaration order."""
        return tuple(lane for lane in self.runs if self.stage(lane) == stage)

    def max_age_seconds(self, lane: str) -> float:
        return self.max_age_hours.get(lane, DEFAULT_MAX_AGE_HOURS) * 3600


def validate_gate_path(path: str) -> str | None:
    match = _GATE.match(path)
    if not match:
        return f"gate {path!r} must be '<ecosystem>/<platform>/<check>'"
    if match.group("eco") not in ECOSYSTEMS:
        return f"gate {path}: ecosystem must be one of {', '.join(ECOSYSTEMS)}"
    return None


def _mapping(value: object, where: str, problems: list[str]) -> dict[str, object]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        problems.append(f"{where} must be a mapping")
        return {}
    return value  # pyright: ignore[reportUnknownVariableType]


def _remote(value: object, problems: list[str]) -> RemotePolicy | None:
    spec = _mapping(value, "remote", problems)
    unknown = set(spec) - {"repository", "worker-keys"}
    if unknown:
        problems.append(f"remote: unknown keys {', '.join(sorted(unknown))}")
    repository = spec.get("repository")
    if not isinstance(repository, str) or not _SLUG.fullmatch(repository):
        problems.append("remote.repository must be 'owner/repo'")
    keys = spec.get("worker-keys")
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and _KEY.fullmatch(k) for k in keys):  # pyright: ignore[reportUnknownVariableType]
        problems.append("remote.worker-keys must be a non-empty list of 64-digit lowercase hex public keys")
        return None
    return RemotePolicy(str(repository), tuple(str(k) for k in keys))  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]


_LaneTables = tuple[dict[str, float], dict[str, tuple[str, ...]], dict[str, tuple[str, ...]], dict[str, str]]


def _run(lane: str, value: object, problems: list[str]) -> tuple[str, ...] | None:
    if value == "soldr":
        return SOLDR_RUN
    if isinstance(value, list) and value and all(isinstance(a, str) and a for a in value):  # pyright: ignore[reportUnknownVariableType]
        return tuple(str(a) for a in value)  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    problems.append(f"lanes.{lane}.run must be `soldr` or a non-empty argv list of strings")
    return None


def _lanes(value: object, problems: list[str]) -> _LaneTables:
    max_age: dict[str, float] = {}
    inputs: dict[str, tuple[str, ...]] = {}
    runs: dict[str, tuple[str, ...]] = {}
    stages: dict[str, str] = {}
    for lane, spec in _mapping(value, "lanes", problems).items():
        spec_map = _mapping(spec, f"lanes.{lane}", problems)
        if "run" in spec_map:
            argv = _run(lane, spec_map["run"], problems)
            if argv is not None:
                runs[lane] = argv
        if "stage" in spec_map:
            if spec_map["stage"] in STAGES:
                stages[lane] = str(spec_map["stage"])
            else:
                problems.append(f"lanes.{lane}.stage must be one of {', '.join(STAGES)}")
        unknown = set(spec_map) - {"max-age-hours", "inputs", "run", "stage"}
        if unknown:
            problems.append(f"lanes.{lane}: unknown keys {', '.join(sorted(unknown))}")
        hours = spec_map.get("max-age-hours", DEFAULT_MAX_AGE_HOURS)
        if isinstance(hours, bool) or not isinstance(hours, int | float) or hours <= 0:
            problems.append(f"lanes.{lane}.max-age-hours must be a positive number")
        else:
            max_age[lane] = float(hours)
        globs = spec_map.get("inputs")
        if globs is None:
            continue
        if not isinstance(globs, list) or not globs or not all(isinstance(g, str) and g for g in globs):  # pyright: ignore[reportUnknownVariableType]
            problems.append(f"lanes.{lane}.inputs must be a non-empty list of glob strings")
        else:
            inputs[lane] = tuple(str(g) for g in globs)  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    return max_age, inputs, runs, stages
