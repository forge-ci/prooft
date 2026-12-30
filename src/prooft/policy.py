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
    domains:                                # optional v3 Ci-Proof domain declarations (#5579)
      rust:
        include-mandatory: rust-workspace
    surfaces:                               # optional v3 Ci-Proof command surfaces (#5579)
      soldr-lint:
        cmd: [soldr, lint]
        stage: lint
        proves-domains: [rust, python, guards]
        proves-jobs: [ci.yml:lint]

CI must read the policy from the PR *base*, never the head, so a PR cannot
loosen the rules it is judged by.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
import re
import shlex
from typing import cast

from prooft.miniyaml import MiniYamlError, parse

POLICY_FILE = "ci-attestations.yml"
DEFAULT_MAX_AGE_HOURS = 24.0
ECOSYSTEMS = ("rust", "python", "cpp", "general", "data", "swift")
FIDELITIES = ("native", "vm", "emulation")
STAGES = ("lint", "test")
#: Checks that make a lane a lint lane when it declares no ``stage``.
LINT_CHECKS = frozenset({"fmt", "lint", "clippy", "dylint", "types", "check", "static"})
#: ``run: soldr`` runs ``soldr lint`` in porcelain mode and stamps the Rust and Python gates it proved.
SOLDR_RUN = ("soldr", "lint")
MODES = ("shadow", "enforce")  # shadow: an unattested push warns; enforce: the pre-push hook refuses it

_GATE = re.compile(r"^(?P<eco>[a-z]+)/(?P<platform>[A-Za-z0-9_.-]+)/(?P<check>[a-z0-9][a-z0-9-]*)$")
_JOB = re.compile(r"^[^/:]+:[^:]+$")
_KEY = re.compile(r"[0-9a-f]{64}")
_SLUG = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_DOMAIN_ID = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_SURFACE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class PolicyMode(Enum):
    """Enforcement mode for the pre-push hook."""

    SHADOW = "shadow"
    ENFORCE = "enforce"


class Stage(Enum):
    """Execution stage for a lane or v3 command surface."""

    LINT = "lint"
    TEST = "test"


class DomainPreset(Enum):
    """Built-in fail-closed input classifier presets for ``domains.<id>.include-mandatory``."""

    RUST_WORKSPACE = "rust-workspace"
    PYTHON_STATIC = "python-static"
    REPO_ALL = "repo-all"
    DOCS = "docs"
    WORKFLOWS = "workflows"


_STAGE_BY_WIRE: dict[str, Stage] = {
    "lint": Stage.LINT,
    "test": Stage.TEST,
}
_PRESET_BY_WIRE: dict[str, DomainPreset] = {
    "rust-workspace": DomainPreset.RUST_WORKSPACE,
    "python-static": DomainPreset.PYTHON_STATIC,
    "repo-all": DomainPreset.REPO_ALL,
    "docs": DomainPreset.DOCS,
    "workflows": DomainPreset.WORKFLOWS,
}


def parse_stage(raw: str) -> Stage | None:
    """Parse a wire stage string at the YAML boundary."""
    return _STAGE_BY_WIRE.get(raw)


def parse_domain_preset(raw: str) -> DomainPreset | None:
    """Parse an ``include-mandatory`` preset name at the YAML boundary."""
    return _PRESET_BY_WIRE.get(raw)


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
class DomainPolicy:
    """Fail-closed input classification rules for one v3 domain (e.g. ``rust``, ``python``)."""

    name: str
    include_mandatory: DomainPreset | None = None
    inputs: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()


@dataclass(frozen=True)
class SurfacePolicy:
    """One attestable v3 command surface (e.g. ``soldr-lint``, ``py-static``, ``guards``)."""

    name: str
    cmd: tuple[str, ...]
    stage: Stage = Stage.LINT
    proves_domains: tuple[str, ...] = ()
    proves_jobs: tuple[str, ...] = ()
    proves_gates: tuple[str, ...] = ()
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS

    @property
    def canonical_cmd(self) -> str:
        return shlex.join(self.cmd)


@dataclass(frozen=True)
class Policy:
    gates: dict[str, Gate]
    jobs: dict[str, tuple[str, ...]]
    max_age_hours: dict[str, float] = field(default_factory=dict[str, float])
    source: str = POLICY_FILE
    mode: PolicyMode = PolicyMode.SHADOW
    #: lane -> input globs. A lane with inputs gets an input key (see keys.py).
    inputs: dict[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])
    #: lane -> the argv the runner executes (``SOLDR_RUN`` for ``run: soldr``), in declaration order.
    runs: dict[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])
    #: lane -> declared stage; see ``stage()`` for the inferred default.
    stages: dict[str, str] = field(default_factory=dict[str, str])
    #: ``remote:``; None means no remote result can prove anything here.
    remote: RemotePolicy | None = None
    #: v3 ``domains:`` declarations (domain id -> DomainPolicy).
    domains: dict[str, DomainPolicy] = field(default_factory=dict[str, DomainPolicy])
    #: v3 ``surfaces:`` declarations (surface id -> SurfacePolicy).
    surfaces: dict[str, SurfacePolicy] = field(default_factory=dict[str, SurfacePolicy])

    # ── loading ──────────────────────────────────────────────────────────

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        path = Path(path)
        if path.is_dir():
            path = path / POLICY_FILE
        return cls.parse(path.read_text(encoding="utf-8"), source=str(path))

    @classmethod
    def parse(cls, text: str, *, source: str = POLICY_FILE) -> Policy:
        try:
            raw = parse(text)
        except MiniYamlError as exc:
            raise PolicyError([f"{source}: {exc}"]) from exc
        problems: list[str] = []
        if not isinstance(raw, dict):
            raise PolicyError([f"{source}: top level must be a mapping"])
        doc = _str_dict(cast(dict[object, object], raw))
        unknown = set(doc) - {"version", "mode", "lanes", "gates", "jobs", "remote", "domains", "surfaces"}
        if unknown:
            problems.append(f"unknown top-level keys: {', '.join(sorted(unknown))}")
        if doc.get("version") != 1:
            problems.append("version must be 1")

        mode = _mode(doc.get("mode", "shadow"), problems)
        max_age, inputs, runs, stages = _lanes(doc.get("lanes"), problems)
        remote = _remote(doc["remote"], problems) if "remote" in doc else None
        gates = _gates(doc.get("gates"), problems)
        jobs = _jobs(doc.get("jobs"), gates, problems)
        domains = _domains(doc.get("domains"), problems)
        surfaces = _surfaces(doc.get("surfaces"), domains, gates, problems)
        for lane in runs:
            if not any(g.lane == lane for g in gates.values()):
                problems.append(f"lanes.{lane}.run: the lane proves no gate, so running it attests nothing")
        if problems:
            raise PolicyError([f"{source}: {p}" for p in problems])
        return cls(gates, jobs, max_age, source, mode, inputs, runs, stages, remote, domains, surfaces)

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

    def surface_max_age_seconds(self, surface: str) -> float:
        spec = self.surfaces.get(surface)
        hours = spec.max_age_hours if spec is not None else DEFAULT_MAX_AGE_HOURS
        return hours * 3600

    def surface_gates(self, surface: str) -> tuple[str, ...]:
        """Legacy gates proven by ``surface`` (declared ``proves-gates`` plus gates of ``proves-jobs``)."""
        spec = self.surfaces.get(surface)
        if spec is None:
            return ()
        resolved: list[str] = list(spec.proves_gates)
        for job in spec.proves_jobs:
            resolved.extend(self.jobs.get(job, ()))
        return tuple(dict.fromkeys(resolved))


def validate_gate_path(path: str) -> str | None:
    match = _GATE.match(path)
    if not match:
        return f"gate {path!r} must be '<ecosystem>/<platform>/<check>'"
    if match.group("eco") not in ECOSYSTEMS:
        return f"gate {path}: ecosystem must be one of {', '.join(ECOSYSTEMS)}"
    return None


def _mode(value: object, problems: list[str]) -> PolicyMode:
    if isinstance(value, str):
        for member in PolicyMode:
            if member.value == value:
                return member
    problems.append(f"mode must be one of {', '.join(MODES)}")
    return PolicyMode.SHADOW


def _str_dict(raw: dict[object, object]) -> dict[str, object]:  # dictly: edge
    return {str(k): v for k, v in raw.items()}


def _mapping(value: object, where: str, problems: list[str]) -> dict[str, object]:  # dictly: edge
    if value is None:
        return {}
    if not isinstance(value, dict):
        problems.append(f"{where} must be a mapping")
        return {}
    return _str_dict(cast(dict[object, object], value))


def _str_list(value: object, where: str, problems: list[str], *, non_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list) or (non_empty and not value) or not all(isinstance(x, str) and x for x in value):  # pyright: ignore[reportUnknownVariableType]
        qualifier = "non-empty " if non_empty else ""
        problems.append(f"{where} must be a {qualifier}list of non-empty strings")
        return ()
    return tuple(str(x) for x in value)  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]


def _gates(value: object, problems: list[str]) -> dict[str, Gate]:
    gates: dict[str, Gate] = {}
    for gate_path, spec in _mapping(value, "gates", problems).items():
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
    return gates


def _jobs(value: object, gates: dict[str, Gate], problems: list[str]) -> dict[str, tuple[str, ...]]:
    jobs: dict[str, tuple[str, ...]] = {}
    for job, listed in _mapping(value, "jobs", problems).items():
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
    return jobs


def _domains(value: object, problems: list[str]) -> dict[str, DomainPolicy]:
    domains: dict[str, DomainPolicy] = {}
    for name, raw_spec in _mapping(value, "domains", problems).items():
        if not _DOMAIN_ID.fullmatch(name):
            problems.append(f"domains.{name}: domain id must match [a-z][a-z0-9_-]{{0,31}}")
            continue
        spec = _mapping(raw_spec, f"domains.{name}", problems)
        unknown = set(spec) - {"include-mandatory", "inputs", "exclude"}
        if unknown:
            problems.append(f"domains.{name}: unknown keys {', '.join(sorted(unknown))}")
        preset = _parse_domain_preset_field(name, spec.get("include-mandatory"), problems)
        inputs = _str_list(spec["inputs"], f"domains.{name}.inputs", problems) if "inputs" in spec else ()
        exclude = (
            _str_list(spec["exclude"], f"domains.{name}.exclude", problems, non_empty=False)
            if "exclude" in spec
            else ()
        )
        if preset is None and not inputs:
            problems.append(f"domains.{name}: declare 'include-mandatory' or non-empty 'inputs'")
        domains[name] = DomainPolicy(name=name, include_mandatory=preset, inputs=inputs, exclude=exclude)
    return domains


def _parse_domain_preset_field(name: str, raw: object, problems: list[str]) -> DomainPreset | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        problems.append(f"domains.{name}.include-mandatory must be a string")
        return None
    preset = parse_domain_preset(raw)
    if preset is None:
        valid = ", ".join(sorted(_PRESET_BY_WIRE))
        problems.append(f"domains.{name}.include-mandatory must be one of {valid}")
    return preset


def _surfaces(
    value: object,
    domains: dict[str, DomainPolicy],
    gates: dict[str, Gate],
    problems: list[str],
) -> dict[str, SurfacePolicy]:
    surfaces: dict[str, SurfacePolicy] = {}
    for name, raw_spec in _mapping(value, "surfaces", problems).items():
        if not _SURFACE_ID.fullmatch(name):
            problems.append(f"surfaces.{name}: invalid surface id")
            continue
        spec = _mapping(raw_spec, f"surfaces.{name}", problems)
        unknown = set(spec) - {"cmd", "stage", "proves-domains", "proves-jobs", "proves-gates", "max-age-hours"}
        if unknown:
            problems.append(f"surfaces.{name}: unknown keys {', '.join(sorted(unknown))}")
        surface = _parse_one_surface(name, spec, domains, gates, problems)
        if surface is not None:
            surfaces[name] = surface
    return surfaces


def _parse_one_surface(
    name: str,
    spec: Mapping[str, object],  # dictly: edge
    domains: dict[str, DomainPolicy],
    gates: dict[str, Gate],
    problems: list[str],
) -> SurfacePolicy | None:
    cmd = _str_list(spec.get("cmd"), f"surfaces.{name}.cmd", problems)
    stage_raw = spec.get("stage", "lint")
    stage = parse_stage(stage_raw) if isinstance(stage_raw, str) else None
    if stage is None:
        problems.append(f"surfaces.{name}.stage must be one of {', '.join(STAGES)}")
        stage = Stage.LINT
    proves_domains = _str_list(spec.get("proves-domains"), f"surfaces.{name}.proves-domains", problems)
    for dom in proves_domains:
        if domains and dom not in domains:
            problems.append(f"surfaces.{name}.proves-domains: domain {dom!r} is not declared under 'domains'")
    proves_jobs = (
        _str_list(spec["proves-jobs"], f"surfaces.{name}.proves-jobs", problems, non_empty=False)
        if "proves-jobs" in spec
        else ()
    )
    for job in proves_jobs:
        if not _JOB.match(job):
            problems.append(f"surfaces.{name}.proves-jobs: job {job!r} must be '<workflow file>:<job id>'")
    proves_gates = (
        _str_list(spec["proves-gates"], f"surfaces.{name}.proves-gates", problems, non_empty=False)
        if "proves-gates" in spec
        else ()
    )
    for gate in proves_gates:
        if gate not in gates:
            problems.append(f"surfaces.{name}.proves-gates: gate {gate!r} is not declared under 'gates'")
    hours = _positive_hours(
        spec.get("max-age-hours", DEFAULT_MAX_AGE_HOURS), f"surfaces.{name}.max-age-hours", problems
    )
    return SurfacePolicy(
        name=name,
        cmd=cmd,
        stage=stage,
        proves_domains=proves_domains,
        proves_jobs=proves_jobs,
        proves_gates=proves_gates,
        max_age_hours=hours,
    )


def _positive_hours(raw: object, where: str, problems: list[str]) -> float:
    if isinstance(raw, bool) or not isinstance(raw, int | float) or raw <= 0:
        problems.append(f"{where} must be a positive number")
        return DEFAULT_MAX_AGE_HOURS
    return float(raw)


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
