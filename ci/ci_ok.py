#!/usr/bin/env python3
"""`CI OK`: the one required check (stdlib only).

Green when every job in ``needs`` succeeded, except that a job may be
``skipped`` when -- and only when -- ``verify`` emitted ``skip_<job>=true``
for it (the base verifier proved every gate the job covers). Any other skip,
failure or cancellation is red.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import cast

ROOT = Path(__file__).resolve().parents[1]
_SRC = str(ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from prooft import _env  # noqa: E402
from prooft._env import EnvKey  # noqa: E402

SKIPPABLE = ("fast", "test-linux-x64")


@dataclass(frozen=True)
class JobNeed:
    name: str
    result: str
    outputs: Mapping[str, str]


def _parse_needs(raw: object) -> dict[str, JobNeed]:
    if not isinstance(raw, Mapping):
        return {}
    raw_map = cast(Mapping[object, object], raw)
    parsed: dict[str, JobNeed] = {}
    for job, info in raw_map.items():
        if not isinstance(job, str) or not isinstance(info, Mapping):
            continue
        info_map = cast(Mapping[object, object], info)
        raw_result = info_map.get("result")
        result = raw_result if isinstance(raw_result, str) else str(raw_result)
        raw_outputs = info_map.get("outputs")
        outputs: dict[str, str] = {}
        if isinstance(raw_outputs, Mapping):
            for k, v in cast(Mapping[object, object], raw_outputs).items():
                if isinstance(k, str) and isinstance(v, str):
                    outputs[k] = v
        parsed[job] = JobNeed(name=job, result=result, outputs=outputs)
    return parsed


def judge(needs: object) -> list[str]:
    parsed = _parse_needs(needs)
    problems: list[str] = []
    verify = parsed.get("verify")
    outputs: Mapping[str, str] = verify.outputs if verify is not None else {}
    for job, info in sorted(parsed.items()):
        if info.result == "success":
            print(f"ok       {job}")
        elif info.result == "skipped" and job in SKIPPABLE and outputs.get(f"skip_{job}") == "true":
            print(f"attested {job} (skipped: every gate proven by a Ci-Attestation trailer)")
        else:
            problems.append(f"{job}: {info.result}")
    return problems


def can_sign(needs: object, *, event_name: str, git_ref: str, repo_private: bool, problems: list[str]) -> bool:
    """True when main-push public-repo hosted lanes succeeded and are eligible for Sigstore signing."""
    if problems or event_name != "push" or git_ref != "refs/heads/main" or repo_private:
        return False
    parsed = _parse_needs(needs)
    return all(parsed.get(job) is not None and parsed[job].result == "success" for job in SKIPPABLE)


def _write_sign_output(eligible: bool) -> None:
    out = _env.get_str(EnvKey.GITHUB_OUTPUT)
    if out:
        with open(out, "a", encoding="utf-8") as handle:
            handle.write(f"sign={'true' if eligible else 'false'}\n")


def main() -> int:
    raw = _env.get_str_or(EnvKey.CI_OK_NEEDS_JSON)
    if not raw:
        print("ci_ok.py: CI_OK_NEEDS_JSON is not set", file=sys.stderr)
        return 2
    parsed_raw: object = json.loads(raw)
    problems = judge(parsed_raw)
    eligible = can_sign(
        parsed_raw,
        event_name=_env.get_str_or(EnvKey.EVENT_NAME),
        git_ref=_env.get_str_or(EnvKey.GITHUB_REF),
        repo_private=_env.flag(EnvKey.REPO_PRIVATE),
        problems=problems,
    )
    _write_sign_output(eligible)
    for problem in problems:
        print(f"FAIL     {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
