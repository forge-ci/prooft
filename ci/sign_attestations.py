"""Sign and verify the two hosted CI lanes after their jobs pass."""

from __future__ import annotations

import os
from pathlib import Path

from prooft.cli import main

CHECKS = {
    "py-static": ["python/all/basedpyright", "python/all/ruff-check", "python/all/ruff-format"],
    "tests": ["python/linux-x64/test"],
}


def sign_attestations() -> int:
    expected = [
        "--repository",
        os.environ["GITHUB_REPOSITORY"],
        "--workflow",
        os.environ["GITHUB_WORKFLOW_REF"],
        "--ref",
        os.environ["GITHUB_REF"],
        "--head",
        os.environ["GITHUB_SHA"],
    ]
    output = Path(os.environ["RUNNER_TEMP"]) / "prooft-attestations"
    for lane, checks in CHECKS.items():
        lane_dir = output / lane
        if status := main(["sign-ci", lane, str(lane_dir)]):
            return status
        args = [
            "verify-signed",
            str(lane_dir / "attestation.json"),
            str(lane_dir / "attestation.sigstore.json"),
            *expected,
        ]
        for check in checks:
            args.extend(["--check", check])
        if status := main(args):
            return status
    return 0


if __name__ == "__main__":
    raise SystemExit(sign_attestations())
