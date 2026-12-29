# pyright: reportUnknownVariableType=false, reportUnknownMemberType=false, reportUnnecessaryTypeIgnoreComment=false
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

from prooft._env import EnvKey, child_env
from prooft.attestation import Attestation, Trailers, append, strip
from prooft.git import Commit
from prooft.policy import Policy
from prooft.verify import State, verify

TREE = "a" * 40
PARENTS = ("b" * 40,)


def make(gate: str = "rust/all/fmt", **kw: object) -> Attestation:
    return Attestation.new(gate, tree=TREE, parents=PARENTS, lane="rust", at=1_790_917_000, host="linux-x86_64", **kw)  # pyright: ignore[reportArgumentType]


def test_roundtrip_through_trailer() -> None:
    a = make(secs=12, key="k")
    parsed = Trailers.parse("subject\n\n" + a.to_trailer() + "\n")
    assert parsed.attestations == (a,)
    assert parsed.attestations[0].intact


def test_editing_the_json_breaks_the_stamp() -> None:
    a = make()
    tampered = a.to_trailer().replace('"secs":null', '"secs":1')
    (b,) = Trailers.parse(tampered).attestations
    assert not b.intact


def test_malformed_trailer_is_reported_not_raised() -> None:
    parsed = Trailers.parse('Ci-Attestation: {"v":9}\n')
    assert parsed.attestations == ()
    assert "unsupported version" in parsed.malformed[0]


def test_append_replaces_same_gate_and_keeps_others() -> None:
    first = append("subject\n", [make("rust/all/fmt"), make("rust/all/clippy")])
    second = append(first, [make("rust/all/fmt", secs=5)])
    gates = [(a.gate, a.secs) for a in Trailers.parse(second).attestations]
    assert gates == [("rust/all/clippy", None), ("rust/all/fmt", 5)]
    assert strip(second) == "subject\n"


def test_append_joins_an_existing_trailer_block() -> None:
    msg = append("subject\n\nbody\n\nSigned-off-by: x <x@y>\n", [make()])
    assert "Signed-off-by: x <x@y>\nCi-Attestation:" in msg


CI_LINT = Path(__file__).resolve().parents[2] / "ci.yml"


@pytest.mark.skipif(not (CI_LINT / "ci_lint" / "attestations.py").exists(), reason="no sibling ci.yml checkout")
def test_stamp_is_byte_compatible_with_ci_lint() -> None:
    snippet = (
        "from ci_lint import attestations as ref; "
        f"print(ref.GateAttestation('rust/all/fmt', {TREE!r}, {PARENTS!r}, "
        "'rust', 'k', 'run', 3, 'linux-x86_64', 1_790_917_000).stamped().trailer())"
    )
    proc = subprocess.run(
        [sys.executable, "-c", snippet],
        env=child_env({EnvKey.PYTHONPATH: str(CI_LINT)}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    )
    ours = make(secs=3, key="k")
    assert ours.to_trailer() == proc.stdout.strip()


POLICY = Policy.parse("version: 1\nlanes:\n  rust: {max-age-hours: 24}\ngates:\n  rust/all/fmt: {lane: rust}\n")
NOW = 1_790_917_100

# A trailer exactly as a version-1 writer (prooft 0.3 / ci_lint, GATE-010) emitted it.
V1_FIXTURE = (
    'Ci-Attestation: {"at":1790917000,"gate":"rust/all/fmt","host":"linux-x86_64","key":"","lane":"rust",'
    '"parents":["' + "b" * 40 + '"],"secs":null,"tree":"' + "a" * 40 + '","v":1,"via":"run","stamp":"%s"}'
)


def on_commit(a: Attestation) -> Commit:
    return Commit("c" * 40, TREE, PARENTS, "subject\n\n" + a.to_trailer() + "\n")


def test_unscoped_record_stays_version_1_without_a_scope_field() -> None:
    a = make()
    assert '"v":1' in a.to_json() and "scope" not in a.to_json()
    stamp = a.stamp
    (parsed,) = Trailers.parse(V1_FIXTURE % stamp).attestations
    assert parsed == a and parsed.intact


def test_scoped_record_is_version_2_and_roundtrips() -> None:
    a = make(scope="A")
    assert '"v":2' in a.to_json() and '"scope":"A"' in a.to_json()
    (parsed,) = Trailers.parse(a.to_trailer()).attestations
    assert parsed == a and parsed.scope == "A" and parsed.intact
    assert a.stamp != make().stamp


def test_editing_the_scope_breaks_the_stamp() -> None:
    (b,) = Trailers.parse(make(scope="A").to_trailer().replace('"scope":"A"', '"scope":"B"')).attestations
    assert not b.intact


def test_scope_a_attestation_fails_in_scope_b() -> None:
    commit = on_commit(make(scope="A"))
    assert verify(commit, POLICY, now=NOW, scope="A").state("rust/all/fmt") is State.VALID
    assert verify(commit, POLICY, now=NOW, scope="B").state("rust/all/fmt") is State.SCOPE_MISMATCH
    assert verify(commit, POLICY, now=NOW).state("rust/all/fmt") is State.VALID  # no scope required


def test_version_1_record_is_unscoped_when_a_scope_is_required() -> None:
    commit = on_commit(make())
    assert verify(commit, POLICY, now=NOW, scope="A").state("rust/all/fmt") is State.UNSCOPED
    assert verify(commit, POLICY, now=NOW).state("rust/all/fmt") is State.VALID
