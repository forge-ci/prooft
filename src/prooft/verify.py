"""Judge a commit's attestations against a policy, then decide which jobs skip.

The rules, in order (the first that fails names the state):

1. ``undeclared``   the gate is not in the policy.
2. ``duplicate``    the gate is attested more than once.
3. ``bad-stamp``    the record was edited after it was stamped.
4. ``lane-mismatch`` the policy says another lane proves this gate.
5. ``wrong-tree``   it proves another tree, and the lane's declared inputs changed too.
6. ``wrong-parents`` it proves another history, and the lane's inputs changed too.
7. ``stale``        older than the lane's ``max-age-hours``, or from the future.
8. ``valid``        otherwise.

When the caller requires a ``scope``, two more states apply after rule 3:
``unscoped`` (a version 1 record carries no scope) and ``scope-mismatch``
(proved in another scope). Scope is a correctness guard, not a security
boundary: without a signature the scope is whatever the trailer's writer said.

With ``signed=SignedCheck(...)`` (``prooft verify --require-signed``) a scope
is required and, after rule 3, the trailer is only a pointer to its Sigstore
bundle; every other rule reads the *signed* statement instead:

``unsigned``        no ``sig`` (a v1/v2 local pass), or the bundle is not in the ledger.
``bad-signature``   the bundle does not hash to ``sig``, does not chain to the
                    trust root, or its signature does not cover its payload.
``scope-not-owned`` the signer's identity does not own the signed scope.
``subject-mismatch`` the signed tree, lane or gates are not this commit's.
``scope-mismatch``  the signed scope is not the required (leased) scope.
``stale``           the certificate is older than the lane's ``max-age-hours``.

Only this mode is a security boundary.

A declared gate with no trailer is ``missing``: omission means "not run", and
CI runs it. A job skips only when the head is trusted and every gate it lists
is ``valid``. A commit with a record that cannot be read skips no job at all,
because the gate that record named may be unknowable.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import math
import time

from prooft.attestation import Attestation, Trailers
from prooft.evidence import RemoteCheck, RemoteRecord, RemoteRefused, records, unreadable
from prooft.git import Commit
from prooft.policy import Gate, Policy, SurfacePolicy
from prooft.proof_v3 import CiProof, Ed25519Auth, OidcAuth, ProofTrailers, StampAuth, verify_ed25519
from prooft.signing import BadSignature, SignedCheck, bundle_digest, open_proof_bundle

CLOCK_SKEW_SECONDS = 60.0


class State(Enum):
    VALID = "valid"
    MISSING = "missing"
    UNDECLARED = "undeclared"
    DUPLICATE = "duplicate"
    BAD_STAMP = "bad-stamp"
    WRONG_TREE = "wrong-tree"
    WRONG_PARENTS = "wrong-parents"
    LANE_MISMATCH = "lane-mismatch"
    STALE = "stale"
    UNSCOPED = "unscoped"
    SCOPE_MISMATCH = "scope-mismatch"
    UNSIGNED = "unsigned"
    BAD_SIGNATURE = "bad-signature"
    SCOPE_NOT_OWNED = "scope-not-owned"
    SUBJECT_MISMATCH = "subject-mismatch"
    UNPROVEN = "unproven-remote"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class GateStatus:
    gate: str
    state: State
    detail: str

    @property
    def ok(self) -> bool:
        return self.state is State.VALID


@dataclass(frozen=True)
class Verdict:
    """Every declared gate's state on one commit."""

    sha: str
    statuses: tuple[GateStatus, ...]
    malformed: tuple[str, ...]

    def state(self, gate: str) -> State:
        """``duplicate`` outranks whatever the first record of the gate was judged."""
        states = [s.state for s in self.statuses if s.gate == gate]
        if State.DUPLICATE in states:
            return State.DUPLICATE
        return states[0] if states else State.MISSING

    def ok(self, *gates: str) -> bool:
        return all(self.state(g) is State.VALID for g in gates)

    @property
    def valid(self) -> tuple[str, ...]:
        return tuple(s.gate for s in self.statuses if s.ok and self.state(s.gate) is State.VALID)

    @property
    def errors(self) -> tuple[GateStatus, ...]:
        return tuple(s for s in self.statuses if s.state not in (State.VALID, State.MISSING))


def fresh(at: float, now: float, max_age: float, skew: float = CLOCK_SKEW_SECONDS) -> bool:
    """Keep the original execution time; never refresh it on reuse."""
    if not all(math.isfinite(v) for v in (at, now, max_age, skew)):
        return False
    return at > 0 and max_age > 0 and -skew <= now - at <= max_age


def _judge(
    att: Attestation,
    declared: Gate,
    commit: Commit,
    policy: Policy,
    *,
    now: float | None,
    keys: Mapping[str, str],
    scope: str = "",
    signed: SignedCheck | None = None,
) -> GateStatus:
    """Rules 3-8 for one declared, first-seen attestation (``now=None`` skips the age check)."""
    if not att.intact:
        return GateStatus(att.gate, State.BAD_STAMP, "stamp does not match the record")
    if signed is not None:
        return _judge_signed(att, declared, commit, policy, now=now, scope=scope, signed=signed)
    if scope and not att.scope:
        return GateStatus(att.gate, State.UNSCOPED, f"version 1 record has no scope, policy requires {scope!r}")
    if scope and att.scope != scope:
        return GateStatus(att.gate, State.SCOPE_MISMATCH, f"proved in scope {att.scope!r}, policy requires {scope!r}")
    if att.lane != declared.lane:
        return GateStatus(att.gate, State.LANE_MISMATCH, f"proved by lane {att.lane!r}, policy says {declared.lane!r}")
    same_inputs = bool(att.key) and keys.get(att.lane) == att.key
    if att.tree != commit.tree and not same_inputs:
        return GateStatus(att.gate, State.WRONG_TREE, f"proves tree {att.tree[:12]}, commit has {commit.tree[:12]}")
    if att.parents != commit.parents and not same_inputs:
        return GateStatus(att.gate, State.WRONG_PARENTS, "proved on other parents (rebased or cherry-picked)")
    if now is not None and not fresh(att.at, now, policy.max_age_seconds(declared.lane)):
        return GateStatus(att.gate, State.STALE, "expired, or timestamped in the future")
    how = "same tree" if att.tree == commit.tree and att.parents == commit.parents else "inputs unchanged"
    return GateStatus(
        att.gate, State.VALID, f"{att.via.value} by lane {att.lane} on {att.host or 'unknown host'} ({how})"
    )


def _judge_signed(
    att: Attestation,
    declared: Gate,
    commit: Commit,
    policy: Policy,
    *,
    now: float | None,
    scope: str,
    signed: SignedCheck,
) -> GateStatus:
    """The ``--require-signed`` rules: trust the bundle, not the trailer."""
    if not att.sig:
        return GateStatus(att.gate, State.UNSIGNED, f"version {att.version} record carries no signature")
    bundle = signed.bundles.bundle(att.sig)
    if bundle is None:
        return GateStatus(att.gate, State.UNSIGNED, f"bundle {att.sig[:12]} is not in the ledger")
    if bundle_digest(bundle) != att.sig:
        return GateStatus(att.gate, State.BAD_SIGNATURE, "ledger bundle does not hash to the record's sig")
    try:
        proof = signed.trust.open(bundle)
    except BadSignature as exc:
        return GateStatus(att.gate, State.BAD_SIGNATURE, str(exc))
    claim = proof.claim
    refusal = signed.owners.refusal(proof.identity, claim.scope)
    if refusal:
        return GateStatus(att.gate, State.SCOPE_NOT_OWNED, refusal)
    if claim.tree != commit.tree:
        return GateStatus(
            att.gate, State.SUBJECT_MISMATCH, f"signed tree {claim.tree[:12]}, commit has {commit.tree[:12]}"
        )
    if claim.lane != declared.lane or att.gate not in claim.gates:
        return GateStatus(att.gate, State.SUBJECT_MISMATCH, f"signed for lane {claim.lane!r} gates {list(claim.gates)}")
    if claim.scope != scope:
        return GateStatus(att.gate, State.SCOPE_MISMATCH, f"signed in scope {claim.scope!r}, required {scope!r}")
    if now is not None and not fresh(proof.signed_at, now, policy.max_age_seconds(declared.lane)):
        return GateStatus(
            att.gate, State.STALE, "signing certificate expired the lane's max age, or is from the future"
        )
    who = proof.identity
    return GateStatus(
        att.gate, State.VALID, f"signed by owner {who.repository_owner_id} via {who.job_workflow_ref} in {scope!r}"
    )


def _judge_remote(
    record: RemoteRecord, commit: Commit, policy: Policy, *, remote: RemoteCheck | None, now: float | None
) -> GateStatus:
    if remote is None:
        return GateStatus(record.gate, State.UNPROVEN, "remote record, and no signed evidence to check it against")
    try:
        signed_at = remote.check(record, commit)
    except RemoteRefused as exc:
        return GateStatus(record.gate, State.UNPROVEN, str(exc))
    if now is not None and not fresh(signed_at, now, policy.max_age_seconds(policy.gates[record.gate].lane)):
        return GateStatus(record.gate, State.STALE, "remote result expired, or is from the future")
    return GateStatus(record.gate, State.VALID, "signed remote worker result (same tree)")


def _judge_proof_v3(
    proof: CiProof,
    surface: SurfacePolicy | None,
    commit: Commit,
    policy: Policy,
    *,
    now: float | None,
    domain_digests: Mapping[str, str],
    scope: str,
    signed: SignedCheck | None,
) -> tuple[State, str]:
    if surface is None:
        return State.UNDECLARED, f"surface {proof.surface!r} is not declared in policy"
    if proof.cmd != surface.canonical_cmd:
        return State.LANE_MISMATCH, f"cmd {proof.cmd!r} does not match surface cmd {surface.canonical_cmd!r}"
    auth_state, auth_detail, effective_at = _judge_proof_v3_auth(proof, commit, policy, scope=scope, signed=signed)
    if auth_state is not State.VALID:
        return auth_state, auth_detail
    if scope and not proof.scope:
        return State.UNSCOPED, f"Ci-Proof has no scope, policy requires {scope!r}"
    if scope and proof.scope != scope:
        return State.SCOPE_MISMATCH, f"proved in scope {proof.scope!r}, policy requires {scope!r}"
    same_domains = bool(domain_digests) and all(
        proof.domains.get(dom) == domain_digests.get(dom) for dom in surface.proves_domains
    )
    if proof.tree != commit.tree and not same_domains:
        return State.WRONG_TREE, f"proves tree {proof.tree[:12]}, commit has {commit.tree[:12]}"
    if proof.parents != commit.parents and not same_domains:
        return State.WRONG_PARENTS, "proved on other parents (rebased or cherry-picked)"
    if domain_digests and proof.tree == commit.tree and not same_domains:
        return State.BAD_STAMP, "Ci-Proof domain digests do not match commit tree"
    if now is not None and not fresh(effective_at, now, policy.surface_max_age_seconds(proof.surface)):
        return State.STALE, "expired, or timestamped in the future"
    return State.VALID, auth_detail


def _judge_proof_v3_auth(
    proof: CiProof,
    commit: Commit,
    policy: Policy,
    *,
    scope: str,
    signed: SignedCheck | None,
) -> tuple[State, str, float]:
    auth = proof.auth
    if isinstance(auth, StampAuth):
        if not proof.intact:
            return State.BAD_STAMP, "Ci-Proof stamp does not match the record", 0.0
        if signed is not None:
            return State.UNSIGNED, "stamp Ci-Proof carries no OIDC signature", 0.0
        return State.VALID, f"Ci-Proof {proof.surface} (stamp) on {proof.host or 'unknown host'}", float(proof.at)
    if isinstance(auth, Ed25519Auth):
        if signed is not None:
            return State.UNSIGNED, "ed25519 Ci-Proof is not an OIDC signed bundle", 0.0
        keys = policy.remote.worker_keys if policy.remote is not None else ()
        if not verify_ed25519(proof, keys):
            return State.BAD_SIGNATURE, "Ci-Proof Ed25519 signature did not verify against base worker-keys", 0.0
        return State.VALID, f"Ci-Proof {proof.surface} (ed25519:{auth.kid})", float(proof.at)
    return _judge_proof_v3_oidc(proof, auth, commit, scope=scope, signed=signed)


def _judge_proof_v3_oidc(
    proof: CiProof,
    auth: OidcAuth,
    commit: Commit,
    *,
    scope: str,
    signed: SignedCheck | None,
) -> tuple[State, str, float]:
    if signed is None:
        return State.UNSIGNED, "OIDC Ci-Proof requires --require-signed / SignedCheck to verify bundle", 0.0
    bundle = signed.bundles.bundle(auth.bundle)
    if bundle is None:
        return State.UNSIGNED, f"OIDC bundle {auth.bundle[:12]} is not in the ledger", 0.0
    if bundle_digest(bundle) != auth.bundle:
        return State.BAD_SIGNATURE, "ledger bundle does not hash to Ci-Proof auth.bundle", 0.0
    try:
        opened = open_proof_bundle(signed.trust, bundle)
    except BadSignature as exc:
        return State.BAD_SIGNATURE, str(exc), 0.0
    refusal = signed.owners.refusal(opened.identity, opened.claim.scope)
    if refusal:
        return State.SCOPE_NOT_OWNED, refusal, 0.0
    if (
        opened.claim.tree != commit.tree
        or opened.claim.surface != proof.surface
        or opened.claim.cmd != proof.cmd
        or dict(opened.claim.domains) != dict(proof.domains)
    ):
        return State.SUBJECT_MISMATCH, "signed OIDC proof/v3 statement does not match commit or trailer", 0.0
    if scope and opened.claim.scope != scope:
        return State.SCOPE_MISMATCH, f"signed in scope {opened.claim.scope!r}, required {scope!r}", 0.0
    who = opened.identity
    return (
        State.VALID,
        f"Ci-Proof {proof.surface} signed by owner {who.repository_owner_id} via {who.job_workflow_ref}",
        opened.signed_at,
    )


def _apply_proofs_v3(
    proofs: tuple[CiProof, ...],
    commit: Commit,
    policy: Policy,
    *,
    seen: set[str],
    statuses: list[GateStatus],
    now: float | None,
    domain_digests: Mapping[str, str],
    scope: str,
    signed: SignedCheck | None,
) -> None:
    seen_surfaces: set[str] = set()
    for proof in proofs:
        if proof.surface in seen_surfaces:
            statuses.append(GateStatus(f"surface:{proof.surface}", State.DUPLICATE, "Ci-Proof surface repeated"))
            continue
        seen_surfaces.add(proof.surface)
        surface = policy.surfaces.get(proof.surface)
        state, detail = _judge_proof_v3(
            proof,
            surface,
            commit,
            policy,
            now=now,
            domain_digests=domain_digests,
            scope=scope,
            signed=signed,
        )
        mapped_gates = policy.surface_gates(proof.surface)
        if not mapped_gates:
            if state is not State.VALID:
                statuses.append(GateStatus(f"surface:{proof.surface}", state, detail))
            continue
        for gate in mapped_gates:
            if gate not in seen or state is not State.VALID:
                seen.add(gate)
                statuses.append(GateStatus(gate, state, detail))


def verify(
    commit: Commit,
    policy: Policy,
    *,
    now: float | None = None,
    check_age: bool = True,
    keys: Mapping[str, str] | None = None,
    scope: str = "",
    signed: SignedCheck | None = None,
    remote: RemoteCheck | None = None,
    domain_digests: Mapping[str, str] | None = None,
) -> Verdict:
    """Judge ``commit``'s trailers (dual-reading legacy ``Ci-Attestation:`` and ``Ci-Proof:`` v3).

    ``scope`` (when set) is the scope every proof must carry.
    ``signed`` requires every proof to be a verified signed v3 record for ``scope``.
    ``keys`` maps lane -> input key *computed at this commit*;
    an attestation whose key matches is valid even on another tree (rule 4/5 relaxation).
    ``remote`` checks the signed evidence behind ``Ci-Remote-Attestation`` records; without it, or under a
    scope, such a record proves nothing."""
    if signed is not None and not scope:
        raise ValueError("signed verification needs a scope")
    current = (time.time() if now is None else now) if check_age else None
    lane_keys: Mapping[str, str] = keys or {}
    trailers = Trailers.parse(commit.message)
    proof_trailers = ProofTrailers.parse(commit.message)
    seen: set[str] = set()
    statuses: list[GateStatus] = []
    for att in trailers.attestations:
        declared = policy.gates.get(att.gate)
        if declared is None:
            statuses.append(GateStatus(att.gate, State.UNDECLARED, "not a gate in the policy"))
        elif att.gate in seen:
            statuses.append(GateStatus(att.gate, State.DUPLICATE, "attested more than once"))
        else:
            seen.add(att.gate)
            statuses.append(
                _judge(att, declared, commit, policy, now=current, keys=lane_keys, scope=scope, signed=signed)
            )
    _apply_proofs_v3(
        proof_trailers.proofs,
        commit,
        policy,
        seen=seen,
        statuses=statuses,
        now=current,
        domain_digests=domain_digests or {},
        scope=scope,
        signed=signed,
    )
    remote_seen: set[str] = set()
    for record in records(commit.message):
        repeated = record.gate in remote_seen
        remote_seen.add(record.gate)
        if record.gate not in policy.gates:
            statuses.append(GateStatus(record.gate, State.UNDECLARED, "remote record for no gate in the policy"))
        elif repeated:
            statuses.append(GateStatus(record.gate, State.DUPLICATE, "remote record repeated"))
        elif record.gate not in seen:
            seen.add(record.gate)
            statuses.append(_judge_remote(record, commit, policy, remote=None if scope else remote, now=current))
    statuses.extend(GateStatus(g, State.MISSING, "not attested: CI runs it") for g in policy.gates if g not in seen)
    malformed = (*trailers.malformed, *proof_trailers.malformed, *unreadable(commit.message))
    return Verdict(commit.sha, tuple(statuses), malformed)


class DecisionKind(Enum):
    ATTESTED = "attested"
    NOT_ATTESTED = "not-attested"
    UNTRUSTED = "untrusted"
    UNREADABLE = "unreadable"


@dataclass(frozen=True)
class JobDecision:
    job: str
    skip: bool
    detail: str
    kind: DecisionKind = DecisionKind.NOT_ATTESTED

    @property
    def reason(self) -> str:
        return self.detail

    @property
    def output_name(self) -> str:
        """``ci.yml:fast`` -> ``skip_fast`` (a ``GITHUB_OUTPUT`` key)."""
        return "skip_" + self.job.split(":", 1)[1]


@dataclass(frozen=True)
class Plan:
    """What CI should do for one head."""

    verdict: Verdict
    jobs: tuple[JobDecision, ...]

    @property
    def skipped(self) -> tuple[str, ...]:
        return tuple(j.job for j in self.jobs if j.skip)

    @property
    def run(self) -> tuple[str, ...]:
        return tuple(j.job for j in self.jobs if not j.skip)

    def skips(self, job: str) -> bool:
        return job in self.skipped

    def outputs(self) -> dict[str, str]:
        return {j.output_name: "true" if j.skip else "false" for j in self.jobs}


def decide(policy: Policy, verdict: Verdict, *, trusted: bool = True, untrusted_reason: str = "") -> Plan:
    unreadable_records = False
    if trusted and verdict.malformed:
        # the record may have named any gate, so no proof on this commit can be taken at its word
        trusted = False
        unreadable_records = True
        untrusted_reason = f"unreadable record on the commit (amend its message): {'; '.join(verdict.malformed)}"
    decisions: list[JobDecision] = []
    for job, gates in policy.jobs.items():
        if not trusted:
            kind = DecisionKind.UNREADABLE if unreadable_records else DecisionKind.UNTRUSTED
            decisions.append(JobDecision(job, False, untrusted_reason or "head is not trusted", kind))
            continue
        lacking = [g for g in gates if verdict.state(g) is not State.VALID]
        if lacking:
            states = ", ".join(f"{g}={verdict.state(g)}" for g in lacking)
            decisions.append(JobDecision(job, False, f"not attested: {states}", DecisionKind.NOT_ATTESTED))
        else:
            decisions.append(JobDecision(job, True, f"all {len(gates)} gate(s) attested", DecisionKind.ATTESTED))
    return Plan(verdict, tuple(decisions))
