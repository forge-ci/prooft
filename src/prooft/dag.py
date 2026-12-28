"""Git-DAG ("blockchain") compositional proof walker (WP1.3 of ``forge-ci/soldr#5579``).

Walks commit ancestry from ``head_sha`` back to ``merge_base(base_sha, head_sha)``
via bounded BFS (``max_depth=32``, ``max_nodes=64``) and composes valid per-domain
proofs across:

* compact ``Ci-Proof:`` v3 trailers (``stamp``, ``ed25519``, ``oidc``),
* legacy ``Ci-Attestation:`` (v1/v2/v3) trailers (100% dual-read),
* hosted OIDC Sigstore bundles (e.g., external-PR ``workflow_run`` receipts), and
* verified protected-branch base anchors (OIDC bundle, decisive green CI run, or
  optimistic local remote ref in offline ``LOCAL_WRITER`` planning only).

All security checks fail closed on T1-T9 threat vectors: malformed/tampered
trailers, changed ``include_str!`` / Rust inputs, trust-surface edits, evil
2-parent merges, unverified/red ``main`` base anchors, stale/cross-repo replays,
and deep/diamond history DoS.
"""

# pyright: strict

from __future__ import annotations

import calendar
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
import json
from pathlib import Path
import re
import time
from types import MappingProxyType
from typing import Protocol, TypedDict, cast, final
import urllib.parse
import urllib.request

from prooft.attestation import Attestation
from prooft.domains import (
    compute_all_domain_digests,
    is_owner_fixed_surface,
    matches_domain_path,
    scan_rust_embedded_paths,
)
from prooft.git import Commit, Git
from prooft.ledger import Ledger
from prooft.policy import DEFAULT_MAX_AGE_HOURS, DomainPolicy, DomainPreset, Policy
from prooft.proof_v3 import (
    CiProof,
    Ed25519Auth,
    OidcAuth,
    StampAuth,
    read_commit_records,
    verify_ed25519,
)
from prooft.signing import BadSignature, SignedCheck, bundle_digest, open_proof_bundle
from prooft.verify import fresh

DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_NODES = 64

_ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
Fetch = Callable[[str], object]


class TrustMode(Enum):
    """Caller trust boundary governing which proof auth kinds and base anchors are accepted."""

    LOCAL_WRITER = "local-writer"
    HOSTED_WRITER = "hosted-writer"
    EXTERNAL_FORK = "external-fork"
    RELEASE = "release"


class BaseAnchorKind(Enum):
    """How the protected base commit at ``merge_base(base_sha, head_sha)`` was verified."""

    NONE = "none"
    OIDC_BUNDLE = "oidc-bundle"
    DECISIVE_CI_RUN = "decisive-ci-run"
    OPTIMISTIC_REMOTE_REF = "optimistic-remote-ref"


class ProofSourceKind(Enum):
    """Evidence type that proved a domain during the DAG walk."""

    CI_PROOF_V3 = "ci-proof-v3"
    LEGACY_ATTESTATION = "legacy-attestation"
    HOSTED_OIDC_BUNDLE = "hosted-oidc-bundle"
    BASE_ANCHOR = "base-anchor"


class DomainStatus(Enum):
    """Resolution outcome for one declared policy domain."""

    PROVEN = "proven"
    UNPROVEN = "unproven"
    FAILED_CLOSED = "failed-closed"


class DagFailureCode(Enum):
    """Fail-closed reason aborting or capping proof resolution."""

    NONE = "none"
    RELEASE_IGNORES_ATTESTATIONS = "release-ignores-attestations"
    TRUST_SURFACE_CHANGED = "trust-surface-changed"
    MALFORMED_TRAILER = "malformed-trailer"
    TAMPERED_PROOF = "tampered-proof"
    UNTRUSTED_AUTH = "untrusted-auth"
    EVIL_MERGE = "evil-merge"
    DEPTH_EXCEEDED = "depth-exceeded"
    NODE_BUDGET_EXCEEDED = "node-budget-exceeded"
    UNVERIFIED_BASE_ANCHOR = "unverified-base-anchor"
    NO_MERGE_BASE = "no-merge-base"


_TRUST_MODE_BY_WIRE: dict[str, TrustMode] = {
    "local-writer": TrustMode.LOCAL_WRITER,
    "hosted-writer": TrustMode.HOSTED_WRITER,
    "external-fork": TrustMode.EXTERNAL_FORK,
    "release": TrustMode.RELEASE,
}
_ENUM_WIRE_FAILURE: dict[DagFailureCode, str] = {m: m.value for m in DagFailureCode}  # stringly: edge
_ENUM_WIRE_DOMAIN_STATUS: dict[DomainStatus, str] = {m: m.value for m in DomainStatus}  # stringly: edge
_ENUM_WIRE_SOURCE: dict[ProofSourceKind, str] = {m: m.value for m in ProofSourceKind}  # stringly: edge
_ENUM_WIRE_ANCHOR: dict[BaseAnchorKind, str] = {m: m.value for m in BaseAnchorKind}  # stringly: edge


def parse_trust_mode(raw: str) -> TrustMode:  # stringly: edge
    """Parse CLI/config trust mode string into ``TrustMode``."""
    mode = _TRUST_MODE_BY_WIRE.get(raw)
    if mode is None:
        raise ValueError(f"unknown trust mode {raw!r}: expected {', '.join(_TRUST_MODE_BY_WIRE)}")
    return mode


@dataclass(frozen=True)
class BaseAnchor:
    """Verified anchor at ``merge_base(base_sha, head_sha)`` (solves squash-merge amnesia #5557)."""

    kind: BaseAnchorKind
    commit_sha: str
    proven_domains: frozenset[str]
    detail: str
    verified_at: float


class BaseAnchorVerifier(Protocol):
    def verify_base(
        self,
        base_sha: str,
        commit: Commit,
        policy: Policy,
        *,
        now: float,
    ) -> BaseAnchor | None:
        """Verify that ``commit`` (at ``merge_base``) is a trusted green base anchor, or None."""
        ...


@dataclass(frozen=True)
class HostedProofMatch:
    """Cryptographically verified hosted OIDC proof for one PR commit."""

    surface: str
    domains: Mapping[str, str]
    signed_at: float
    detail: str


class HostedProofProvider(Protocol):
    def lookup_commit(
        self,
        commit: Commit,
        policy: Policy,
        *,
        now: float,
    ) -> tuple[HostedProofMatch, ...]:
        """Return verified hosted proofs for ``commit`` (never trusting unverified fork artifacts)."""
        ...


class RepoLike(Protocol):
    @property
    def git(self) -> Git: ...

    def commit(self, rev: str = "HEAD") -> Commit: ...


@dataclass(frozen=True)
class TrustContext:
    """All trust, signing, base-anchor, and traversal bounds for ``resolve_proofs``."""

    mode: TrustMode = TrustMode.HOSTED_WRITER
    scope: str = ""
    now: float | None = None
    check_age: bool = True
    signed_check: SignedCheck | None = None
    hosted_proofs: HostedProofProvider | None = None
    base_verifier: BaseAnchorVerifier | None = None
    extra_trust_surfaces: tuple[str, ...] = ()
    max_depth: int = DEFAULT_MAX_DEPTH
    max_nodes: int = DEFAULT_MAX_NODES


@dataclass(frozen=True)
class DomainResolution:
    """Resolution result for a single policy domain at ``head_sha``."""

    domain: str
    status: DomainStatus
    digest: str
    source: ProofSourceKind | None = None
    proved_at_commit: str = ""
    detail: str = ""

    @property
    def proven(self) -> bool:
        return self.status is DomainStatus.PROVEN


class BaseAnchorJson(TypedDict):
    kind: str
    commit_sha: str
    proven_domains: list[str]
    detail: str


class DomainResolutionJson(TypedDict):
    status: str
    digest: str
    source: str | None
    proved_at_commit: str
    detail: str


class DagResolutionJson(TypedDict):
    base_sha: str
    merge_base_sha: str
    head_sha: str
    ok: bool
    failure: str
    failure_detail: str
    nodes_visited: int
    max_depth_reached: int
    base_anchor: BaseAnchorJson | None
    domains: dict[str, DomainResolutionJson]


@dataclass(frozen=True)
class _WorkflowRunRecord:
    run_id: str
    path: object
    event: str
    head_sha: object
    status: object
    conclusion: object
    head_repository: object
    timestamp: float | None

    @classmethod
    def from_raw(cls, item: object) -> _WorkflowRunRecord | None:
        if not isinstance(item, Mapping):
            return None
        raw = cast(Mapping[object, object], item)
        head_repo = raw.get("head_repository")
        repo_name = (
            cast(Mapping[object, object], head_repo).get("full_name") if isinstance(head_repo, Mapping) else None
        )
        ts = _epoch(raw.get("updated_at")) or _epoch(raw.get("created_at"))
        return cls(
            run_id=str(raw.get("id", "")),
            path=raw.get("path"),
            event=str(raw.get("event", "")),
            head_sha=raw.get("head_sha"),
            status=raw.get("status"),
            conclusion=raw.get("conclusion"),
            head_repository=repo_name,
            timestamp=ts,
        )


@dataclass(frozen=True)
class DagResolution:
    """Full result of ``resolve_proofs`` over ``merge_base(base_sha, head_sha)..head_sha``."""

    base_sha: str
    merge_base_sha: str
    head_sha: str
    domains: Mapping[str, DomainResolution]
    failure: DagFailureCode = DagFailureCode.NONE
    failure_detail: str = ""
    nodes_visited: int = 0
    max_depth_reached: int = 0
    base_anchor: BaseAnchor | None = None

    @property
    def failed_closed(self) -> bool:
        return self.failure is not DagFailureCode.NONE

    @property
    def proven_domains(self) -> frozenset[str]:
        return frozenset(name for name, res in self.domains.items() if res.proven)

    @property
    def unproven_domains(self) -> frozenset[str]:
        return frozenset(name for name, res in self.domains.items() if not res.proven)

    def is_domain_proven(self, domain: str) -> bool:
        res = self.domains.get(domain)
        return res is not None and res.proven

    @property
    def ok(self) -> bool:
        return not self.failed_closed and bool(self.domains) and all(res.proven for res in self.domains.values())

    def to_dict(self) -> DagResolutionJson:  # stringly: edge
        return DagResolutionJson(
            base_sha=self.base_sha,
            merge_base_sha=self.merge_base_sha,
            head_sha=self.head_sha,
            ok=self.ok,
            failure=_ENUM_WIRE_FAILURE[self.failure],
            failure_detail=self.failure_detail,
            nodes_visited=self.nodes_visited,
            max_depth_reached=self.max_depth_reached,
            base_anchor=(
                BaseAnchorJson(
                    kind=_ENUM_WIRE_ANCHOR[self.base_anchor.kind],
                    commit_sha=self.base_anchor.commit_sha,
                    proven_domains=sorted(self.base_anchor.proven_domains),
                    detail=self.base_anchor.detail,
                )
                if self.base_anchor is not None
                else None
            ),
            domains={
                name: DomainResolutionJson(
                    status=_ENUM_WIRE_DOMAIN_STATUS[res.status],
                    digest=res.digest,
                    source=_ENUM_WIRE_SOURCE[res.source] if res.source is not None else None,
                    proved_at_commit=res.proved_at_commit,
                    detail=res.detail,
                )
                for name, res in sorted(self.domains.items())
            },
        )


# ── concrete base anchor & hosted OIDC verifiers ─────────────────────────


def _epoch(stamp: object) -> float | None:
    if not isinstance(stamp, str) or not _ISO.match(stamp):
        return None
    return float(calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")))


def _github_fetch(token: str) -> Fetch:
    def fetch(url: str) -> object:
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)

    return fetch


@dataclass(frozen=True)
class OidcBaseAnchorVerifier:
    """Verify a protected base commit via its OIDC Sigstore ``proof/v3`` bundle."""

    signed_check: SignedCheck
    scope: str
    bundle_dir: Path | None = None
    bundles_by_sha: Mapping[str, bytes] = field(default_factory=dict[str, bytes])
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS
    check_age: bool = True

    def _load_bundle(self, commit: Commit) -> bytes | None:
        if commit.sha in self.bundles_by_sha:
            return self.bundles_by_sha[commit.sha]
        if self.bundle_dir is None:
            return None
        for name in (f"prooft-signed-{commit.sha}.sigstore.json", f"prooft-signed-pr-{commit.tree}.sigstore.json"):
            path = self.bundle_dir / name
            if path.is_file():
                return path.read_bytes()
        return None

    def verify_base(self, base_sha: str, commit: Commit, policy: Policy, *, now: float) -> BaseAnchor | None:
        raw = self._load_bundle(commit)
        if raw is None:
            return None
        try:
            signed = open_proof_bundle(self.signed_check.trust, raw)
        except BadSignature:
            return None
        claim = signed.claim
        if self.signed_check.owners.refusal(signed.identity, claim.scope):
            return None
        if claim.scope != self.scope or claim.tree != commit.tree:
            return None
        if claim.head and claim.head != commit.sha:
            return None
        if self.check_age and not fresh(signed.signed_at, now, self.max_age_hours * 3600):
            return None
        proven = frozenset(d for d in claim.domains if d in policy.domains)
        if not proven:
            return None
        return BaseAnchor(
            kind=BaseAnchorKind.OIDC_BUNDLE,
            commit_sha=commit.sha,
            proven_domains=proven,
            detail=f"verified OIDC bundle for {base_sha[:12]} ({claim.surface})",
            verified_at=signed.signed_at,
        )


@dataclass(frozen=True)
class DecisiveRunBaseAnchorVerifier:
    """Verify a protected base commit via a decisive green ``push`` / ``merge_group`` CI run (T5)."""

    repository: str
    workflow: str = ".github/workflows/ci.yml"
    events: tuple[str, ...] = ("push", "merge_group")
    token: str = ""
    fetch: Fetch | None = None
    max_age_hours: float = 168.0
    check_age: bool = True

    def verify_base(self, base_sha: str, commit: Commit, policy: Policy, *, now: float) -> BaseAnchor | None:
        fetcher = self.fetch or _github_fetch(self.token)
        query = urllib.parse.urlencode({"head_sha": commit.sha, "per_page": 20})
        url = f"https://api.github.com/repos/{self.repository}/actions/runs?{query}"
        try:
            payload = fetcher(url)
        except (OSError, ValueError):
            return None
        if not isinstance(payload, Mapping):
            return None
        runs = cast(Mapping[object, object], payload).get("workflow_runs")
        if not isinstance(runs, list):
            return None
        best = self._newest_green_run(cast(list[object], runs), commit.sha, now)
        if best is None:
            return None
        run_id, finished_at, event = best
        return BaseAnchor(
            kind=BaseAnchorKind.DECISIVE_CI_RUN,
            commit_sha=commit.sha,
            proven_domains=frozenset(policy.domains),
            detail=f"decisive green {event} run {run_id} on {base_sha[:12]}",
            verified_at=finished_at,
        )

    def _newest_green_run(self, runs: list[object], sha: str, now: float) -> tuple[str, float, str] | None:
        best: tuple[str, float, str] | None = None
        for item in runs:
            run = _WorkflowRunRecord.from_raw(item)
            if run is None or not self._is_matching_green_run(run, sha):
                continue
            if run.timestamp is None:
                continue
            if self.check_age and not fresh(run.timestamp, now, self.max_age_hours * 3600):
                continue
            if best is None or run.timestamp > best[1]:
                best = (run.run_id, run.timestamp, run.event)
        return best

    def _is_matching_green_run(self, run: _WorkflowRunRecord, sha: str) -> bool:
        return (
            run.path == self.workflow
            and run.event in self.events
            and run.head_sha == sha
            and run.status == "completed"
            and run.conclusion == "success"
            and run.head_repository == self.repository
        )


@dataclass(frozen=True)
class CompositeBaseAnchorVerifier:
    """Try multiple base-anchor verifiers in order (e.g., OIDC bundle first, then decisive CI run)."""

    verifiers: tuple[BaseAnchorVerifier, ...]

    def verify_base(self, base_sha: str, commit: Commit, policy: Policy, *, now: float) -> BaseAnchor | None:
        for verifier in self.verifiers:
            anchor = verifier.verify_base(base_sha, commit, policy, now=now)
            if anchor is not None:
                return anchor
        return None


@dataclass(frozen=True)
class OptimisticLocalBaseAnchor:
    """Offline local ``./push`` base anchor for ancestors of fetched ``origin/main``.

    Strictly ignored in ``HOSTED_WRITER`` and ``EXTERNAL_FORK`` modes (T5).
    """

    remote_ref: str = "origin/main"

    def verify_base(self, base_sha: str, commit: Commit, policy: Policy, *, now: float) -> BaseAnchor | None:
        return BaseAnchor(
            kind=BaseAnchorKind.OPTIMISTIC_REMOTE_REF,
            commit_sha=commit.sha,
            proven_domains=frozenset(policy.domains),
            detail=f"optimistic local base anchor {self.remote_ref} ({base_sha[:12]})",
            verified_at=now,
        )


@dataclass(frozen=True)
class HostedOidcProofProvider:
    """Verify hosted OIDC ``proof/v3`` bundles keyed by commit SHA or tree OID (T4)."""

    signed_check: SignedCheck
    scope: str
    bundle_dir: Path | None = None
    bundles_by_tree: Mapping[str, bytes] = field(default_factory=dict[str, bytes])
    bundles_by_sha: Mapping[str, bytes] = field(default_factory=dict[str, bytes])

    def _candidate_bundles(self, commit: Commit) -> list[bytes]:
        found: list[bytes] = []
        if commit.sha in self.bundles_by_sha:
            found.append(self.bundles_by_sha[commit.sha])
        if commit.tree in self.bundles_by_tree:
            found.append(self.bundles_by_tree[commit.tree])
        if self.bundle_dir is not None:
            for name in (f"prooft-signed-{commit.sha}.sigstore.json", f"prooft-signed-pr-{commit.tree}.sigstore.json"):
                path = self.bundle_dir / name
                if path.is_file():
                    found.append(path.read_bytes())
        return found

    def lookup_commit(self, commit: Commit, policy: Policy, *, now: float) -> tuple[HostedProofMatch, ...]:
        matches: list[HostedProofMatch] = []
        for raw in self._candidate_bundles(commit):
            match = self._verify_one(raw, commit, policy, now)
            if match is not None:
                matches.append(match)
        return tuple(matches)

    def _verify_one(self, raw: bytes, commit: Commit, policy: Policy, now: float) -> HostedProofMatch | None:
        try:
            signed = open_proof_bundle(self.signed_check.trust, raw)
        except BadSignature:
            return None
        claim = signed.claim
        if self.signed_check.owners.refusal(signed.identity, claim.scope):
            return None
        if claim.scope != self.scope or claim.tree != commit.tree:
            return None
        if claim.head and claim.head != commit.sha:
            return None
        surface = policy.surfaces.get(claim.surface)
        if surface is None or claim.cmd != surface.canonical_cmd:
            return None
        if not fresh(signed.signed_at, now, policy.surface_max_age_seconds(claim.surface)):
            return None
        who = signed.identity
        return HostedProofMatch(
            surface=claim.surface,
            domains=claim.domains,
            signed_at=signed.signed_at,
            detail=f"hosted OIDC proof ({claim.surface}) via {who.job_workflow_ref}",
        )


# ── core DAG compositional walker ────────────────────────────────────────


def resolve_proofs(
    repo: RepoLike,
    base_sha: str,
    head_sha: str,
    policy: Policy,
    *,
    ledger: Ledger | None = None,
    trust_ctx: TrustContext | None = None,
) -> DagResolution:
    """Walk ``HEAD -> ... -> merge_base(base_sha, HEAD)`` and compose verified domain proofs."""
    ctx = trust_ctx or TrustContext()
    return _DagWalker(repo=repo, base_rev=base_sha, head_rev=head_sha, policy=policy, ledger=ledger, ctx=ctx).run()


@final
class _DagWalker:
    def __init__(
        self,
        *,
        repo: RepoLike,
        base_rev: str,
        head_rev: str,
        policy: Policy,
        ledger: Ledger | None,
        ctx: TrustContext,
    ) -> None:
        self.repo = repo
        self.git = repo.git
        self.policy = policy
        self.ledger = ledger
        self.ctx = ctx
        self.now = time.time() if ctx.now is None else ctx.now
        self.base_commit = repo.commit(base_rev)
        self.head_commit = repo.commit(head_rev)
        self._files_cache: dict[str, dict[str, str]] = {}
        self._embedded_cache: dict[str, frozenset[str]] = {}
        self._digests_cache: dict[str, dict[str, str]] = {}
        self._diff_cache: dict[tuple[str, str], tuple[str, ...]] = {}
        self._resolved: dict[str, DomainResolution] = {}
        self._untrusted_notes: dict[str, str] = {}
        self._base_anchor: BaseAnchor | None = None
        self._nodes_visited = 0
        self._max_depth_reached = 0
        self._hit_depth_limit = False

    def run(self) -> DagResolution:
        head_digests = self._digests(self.head_commit.sha)
        if self.ctx.mode is TrustMode.RELEASE:
            return self._abort("", head_digests, DagFailureCode.RELEASE_IGNORES_ATTESTATIONS, "REL-007 release run")
        merge_base = self.git.merge_base(self.base_commit.sha, self.head_commit.sha)
        if merge_base is None:
            return self._abort("", head_digests, DagFailureCode.NO_MERGE_BASE, "no common ancestor with base")
        touched_trust = self._touched_trust_surfaces(merge_base, self.head_commit.sha)
        if touched_trust:
            detail = f"diff touches trust surface(s): {', '.join(touched_trust)}"
            return self._abort(merge_base, head_digests, DagFailureCode.TRUST_SURFACE_CHANGED, detail)
        return self._walk(merge_base, head_digests)

    def _walk(self, merge_base: str, head_digests: Mapping[str, str]) -> DagResolution:
        queue: deque[tuple[str, int]] = deque([(self.head_commit.sha, 0)])
        visited: set[str] = set()
        hit_node_limit = False
        while queue and not self._all_domains_proven():
            sha, depth = queue.popleft()
            if sha in visited:
                continue
            if len(visited) >= self.ctx.max_nodes:
                hit_node_limit = True
                break
            visited.add(sha)
            self._nodes_visited = len(visited)
            self._max_depth_reached = max(self._max_depth_reached, depth)
            failure = self._visit_node(
                sha,
                depth=depth,
                merge_base=merge_base,
                head_digests=head_digests,
                queue=queue,
                visited=visited,
            )
            if failure is not None:
                return self._abort(merge_base, head_digests, failure[0], failure[1])
        return self._finish(
            merge_base, head_digests, hit_depth_limit=self._hit_depth_limit, hit_node_limit=hit_node_limit
        )

    def _visit_node(
        self,
        sha: str,
        *,
        depth: int,
        merge_base: str,
        head_digests: Mapping[str, str],
        queue: deque[tuple[str, int]],
        visited: set[str],
    ) -> tuple[DagFailureCode, str] | None:
        commit = self.repo.commit(sha)
        if sha == merge_base:
            self._apply_base_anchor(commit, head_digests)
            return None
        if self.git.is_ancestor(sha, self.base_commit.sha):
            return None
        failure = self._process_pr_commit(commit, head_digests)
        if failure is not None or self._all_domains_proven():
            return failure
        merge_failure = self._check_merge_purity(commit)
        if merge_failure is not None:
            return merge_failure
        if depth >= self.ctx.max_depth:
            if commit.parents:
                self._hit_depth_limit = True
            return None
        for parent in commit.parents:
            if parent not in visited:
                queue.append((parent, depth + 1))
        return None

    def _finish(
        self,
        merge_base: str,
        head_digests: Mapping[str, str],
        *,
        hit_depth_limit: bool,
        hit_node_limit: bool,
    ) -> DagResolution:
        failure = DagFailureCode.NONE
        detail = ""
        if not self._all_domains_proven():
            if hit_node_limit:
                failure = DagFailureCode.NODE_BUDGET_EXCEEDED
                detail = f"DAG walk reached max_nodes={self.ctx.max_nodes}"
            elif hit_depth_limit:
                failure = DagFailureCode.DEPTH_EXCEEDED
                detail = f"DAG walk reached max_depth={self.ctx.max_depth}"
        return self._build_result(merge_base, head_digests, failure, detail)

    def _abort(
        self,
        merge_base: str,
        head_digests: Mapping[str, str],
        code: DagFailureCode,
        detail: str,
    ) -> DagResolution:
        domains = {
            name: DomainResolution(
                domain=name,
                status=DomainStatus.FAILED_CLOSED,
                digest=head_digests.get(name, ""),
                detail=detail,
            )
            for name in sorted(self.policy.domains)
        }
        return DagResolution(
            base_sha=self.base_commit.sha,
            merge_base_sha=merge_base,
            head_sha=self.head_commit.sha,
            domains=MappingProxyType(domains),
            failure=code,
            failure_detail=detail,
            nodes_visited=self._nodes_visited,
            max_depth_reached=self._max_depth_reached,
            base_anchor=self._base_anchor,
        )

    def _build_result(
        self,
        merge_base: str,
        head_digests: Mapping[str, str],
        failure: DagFailureCode,
        detail: str,
    ) -> DagResolution:
        domains: dict[str, DomainResolution] = {}
        for name in sorted(self.policy.domains):
            if name in self._resolved:
                domains[name] = self._resolved[name]
            else:
                note = self._untrusted_notes.get(name, detail or "no valid proof found in DAG")
                status = DomainStatus.FAILED_CLOSED if failure is not DagFailureCode.NONE else DomainStatus.UNPROVEN
                domains[name] = DomainResolution(
                    domain=name,
                    status=status,
                    digest=head_digests.get(name, ""),
                    detail=note,
                )
        return DagResolution(
            base_sha=self.base_commit.sha,
            merge_base_sha=merge_base,
            head_sha=self.head_commit.sha,
            domains=MappingProxyType(domains),
            failure=failure,
            failure_detail=detail,
            nodes_visited=self._nodes_visited,
            max_depth_reached=self._max_depth_reached,
            base_anchor=self._base_anchor,
        )

    def _all_domains_proven(self) -> bool:
        return bool(self.policy.domains) and all(d in self._resolved for d in self.policy.domains)

    # ── node evaluation ──────────────────────────────────────────────────

    def _process_pr_commit(
        self,
        commit: Commit,
        head_digests: Mapping[str, str],
    ) -> tuple[DagFailureCode, str] | None:
        records = read_commit_records(commit.message)
        if records.has_unreadable:
            return (DagFailureCode.MALFORMED_TRAILER, f"commit {commit.sha[:12]}: {'; '.join(records.malformed)}")
        for proof in records.proofs_v3:
            err = self._evaluate_v3_proof(commit, proof, head_digests)
            if err is not None:
                return err
        if records.legacy_attestations:
            err = self._evaluate_legacy_attestations(commit, records.legacy_attestations, head_digests)
            if err is not None:
                return err
        if self.ctx.hosted_proofs is not None:
            self._evaluate_hosted_proofs(commit, head_digests)
        return None

    def _evaluate_v3_proof(
        self,
        commit: Commit,
        proof: CiProof,
        head_digests: Mapping[str, str],
    ) -> tuple[DagFailureCode, str] | None:
        if proof.tree != commit.tree or proof.parents != commit.parents:
            return (DagFailureCode.TAMPERED_PROOF, f"Ci-Proof on {commit.sha[:12]} does not match commit tree/parents")
        if self.ctx.scope and proof.scope != self.ctx.scope:
            return (DagFailureCode.TAMPERED_PROOF, f"Ci-Proof scope {proof.scope!r} != required {self.ctx.scope!r}")
        auth_ts, auth_err = self._verify_v3_auth(commit, proof)
        if auth_err is not None:
            return auth_err
        if auth_ts is None:
            for dom in proof.domains:
                self._untrusted_notes.setdefault(
                    dom, f"stamp proof on {commit.sha[:12]} rejected in external-fork mode"
                )
            return None
        surface = self.policy.surfaces.get(proof.surface)
        if surface is None or proof.cmd != surface.canonical_cmd:
            return (DagFailureCode.TAMPERED_PROOF, f"undeclared surface/cmd {proof.surface!r} on {commit.sha[:12]}")
        if self.ctx.check_age and not fresh(auth_ts, self.now, self.policy.surface_max_age_seconds(proof.surface)):
            return None
        return self._credit_v3_domains(commit, proof, surface.proves_domains, head_digests)

    def _credit_v3_domains(
        self,
        commit: Commit,
        proof: CiProof,
        proves_domains: tuple[str, ...],
        head_digests: Mapping[str, str],
    ) -> tuple[DagFailureCode, str] | None:
        commit_digests = self._digests(commit.sha)
        for dom in proves_domains:
            claimed = proof.domains.get(dom)
            if claimed is None or dom not in self.policy.domains:
                continue
            if claimed != commit_digests.get(dom):
                return (DagFailureCode.TAMPERED_PROOF, f"Ci-Proof digest mismatch for {dom!r} on {commit.sha[:12]}")
            self._try_credit_domain(
                domain=dom,
                ancestor=commit,
                head_digests=head_digests,
                source=ProofSourceKind.CI_PROOF_V3,
                detail=f"Ci-Proof {proof.surface} on {commit.sha[:12]}",
            )
        return None

    def _verify_v3_auth(
        self,
        commit: Commit,
        proof: CiProof,
    ) -> tuple[float | None, tuple[DagFailureCode, str] | None]:
        auth = proof.auth
        if isinstance(auth, StampAuth):
            if not proof.intact:
                return None, (DagFailureCode.TAMPERED_PROOF, f"bad Ci-Proof stamp on {commit.sha[:12]}")
            if self.ctx.mode is TrustMode.EXTERNAL_FORK:
                return None, None
            return float(proof.at), None
        if isinstance(auth, Ed25519Auth):
            keys = self.policy.remote.worker_keys if self.policy.remote is not None else ()
            if not verify_ed25519(proof, keys):
                return None, (DagFailureCode.TAMPERED_PROOF, f"invalid Ed25519 Ci-Proof on {commit.sha[:12]}")
            return float(proof.at), None
        return self._verify_v3_oidc_auth(commit, proof, auth)

    def _verify_v3_oidc_auth(
        self,
        commit: Commit,
        proof: CiProof,
        auth: OidcAuth,
    ) -> tuple[float | None, tuple[DagFailureCode, str] | None]:
        signed_check = self.ctx.signed_check
        if signed_check is None:
            return None, (DagFailureCode.UNTRUSTED_AUTH, "OIDC Ci-Proof requires a configured SignedCheck")
        bundle = signed_check.bundles.bundle(auth.bundle)
        if bundle is None or bundle_digest(bundle) != auth.bundle:
            return None, (DagFailureCode.TAMPERED_PROOF, f"missing or mismatched OIDC bundle {auth.bundle[:12]}")
        try:
            opened = open_proof_bundle(signed_check.trust, bundle)
        except BadSignature as exc:
            return None, (DagFailureCode.TAMPERED_PROOF, f"bad OIDC signature: {exc}")
        refusal = signed_check.owners.refusal(opened.identity, opened.claim.scope)
        if refusal:
            return None, (DagFailureCode.TAMPERED_PROOF, refusal)
        if (
            opened.claim.tree != commit.tree
            or opened.claim.scope != proof.scope
            or opened.claim.surface != proof.surface
            or opened.claim.cmd != proof.cmd
            or dict(opened.claim.domains) != dict(proof.domains)
        ):
            return None, (DagFailureCode.TAMPERED_PROOF, "OIDC signed statement does not match Ci-Proof trailer")
        return opened.signed_at, None

    def _evaluate_legacy_attestations(
        self,
        commit: Commit,
        attestations: tuple[Attestation, ...],
        head_digests: Mapping[str, str],
    ) -> tuple[DagFailureCode, str] | None:
        valid_gates: set[str] = set()
        seen: set[str] = set()
        for att in attestations:
            if not att.intact:
                return (DagFailureCode.TAMPERED_PROOF, f"bad legacy Ci-Attestation stamp on {commit.sha[:12]}")
            if att.gate in seen:
                return (DagFailureCode.TAMPERED_PROOF, f"duplicate legacy gate {att.gate!r} on {commit.sha[:12]}")
            seen.add(att.gate)
            if self.ctx.mode is TrustMode.EXTERNAL_FORK and not att.sig:
                continue
            if self._legacy_att_matches_commit(commit, att):
                valid_gates.add(att.gate)
        for dom in self._domains_proven_by_gates(valid_gates):
            self._try_credit_domain(
                domain=dom,
                ancestor=commit,
                head_digests=head_digests,
                source=ProofSourceKind.LEGACY_ATTESTATION,
                detail=f"legacy Ci-Attestation on {commit.sha[:12]}",
            )
        return None

    def _legacy_att_matches_commit(self, commit: Commit, att: Attestation) -> bool:
        declared = self.policy.gates.get(att.gate)
        if declared is None or att.lane != declared.lane:
            return False
        if att.tree != commit.tree or att.parents != commit.parents:
            return False
        if self.ctx.scope and att.scope and att.scope != self.ctx.scope:
            return False
        return not (self.ctx.check_age and not fresh(att.at, self.now, self.policy.max_age_seconds(declared.lane)))

    def _domains_proven_by_gates(self, valid_gates: set[str]) -> list[str]:
        if not valid_gates:
            return []
        proven: list[str] = []
        for dom in sorted(self.policy.domains):
            needed = self._legacy_gates_for_domain(dom)
            if needed and needed.issubset(valid_gates):
                proven.append(dom)
        return proven

    def _legacy_gates_for_domain(self, domain: str) -> set[str]:
        matching_surfaces = [s for s in self.policy.surfaces.values() if s.proves_domains == (domain,)]
        for surf in matching_surfaces:
            gates = self.policy.surface_gates(surf.name)
            if gates:
                return set(gates)
        return {path for path, gate in self.policy.gates.items() if gate.ecosystem == domain}

    def _evaluate_hosted_proofs(self, commit: Commit, head_digests: Mapping[str, str]) -> None:
        assert self.ctx.hosted_proofs is not None
        matches = self.ctx.hosted_proofs.lookup_commit(commit, self.policy, now=self.now)
        if not matches:
            return
        commit_digests = self._digests(commit.sha)
        for match in matches:
            surface = self.policy.surfaces.get(match.surface)
            if surface is None:
                continue
            for dom in surface.proves_domains:
                if match.domains.get(dom) != commit_digests.get(dom):
                    continue
                self._try_credit_domain(
                    domain=dom,
                    ancestor=commit,
                    head_digests=head_digests,
                    source=ProofSourceKind.HOSTED_OIDC_BUNDLE,
                    detail=f"{match.detail} on {commit.sha[:12]}",
                )

    def _apply_base_anchor(self, commit: Commit, head_digests: Mapping[str, str]) -> None:
        verifier = self.ctx.base_verifier
        if verifier is None:
            return
        anchor = verifier.verify_base(self.base_commit.sha, commit, self.policy, now=self.now)
        if anchor is None:
            return
        if anchor.kind is BaseAnchorKind.OPTIMISTIC_REMOTE_REF and self.ctx.mode is not TrustMode.LOCAL_WRITER:
            return
        self._base_anchor = anchor
        for dom in sorted(anchor.proven_domains):
            if dom not in self.policy.domains:
                continue
            self._try_credit_domain(
                domain=dom,
                ancestor=commit,
                head_digests=head_digests,
                source=ProofSourceKind.BASE_ANCHOR,
                detail=anchor.detail,
            )

    # ── fail-closed transfer & merge purity ──────────────────────────────

    def _try_credit_domain(
        self,
        *,
        domain: str,
        ancestor: Commit,
        head_digests: Mapping[str, str],
        source: ProofSourceKind,
        detail: str,
    ) -> None:
        if domain in self._resolved:
            return
        spec = self.policy.domains.get(domain)
        if spec is None:
            return
        if not self._domain_transfer_allowed(ancestor.sha, domain, spec, head_digests):
            return
        self._resolved[domain] = DomainResolution(
            domain=domain,
            status=DomainStatus.PROVEN,
            digest=head_digests[domain],
            source=source,
            proved_at_commit=ancestor.sha,
            detail=detail,
        )

    def _domain_transfer_allowed(
        self,
        ancestor_sha: str,
        domain: str,
        spec: DomainPolicy,
        head_digests: Mapping[str, str],
    ) -> bool:
        if ancestor_sha == self.head_commit.sha:
            return True
        if self._digests(ancestor_sha).get(domain) != head_digests.get(domain):
            return False
        changed = self._diff_names(ancestor_sha, self.head_commit.sha)
        if any(is_owner_fixed_surface(p, self.ctx.extra_trust_surfaces) for p in changed):
            return False
        embedded = self._embedded_rust(ancestor_sha) | self._embedded_rust(self.head_commit.sha)
        return not any(matches_domain_path(p, spec, embedded_rust=embedded) for p in changed)

    def _check_merge_purity(self, commit: Commit) -> tuple[DagFailureCode, str] | None:
        if len(commit.parents) <= 1:
            return None
        if len(commit.parents) > 2:
            return (DagFailureCode.EVIL_MERGE, f"octopus merge {commit.sha[:12]} is not supported for proof transfer")
        p1, p2 = commit.parents
        mb = self.git.merge_base(p1, p2)
        if mb is None:
            return (DagFailureCode.EVIL_MERGE, f"merge {commit.sha[:12]} has unrelated parents")
        diff_p1_m = set(self._diff_names(p1, commit.sha))
        diff_mb_p2 = set(self._diff_names(mb, p2))
        diff_p2_m = set(self._diff_names(p2, commit.sha))
        diff_mb_p1 = set(self._diff_names(mb, p1))
        if not (diff_p1_m <= diff_mb_p2 and diff_p2_m <= diff_mb_p1):
            return (DagFailureCode.EVIL_MERGE, f"evil merge {commit.sha[:12]} introduces edits outside parent diffs")
        if self._merge_has_novel_blobs(commit.sha, p1, p2, diff_p1_m | diff_p2_m):
            return (
                DagFailureCode.EVIL_MERGE,
                f"impure merge {commit.sha[:12]} introduces bytes absent in both parents",
            )
        return None

    def _merge_has_novel_blobs(self, merge_sha: str, p1: str, p2: str, touched: set[str]) -> bool:
        if not touched:
            return False
        m_files = self._files(merge_sha)
        p1_files = self._files(p1)
        p2_files = self._files(p2)
        for path in touched:
            m_blob = m_files.get(path)
            if m_blob != p1_files.get(path) and m_blob != p2_files.get(path):
                return True
        return False

    # ── cached git & domain lookups ──────────────────────────────────────

    def _touched_trust_surfaces(self, a: str, b: str) -> tuple[str, ...]:
        changed = self._diff_names(a, b)
        return tuple(sorted(p for p in changed if is_owner_fixed_surface(p, self.ctx.extra_trust_surfaces)))

    def _diff_names(self, a: str, b: str) -> tuple[str, ...]:
        key = (a, b)
        if key not in self._diff_cache:
            self._diff_cache[key] = () if a == b else self.git.diff_names(a, b)
        return self._diff_cache[key]

    def _files(self, sha: str) -> dict[str, str]:
        if sha not in self._files_cache:
            self._files_cache[sha] = self.git.ls_tree(sha)
        return self._files_cache[sha]

    def _embedded_rust(self, sha: str) -> frozenset[str]:
        if sha not in self._embedded_cache:
            has_rust = any(d.include_mandatory is DomainPreset.RUST_WORKSPACE for d in self.policy.domains.values())
            self._embedded_cache[sha] = (
                scan_rust_embedded_paths(self.git, sha, files=self._files(sha)) if has_rust else frozenset()
            )
        return self._embedded_cache[sha]

    def _digests(self, sha: str) -> dict[str, str]:
        if sha not in self._digests_cache:
            self._digests_cache[sha] = compute_all_domain_digests(
                self.git,
                sha,
                self.policy,
                files=self._files(sha),
                embedded_rust=self._embedded_rust(sha),
            )
        return self._digests_cache[sha]
