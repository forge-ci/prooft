"""prooft: proof marks for client builds.

Run a lane locally, stamp the commit with ``Ci-Attestation`` trailers, and let
CI and the merge queue skip the jobs those trailers prove. See README.md.
"""

from __future__ import annotations

from prooft.attestation import TRAILER_KEY, Attestation, Trailers
from prooft.dag import (
    BaseAnchor,
    BaseAnchorKind,
    DagFailureCode,
    DagResolution,
    DomainResolution,
    DomainStatus,
    ProofSourceKind,
    TrustContext,
    TrustMode,
    resolve_proofs,
)
from prooft.domains import compute_all_domain_digests, compute_domain_digest
from prooft.ledger import DirLedger, GitHubArtifacts, Ledger, Proof
from prooft.policy import POLICY_FILE, DomainPolicy, DomainPreset, Gate, Policy, PolicyError, Stage, SurfacePolicy
from prooft.proof_v3 import (
    PROOF_TRAILER_KEY,
    AuthKind,
    CiProof,
    CommitRecords,
    Ed25519Auth,
    OidcAuth,
    ProofTrailers,
    StampAuth,
    read_commit_records,
)
from prooft.repo import LaneFailed, LaneRun, Repo, open  # noqa: A004 - fluent `prooft.open(...)`
from prooft.verify import JobDecision, Plan, State, Verdict, decide, verify

__version__ = "0.3.2"

__all__ = [
    "POLICY_FILE",
    "PROOF_TRAILER_KEY",
    "TRAILER_KEY",
    "Attestation",
    "AuthKind",
    "BaseAnchor",
    "BaseAnchorKind",
    "CiProof",
    "CommitRecords",
    "DagFailureCode",
    "DagResolution",
    "DirLedger",
    "DomainPolicy",
    "DomainPreset",
    "DomainResolution",
    "DomainStatus",
    "Ed25519Auth",
    "Gate",
    "GitHubArtifacts",
    "JobDecision",
    "LaneFailed",
    "LaneRun",
    "Ledger",
    "OidcAuth",
    "Plan",
    "Policy",
    "PolicyError",
    "Proof",
    "ProofSourceKind",
    "ProofTrailers",
    "Repo",
    "Stage",
    "StampAuth",
    "State",
    "SurfacePolicy",
    "Trailers",
    "TrustContext",
    "TrustMode",
    "Verdict",
    "__version__",
    "compute_all_domain_digests",
    "compute_domain_digest",
    "decide",
    "open",
    "read_commit_records",
    "resolve_proofs",
    "verify",
]
