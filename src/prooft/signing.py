"""Signed scoped attestations: Sigstore keyless bundles over an in-toto statement (#23).

A version 3 record (``Attestation.sig``) names a Sigstore bundle by its sha256.
The bundle lives in the ledger (``DirLedger.record_bundle``), because at 4-6 KB
it is too big for a trailer. Inside it:

* a DSSE envelope over an in-toto Statement v1 whose ``subject`` is the git
  tree (``{"name": "git-tree:<tree>", "digest": {"sha256": sha256(<tree>)}}``)
  plus the parents (``git-parent:<sha>``), and whose predicate (``PREDICATE_TYPE``) is the lane pass: scope,
  lane, input key, gates, time;
* a short-lived Fulcio certificate minted from the job's GitHub Actions OIDC
  token, which binds the numeric ``repository_owner_id`` / ``repository_id``
  and the ``job_workflow_ref``: claims GitHub issues and a tenant cannot forge.

``verify(..., signed=SignedCheck(...))`` (``prooft verify --require-signed``)
accepts a proof only if the bundle's signature chains to the trust root, the
signer's identity owns the signed scope in the scope-owner policy, the signed
subject is this tree and gate, the signed scope is the required (leased) scope,
and the certificate is younger than the lane's ``max-age-hours``. Only that
check is a security boundary; v1/v2 records and v3 records read without it
stay a correctness guard.

The crypto comes from the optional ``prooft[sign]`` extra (``sigstore``, which
brings ``cryptography``). Nothing here imports it until a bundle is signed or
opened, so a base install keeps no dependencies.

Time. The signing time is the Fulcio certificate's ``notBefore``. A Fulcio
certificate lives ten minutes and Sigstore verification checks that the
signature was made inside that window against the Rekor/TSA timestamp, so the
age comes from the CA, never from the record's self-reported ``at``.
"""

# The optional `prooft[sign]` crypto is imported where it is used, so a base install never needs it.
# ruff: noqa: PLC0415
from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import TYPE_CHECKING, Protocol, cast

from prooft.attestation import JsonValue, check_scope
from prooft.proof_v3 import check_domain_digest, check_proof_scope

if TYPE_CHECKING:
    from cryptography.x509 import Certificate

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://forge-ci.com/prooft/attestation/v3"
PROOF_PREDICATE_TYPE = "https://forge-ci.com/prooft/proof/v3"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_URL = "https://github.com/"

# Fulcio certificate extensions (https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md).
_FULCIO = "1.3.6.1.4.1.57264.1."
OID_ISSUER = _FULCIO + "8"
OID_BUILD_SIGNER_URI = _FULCIO + "9"
OID_SOURCE_REPOSITORY_URI = _FULCIO + "12"
OID_SOURCE_REPOSITORY_DIGEST = _FULCIO + "13"
OID_SOURCE_REPOSITORY_REF = _FULCIO + "14"
OID_SOURCE_REPOSITORY_ID = _FULCIO + "15"
OID_SOURCE_REPOSITORY_OWNER_ID = _FULCIO + "17"


class BadSignature(ValueError):
    """The bundle does not verify against the trust root, or does not hold a prooft statement."""


def bundle_digest(bundle: bytes) -> str:
    """The record's ``sig``: sha256 of the bundle bytes, exactly as stored."""
    return hashlib.sha256(bundle).hexdigest()


def statement(*, tree: str, parents: tuple[str, ...] | list[str], predicate: Mapping[str, JsonValue]) -> bytes:
    """The in-toto Statement v1 a lane pass signs (canonical JSON)."""
    return _statement_with_type(tree=tree, parents=parents, predicate_type=PREDICATE_TYPE, predicate=predicate)


def proof_statement(*, tree: str, parents: tuple[str, ...] | list[str], predicate: Mapping[str, JsonValue]) -> bytes:
    """The in-toto Statement v1 for a ``Ci-Proof:`` v3 command-surface pass."""
    return _statement_with_type(tree=tree, parents=parents, predicate_type=PROOF_PREDICATE_TYPE, predicate=predicate)


def _statement_with_type(
    *,
    tree: str,
    parents: tuple[str, ...] | list[str],
    predicate_type: str,
    predicate: Mapping[str, JsonValue],
) -> bytes:
    subject: list[JsonValue] = [_subject("git-tree", tree)]
    subject.extend(_subject("git-parent", parent) for parent in parents)
    body: dict[str, JsonValue] = {
        "_type": STATEMENT_TYPE,
        "subject": subject,
        "predicateType": predicate_type,
        "predicate": dict(predicate),
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _subject(kind: str, object_id: str) -> JsonValue:
    """An in-toto subject for a git object.

    The id rides in the name and its sha256 in the digest: sigstore-python only
    accepts sha2/sha3 digest keys, so the spec's ``gitTree``/``gitCommit`` keys
    cannot be signed with it (and ``gh attestation verify`` matches sha256).
    """
    return {"name": f"{kind}:{object_id}", "digest": {"sha256": hashlib.sha256(object_id.encode()).hexdigest()}}


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding: the bytes a DSSE signature covers."""
    kind = payload_type.encode()
    return b"DSSEv1 %d %b %d %b" % (len(kind), kind, len(payload), payload)


# ── what a verified bundle says ──────────────────────────────────────────


@dataclass(frozen=True)
class Identity:
    """The signer, from the Fulcio certificate (GitHub's claims, numeric ids)."""

    issuer: str
    repository_owner_id: str
    repository_id: str
    job_workflow_ref: str
    ref: str = ""
    repository_uri: str = ""
    repository_digest: str = ""


@dataclass(frozen=True)
class Claim:
    """The signed statement: one lane passed on ``tree`` in ``scope``."""

    tree: str
    parents: tuple[str, ...]
    scope: str
    lane: str
    key: str
    gates: tuple[str, ...]
    at: int
    head: str = ""

    @classmethod
    def parse(cls, payload: bytes) -> Claim:
        try:
            raw = _obj(json.loads(payload))
            if raw.get("_type") != STATEMENT_TYPE or raw.get("predicateType") != PREDICATE_TYPE:
                raise BadSignature("not a prooft v3 in-toto statement")
            trees: list[str] = []
            parents: list[str] = []
            for item in map(_obj, _list(raw.get("subject"))):
                kind, _, object_id = _str(item.get("name")).partition(":")
                if item != _subject(kind, object_id):
                    raise BadSignature(f"subject {object_id!r} does not match its digest")
                if kind == "git-tree":
                    trees.append(object_id)
                elif kind == "git-parent":
                    parents.append(object_id)
            pred = _obj(raw.get("predicate"))
            at = pred.get("at")
            if len(trees) != 1 or type(at) is not int:
                raise BadSignature("statement needs exactly one git-tree subject and an integer 'at'")
            return cls(
                tree=trees[0],
                parents=tuple(parents),
                scope=check_scope(_str(pred.get("scope"))),
                lane=_str(pred.get("lane")),
                key=_str(pred.get("key", "")),
                gates=tuple(_str(g) for g in _list(pred.get("gates"))),
                at=at,
                head=_str(pred.get("head", "")),
            )
        except (ValueError, TypeError) as exc:
            raise exc if isinstance(exc, BadSignature) else BadSignature(f"malformed statement: {exc}") from exc


@dataclass(frozen=True)
class Signed:
    claim: Claim
    identity: Identity
    signed_at: float
    payload: bytes


@dataclass(frozen=True)
class ProofClaim:
    """The signed in-toto statement for a ``Ci-Proof:`` v3 command-surface pass."""

    tree: str
    parents: tuple[str, ...]
    scope: str
    surface: str
    cmd: str
    domains: Mapping[str, str]
    at: int
    head: str = ""
    host: str = ""
    secs: int | None = None

    @classmethod
    def parse(cls, payload: bytes) -> ProofClaim:
        try:
            raw = _obj(json.loads(payload))
            if raw.get("_type") != STATEMENT_TYPE or raw.get("predicateType") != PROOF_PREDICATE_TYPE:
                raise BadSignature("not a prooft proof/v3 in-toto statement")
            trees, parents = _parse_git_subjects(raw.get("subject"))
            pred = _obj(raw.get("predicate"))
            at = pred.get("at")
            if len(trees) != 1 or type(at) is not int:
                raise BadSignature("statement needs exactly one git-tree subject and an integer 'at'")
            secs = pred.get("secs")
            if secs is not None and type(secs) is not int:
                raise BadSignature("predicate 'secs' must be an integer or null")
            raw_domains = _obj(pred.get("domains"))
            if not raw_domains:
                raise BadSignature("predicate 'domains' must be a non-empty mapping")
            domains = {str(k): check_domain_digest(_str(v)) for k, v in sorted(raw_domains.items())}
            return cls(
                tree=trees[0],
                parents=tuple(parents),
                scope=check_proof_scope(_str(pred.get("scope"))),
                surface=_str(pred.get("surface")),
                cmd=_str(pred.get("cmd")),
                domains=domains,
                at=at,
                head=_str(pred.get("head", "")),
                host=_str(pred.get("host", "")),
                secs=secs,
            )
        except (ValueError, TypeError) as exc:
            raise exc if isinstance(exc, BadSignature) else BadSignature(f"malformed proof statement: {exc}") from exc


def _parse_git_subjects(raw_subjects: object) -> tuple[list[str], list[str]]:
    trees: list[str] = []
    parents: list[str] = []
    for item in map(_obj, _list(raw_subjects)):
        kind, _, object_id = _str(item.get("name")).partition(":")
        if item != _subject(kind, object_id):
            raise BadSignature(f"subject {object_id!r} does not match its digest")
        if kind == "git-tree":
            trees.append(object_id)
        elif kind == "git-parent":
            parents.append(object_id)
    return trees, parents


@dataclass(frozen=True)
class VerifiedEnvelope:
    """Verified DSSE payload and Fulcio certificate identity before predicate dispatch."""

    payload: bytes
    identity: Identity
    signed_at: float


@dataclass(frozen=True)
class SignedProof:
    """Verified ``https://forge-ci.com/prooft/proof/v3`` Sigstore bundle."""

    claim: ProofClaim
    identity: Identity
    signed_at: float
    payload: bytes


class Signer(Protocol):
    def sign(self, statement: bytes) -> bytes:
        """A Sigstore bundle (JSON bytes) over ``statement``."""
        ...


class TrustRoot(Protocol):
    def open(self, bundle: bytes) -> Signed:
        """Verify ``bundle``; raise ``BadSignature`` unless it chains to this root."""
        ...


class BundleStore(Protocol):
    def bundle(self, sig: str) -> bytes | None:
        """The bundle whose sha256 is ``sig``, or None."""
        ...


class BundleSink(Protocol):
    def record_bundle(self, bundle: bytes) -> str:
        """Store ``bundle``; return its ``sig``."""
        ...


# ── scope ownership ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class ScopeOwner:
    repository_owner_id: str
    repository_ids: tuple[str, ...]
    """Empty means any repository of the owner."""
    job_workflow_refs: tuple[str, ...]


@dataclass(frozen=True)
class ScopeOwners:
    """The scope-owner policy: which signer identity may prove which scope.

    JSON, numeric ids only (a rename or a transfer must not capture a scope)::

        {"version": 1,
         "issuer": "https://token.actions.githubusercontent.com",
         "scopes": {"acme": {"repository_owner_id": "100",
                             "repository_ids": ["200"],
                             "job_workflow_refs": ["acme/app/.github/workflows/ci.yml@refs/heads/main"]}}}
    """

    scopes: Mapping[str, ScopeOwner]
    issuer: str = GITHUB_ISSUER

    @classmethod
    def load(cls, path: str | Path) -> ScopeOwners:
        return cls.from_mapping(json.loads(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def from_mapping(cls, raw: object) -> ScopeOwners:
        try:
            return cls._from_mapping(raw)
        except TypeError as exc:
            raise ValueError(f"scope-owner policy: {exc}") from exc

    @classmethod
    def _from_mapping(cls, raw: object) -> ScopeOwners:
        top = _obj(raw)
        if top.get("version") != 1:
            raise ValueError("scope-owner policy: 'version' must be 1")
        scopes: dict[str, ScopeOwner] = {}
        for name, value in _obj(top.get("scopes")).items():
            if not isinstance(name, str):
                raise ValueError("scope name must be a string")
            entry = _obj(value)
            owner = entry.get("repository_owner_id")
            if not isinstance(owner, str) or not owner.isdigit():
                raise ValueError(f"scope {name!r}: repository_owner_id must be a numeric id string")
            repos = tuple(str(r) for r in _list(entry.get("repository_ids", [])))
            if not all(r.isdigit() for r in repos):
                raise ValueError(f"scope {name!r}: repository_ids must be numeric id strings")
            refs = tuple(str(r) for r in _list(entry.get("job_workflow_refs")))
            if not refs:
                raise ValueError(f"scope {name!r}: job_workflow_refs must list at least one workflow")
            scopes[check_scope(name)] = ScopeOwner(owner, repos, refs)
        issuer = top.get("issuer", GITHUB_ISSUER)
        return cls(scopes, issuer if isinstance(issuer, str) else GITHUB_ISSUER)

    def refusal(self, who: Identity, scope: str) -> str:
        """Why ``who`` does not own ``scope`` ("" when it does)."""
        owner = self.scopes.get(scope)
        if owner is None:
            return f"scope {scope!r} is not in the scope-owner policy"
        if who.issuer != self.issuer:
            return f"issuer {who.issuer!r} is not {self.issuer!r}"
        if who.repository_owner_id != owner.repository_owner_id:
            return f"owner id {who.repository_owner_id or '?'} does not own scope {scope!r}"
        if owner.repository_ids and who.repository_id not in owner.repository_ids:
            return f"repository id {who.repository_id or '?'} is not allowed for scope {scope!r}"
        if who.job_workflow_ref not in owner.job_workflow_refs:
            return f"workflow {who.job_workflow_ref or '?'} is not allowed for scope {scope!r}"
        return ""


@dataclass(frozen=True)
class SignedCheck:
    """Everything ``verify(..., signed=...)`` needs: who to trust, who owns what, where bundles are."""

    trust: TrustRoot
    owners: ScopeOwners
    bundles: BundleStore


# ── certificates ─────────────────────────────────────────────────────────


def _der_utf8(raw: bytes) -> str:
    """Decode a DER UTF8String (Fulcio's v2 extension values)."""
    if len(raw) < 2 or raw[0] != 0x0C:
        raise BadSignature("certificate extension is not a UTF8String")
    length, offset = raw[1], 2
    if length & 0x80:
        width = length & 0x7F
        length, offset = int.from_bytes(raw[2 : 2 + width], "big"), 2 + width
    if offset + length != len(raw):
        raise BadSignature("bad DER length in certificate extension")
    return raw[offset:].decode()


def identity_of(cert: Certificate) -> Identity:
    from cryptography import x509

    def ext(oid: str) -> str:
        try:
            value = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value
        except x509.ExtensionNotFound:
            return ""
        return _der_utf8(value.value) if isinstance(value, x509.UnrecognizedExtension) else ""

    build = ext(OID_BUILD_SIGNER_URI)
    return Identity(
        issuer=ext(OID_ISSUER),
        repository_owner_id=ext(OID_SOURCE_REPOSITORY_OWNER_ID),
        repository_id=ext(OID_SOURCE_REPOSITORY_ID),
        job_workflow_ref=build.removeprefix(GITHUB_URL) if build.startswith(GITHUB_URL) else "",
        ref=ext(OID_SOURCE_REPOSITORY_REF),
        repository_uri=ext(OID_SOURCE_REPOSITORY_URI),
        repository_digest=ext(OID_SOURCE_REPOSITORY_DIGEST),
    )


@dataclass(frozen=True)
class _Parts:
    cert_der: bytes
    payload_type: str
    payload: bytes
    signature: bytes


def _parts(bundle: bytes) -> _Parts:
    try:
        raw = _obj(json.loads(bundle))
        material = _obj(raw.get("verificationMaterial"))
        envelope = _obj(raw.get("dsseEnvelope"))
        (sig,) = map(_obj, _list(envelope.get("signatures")))
        return _Parts(
            cert_der=base64.b64decode(_str(_obj(material.get("certificate")).get("rawBytes")), validate=True),
            payload_type=_str(envelope.get("payloadType")),
            payload=base64.b64decode(_str(envelope.get("payload")), validate=True),
            signature=base64.b64decode(_str(sig.get("sig")), validate=True),
        )
    except (ValueError, TypeError) as exc:
        raise BadSignature(f"malformed bundle: {exc}") from exc


@dataclass(frozen=True)
class LocalCA:
    """Trust one CA certificate (PEM) directly: a private Fulcio, or the test CA.

    Checks that the leaf is issued by the CA and that its key made the DSSE
    signature over the payload. No transparency log: use ``SigstorePublic``
    for the public-good instance.
    """

    ca_pem: bytes

    def open_envelope(self, bundle: bytes) -> VerifiedEnvelope:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        parts = _parts(bundle)
        if parts.payload_type != PAYLOAD_TYPE:
            raise BadSignature(f"payload type {parts.payload_type!r} is not {PAYLOAD_TYPE!r}")
        try:
            ca = x509.load_pem_x509_certificate(self.ca_pem)
            leaf = x509.load_der_x509_certificate(parts.cert_der)
            leaf.verify_directly_issued_by(ca)
            key = leaf.public_key()
            if not isinstance(key, ec.EllipticCurvePublicKey):
                raise BadSignature("signing certificate is not an EC key")
            key.verify(parts.signature, pae(parts.payload_type, parts.payload), ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise exc if isinstance(exc, BadSignature) else BadSignature(f"signature does not verify: {exc!r}") from exc
        return VerifiedEnvelope(parts.payload, identity_of(leaf), leaf.not_valid_before_utc.timestamp())

    def open(self, bundle: bytes) -> Signed:
        env = self.open_envelope(bundle)
        return Signed(Claim.parse(env.payload), env.identity, env.signed_at, env.payload)


@dataclass(frozen=True)
class SigstorePublic:
    """The Sigstore public-good instance (Fulcio + Rekor/TSA), via ``prooft[sign]``. Needs the network."""

    def open_envelope(self, bundle: bytes) -> VerifiedEnvelope:
        try:
            from sigstore.errors import Error as SigstoreError
            from sigstore.models import Bundle
            from sigstore.verify import Verifier
            from sigstore.verify.policy import UnsafeNoOp
        except ImportError as exc:
            raise RuntimeError("verifying public Sigstore bundles needs `pip install prooft[sign]`") from exc
        try:
            parsed = Bundle.from_json(bundle)
            # Identity is checked against the scope-owner policy by the caller, not by a sigstore policy.
            payload_type, payload = Verifier.production().verify_dsse(parsed, UnsafeNoOp())
        except (SigstoreError, ValueError) as exc:
            raise BadSignature(f"sigstore verification failed: {exc}") from exc
        if payload_type != PAYLOAD_TYPE:
            raise BadSignature(f"payload type {payload_type!r} is not {PAYLOAD_TYPE!r}")
        cert = parsed.signing_certificate
        return VerifiedEnvelope(payload, identity_of(cert), cert.not_valid_before_utc.timestamp())

    def open(self, bundle: bytes) -> Signed:
        env = self.open_envelope(bundle)
        return Signed(Claim.parse(env.payload), env.identity, env.signed_at, env.payload)


def open_proof_bundle(trust: TrustRoot, bundle: bytes) -> SignedProof:
    """Verify a ``https://forge-ci.com/prooft/proof/v3`` bundle against ``trust``."""
    opener = getattr(trust, "open_envelope", None)
    if callable(opener):
        env = cast(VerifiedEnvelope, opener(bundle))
        return SignedProof(ProofClaim.parse(env.payload), env.identity, env.signed_at, env.payload)
    raise BadSignature("trust root does not support proof/v3 bundles")


@dataclass(frozen=True)
class SigstoreSigner:
    """Keyless signing with the ambient OIDC identity (GitHub Actions: ``id-token: write``)."""

    token: str = ""

    def sign(self, statement: bytes) -> bytes:
        try:
            from sigstore.dsse import Statement
            from sigstore.models import ClientTrustConfig
            from sigstore.oidc import IdentityToken, detect_credential
            from sigstore.sign import SigningContext
        except ImportError as exc:
            raise RuntimeError("signing needs `pip install prooft[sign]`") from exc
        token = self.token or detect_credential()
        if not token:
            raise RuntimeError("no ambient OIDC credential: run in GitHub Actions with `permissions: id-token: write`")
        context = SigningContext.from_trust_config(ClientTrustConfig.production())
        # Sigstore must use the same ephemeral key for the CSR and DSSE signature.
        with context.signer(IdentityToken(token)) as signer:
            return signer.sign_dsse(Statement(statement)).to_json().encode()


def verify_ci(
    proof: Signed, payload: bytes, *, repository: str, workflow: str, ref: str, head: str, checks: list[str]
) -> None:
    """Match a detached CI proof against caller-supplied expectations."""
    if payload != proof.payload:
        raise BadSignature("attestation payload differs from the signed payload")
    who = proof.identity
    if (who.issuer, who.repository_uri, who.job_workflow_ref, who.ref) != (
        GITHUB_ISSUER,
        GITHUB_URL + repository,
        workflow,
        ref,
    ):
        raise BadSignature("GitHub certificate identity does not match the expected repository, workflow and ref")
    if not who.repository_id or proof.claim.scope != who.repository_id:
        raise BadSignature("signed scope does not match the certificate repository ID")
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", head) or (
        proof.claim.head != head or who.repository_digest != head
    ):
        raise BadSignature("head does not match the signed attestation and certificate")
    if sorted(proof.claim.gates) != sorted(set(checks)):
        raise BadSignature("signed check set differs from the expected check set")


def trust_root(spec: str) -> TrustRoot:
    """``sigstore`` (public good) or a path to a CA certificate PEM."""
    return SigstorePublic() if spec == "sigstore" else LocalCA(Path(spec).read_bytes())


def _obj(value: object) -> Mapping[object, object]:
    if not isinstance(value, Mapping):
        raise TypeError("expected a JSON object")
    return cast(Mapping[object, object], value)


def _list(value: object) -> list[object]:
    if not isinstance(value, list):
        raise TypeError("expected a JSON list")
    return cast("list[object]", value)


def _str(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected a JSON string")
    return value
