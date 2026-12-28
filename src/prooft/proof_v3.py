"""Compact command-surface attestation trailer (``Ci-Proof:`` v3) and dual-read support.

Implements WP1.1 of ``forge-ci/soldr#5579``:

    Ci-Proof: {"at":1798236615,"auth":{"kind":"stamp","val":"ec65..."},
    "cmd":"soldr lint","domains":{"guards":"9f1a...","python":"7c02...",
    "rust":"4e8b..."},"host":"linux-x86_64","parents":["3383..."],
    "scope":"forge-ci/soldr","secs":12,"surface":"soldr-lint",
    "tree":"242b...","v":3}

Using a distinct ``Ci-Proof:`` trailer key guarantees pre-v3 ``ci-lint`` /
``prooft`` pins ignore v3 trailers cleanly without raising ``malformed
Ci-Attestation`` errors, while upgraded verifiers dual-read BOTH legacy
``Ci-Attestation:`` (v1/v2/v3) AND compact ``Ci-Proof:`` (v3) records.
"""

# pyright: strict

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
import hashlib
import json
import re
import time
from types import MappingProxyType
from typing import TypeAlias, cast

from prooft.attestation import Attestation, JsonValue, Trailers
from prooft.evidence import RemoteRecord
from prooft.evidence import records as remote_records
from prooft.evidence import unreadable as remote_unreadable
from prooft.platforms import host_label

PROOF_TRAILER_KEY = "Ci-Proof"
PROOF_VERSION = 3
STAMP_PREFIX = "ci-proof-v3"
STAMP_HEX = 32
DOMAIN_DIGEST_HEX = 32
ED25519_KID_HEX = 16
ED25519_SIG_B64_LEN = 86

_HEX_32 = re.compile(r"^[0-9a-f]{32}$")
_HEX_16 = re.compile(r"^[0-9a-f]{16}$")
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_GIT_OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_B64URL_86 = re.compile(r"^[A-Za-z0-9_-]{86}$")
_SURFACE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DOMAIN_ID = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_PROOF_SCOPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")

_TRAILER_RE = re.compile(rf"^{PROOF_TRAILER_KEY}:\s*(?P<body>\{{.*\}})\s*$", re.MULTILINE)
_CUT_OFF_RE = re.compile(rf"^{PROOF_TRAILER_KEY}:[ \t]*\{{(?:.*[^}}\s])?[ \t\r]*$", re.MULTILINE)
_ANY_TRAILER_LINE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*: ")

_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {"v", "surface", "cmd", "domains", "tree", "parents", "scope", "host", "secs", "at", "auth"}
)


class AuthKind(Enum):
    """Discriminated authentication mode of a ``Ci-Proof:`` v3 record."""

    STAMP = "stamp"
    ED25519 = "ed25519"
    OIDC = "oidc"


_AUTH_KIND_BY_WIRE: dict[str, AuthKind] = {
    "stamp": AuthKind.STAMP,
    "ed25519": AuthKind.ED25519,
    "oidc": AuthKind.OIDC,
}
_AUTH_KIND_TO_WIRE: dict[AuthKind, str] = {v: k for k, v in _AUTH_KIND_BY_WIRE.items()}


def parse_auth_kind(raw: str) -> AuthKind:  # stringly: edge
    """Parse ``auth.kind`` at the JSON boundary."""
    kind = _AUTH_KIND_BY_WIRE.get(raw)
    if kind is None:
        raise ValueError(f"unsupported auth.kind {raw!r}")
    return kind


def auth_kind_wire(kind: AuthKind) -> str:  # stringly: edge
    """Serialize ``AuthKind`` at the JSON boundary."""
    return _AUTH_KIND_TO_WIRE[kind]


@dataclass(frozen=True)
class StampAuth:
    """Tamper-evident SHA-256 stamp (same-repo writer trust + audit sampling)."""

    val: str

    def __post_init__(self) -> None:
        if not _HEX_32.fullmatch(self.val):
            raise ValueError(f"stamp auth.val must be 32 lowercase hex digits, got {self.val!r}")

    def to_wire(self) -> dict[str, JsonValue]:
        return {"kind": auth_kind_wire(AuthKind.STAMP), "val": self.val}


@dataclass(frozen=True)
class Ed25519Auth:
    """Worker-signed Ed25519 receipt verified against pinned base ``worker-keys``."""

    kid: str
    val: str

    def __post_init__(self) -> None:
        if not _HEX_16.fullmatch(self.kid):
            raise ValueError(f"ed25519 auth.kid must be 16 lowercase hex digits, got {self.kid!r}")
        if not _B64URL_86.fullmatch(self.val):
            raise ValueError(f"ed25519 auth.val must be 86 URL-safe base64 chars, got length {len(self.val)}")

    def to_wire(self) -> dict[str, JsonValue]:
        return {"kind": auth_kind_wire(AuthKind.ED25519), "kid": self.kid, "val": self.val}


@dataclass(frozen=True)
class OidcAuth:
    """Content-addressed pointer to a Sigstore DSSE in-toto bundle (``prooft.signing``)."""

    bundle: str

    def __post_init__(self) -> None:
        if not _HEX_64.fullmatch(self.bundle):
            raise ValueError(f"oidc auth.bundle must be 64 lowercase hex digits, got {self.bundle!r}")

    def to_wire(self) -> dict[str, JsonValue]:
        return {"kind": auth_kind_wire(AuthKind.OIDC), "bundle": self.bundle}


ProofAuth: TypeAlias = StampAuth | Ed25519Auth | OidcAuth


def auth_kind(auth: ProofAuth) -> AuthKind:
    """Return the ``AuthKind`` enum tag of ``auth``."""
    if isinstance(auth, StampAuth):
        return AuthKind.STAMP
    if isinstance(auth, Ed25519Auth):
        return AuthKind.ED25519
    return AuthKind.OIDC


def check_proof_scope(scope: str) -> str:
    """Validate ``scope`` (``owner/repo`` or numeric repository ID; empty allowed)."""
    if not scope:
        return ""
    if not _PROOF_SCOPE.fullmatch(scope) or ".." in scope or scope.endswith("/"):
        raise ValueError(f"invalid proof scope {scope!r}")
    return scope


def check_domain_digest(digest: str) -> str:
    """Validate a 32-hex SHA-256 domain digest."""
    if not _HEX_32.fullmatch(digest):
        raise ValueError(f"domain digest must be 32 lowercase hex digits, got {digest!r}")
    return digest


def ed25519_key_id(public_key_hex: str) -> str:
    """Derive the 16-hex ``kid`` from a 64-hex Ed25519 public key."""
    if not _HEX_64.fullmatch(public_key_hex):
        raise ValueError("Ed25519 public key must be 64 lowercase hex digits")
    return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:ED25519_KID_HEX]


def _normalize_domains(domains: Mapping[str, str]) -> Mapping[str, str]:
    if not domains:
        raise ValueError("domains must be a non-empty mapping")
    normalized: dict[str, str] = {}
    for name in sorted(domains):
        if not _DOMAIN_ID.fullmatch(name):
            raise ValueError(f"invalid domain id {name!r}")
        normalized[name] = check_domain_digest(domains[name])
    return MappingProxyType(normalized)


def _validate_proof_fields(proof: CiProof) -> None:
    if proof.version != PROOF_VERSION:
        raise ValueError(f"unsupported Ci-Proof version {proof.version!r}")
    if not _SURFACE_ID.fullmatch(proof.surface):
        raise ValueError(f"invalid surface {proof.surface!r}")
    if not proof.cmd or "\n" in proof.cmd or "\r" in proof.cmd:
        raise ValueError("cmd must be a non-empty single-line string")
    if not _GIT_OID.fullmatch(proof.tree):
        raise ValueError(f"invalid tree oid {proof.tree!r}")
    for parent in proof.parents:
        if not _GIT_OID.fullmatch(parent):
            raise ValueError(f"invalid parent oid {parent!r}")
    check_proof_scope(proof.scope)
    if "\n" in proof.host or "\r" in proof.host:
        raise ValueError("host must be a single-line string")
    if proof.secs is not None and proof.secs < 0:
        raise ValueError("secs must be a non-negative integer or null")
    if proof.at < 0:
        raise ValueError("at must be a non-negative integer")


@dataclass(frozen=True)
class CiProof:
    """Compact command-surface attestation record carried in a ``Ci-Proof:`` v3 trailer."""

    surface: str
    cmd: str
    domains: Mapping[str, str]
    tree: str
    parents: tuple[str, ...]
    auth: ProofAuth
    scope: str = ""
    host: str = ""
    secs: int | None = None
    at: int = 0
    version: int = PROOF_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "domains", _normalize_domains(self.domains))
        _validate_proof_fields(self)

    @classmethod
    def new_stamp(
        cls,
        *,
        surface: str,
        cmd: str,
        domains: Mapping[str, str],
        tree: str,
        parents: Sequence[str],
        scope: str = "",
        host: str | None = None,
        secs: int | None = None,
        at: int | None = None,
    ) -> CiProof:
        """Build and seal a tamper-evident ``stamp`` v3 proof."""
        placeholder = StampAuth(val="0" * STAMP_HEX)
        draft = cls(
            surface=surface,
            cmd=cmd,
            domains=domains,
            tree=tree,
            parents=tuple(parents),
            auth=placeholder,
            scope=scope,
            host=host_label() if host is None else host,
            secs=secs,
            at=int(time.time()) if at is None else at,
        )
        return replace(draft, auth=StampAuth(val=draft.compute_stamp()))

    @classmethod
    def new_oidc(
        cls,
        *,
        surface: str,
        cmd: str,
        domains: Mapping[str, str],
        tree: str,
        parents: Sequence[str],
        bundle_sha256: str,
        scope: str,
        host: str | None = None,
        secs: int | None = None,
        at: int | None = None,
    ) -> CiProof:
        """Build an OIDC-backed ``Ci-Proof:`` v3 record pointing at a Sigstore bundle."""
        if not scope:
            raise ValueError("an OIDC Ci-Proof record requires a non-empty scope")
        return cls(
            surface=surface,
            cmd=cmd,
            domains=domains,
            tree=tree,
            parents=tuple(parents),
            auth=OidcAuth(bundle=bundle_sha256),
            scope=scope,
            host=host_label() if host is None else host,
            secs=secs,
            at=int(time.time()) if at is None else at,
        )

    def body_without_auth(self) -> dict[str, JsonValue]:
        """Canonical payload mapping excluding ``auth`` (used for stamp & Ed25519 signing)."""
        return {
            "v": self.version,
            "surface": self.surface,
            "cmd": self.cmd,
            "domains": {k: self.domains[k] for k in sorted(self.domains)},
            "tree": self.tree,
            "parents": list(self.parents),
            "scope": self.scope,
            "host": self.host,
            "secs": self.secs,
            "at": self.at,
        }

    def signing_bytes(self) -> bytes:
        """Canonical byte string covered by both ``stamp`` and ``ed25519`` authentication."""
        canonical = json.dumps(self.body_without_auth(), sort_keys=True, separators=(",", ":"))
        return f"{STAMP_PREFIX}\n{self.tree}\n{','.join(self.parents)}\n{canonical}".encode()

    def compute_stamp(self) -> str:
        """Compute the 32-hex tamper-evident stamp defined in ``forge-ci/soldr#5579``."""
        return hashlib.sha256(self.signing_bytes()).hexdigest()[:STAMP_HEX]

    @property
    def intact(self) -> bool:
        """True iff this is a ``StampAuth`` proof whose stamp matches the canonical body."""
        return isinstance(self.auth, StampAuth) and self.auth.val == self.compute_stamp()

    def to_json(self) -> str:
        """Canonical compact single-line JSON representation."""
        body = self.body_without_auth()
        body["auth"] = self.auth.to_wire()
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def to_trailer(self) -> str:
        """Git commit trailer line: ``Ci-Proof: {...}``."""
        return f"{PROOF_TRAILER_KEY}: {self.to_json()}"

    @classmethod
    def from_json(cls, text: str) -> CiProof:
        raw: object = json.loads(text)
        if not isinstance(raw, Mapping):
            raise ValueError("Ci-Proof record is not a JSON object")
        return cls._from_raw(cast(Mapping[object, object], raw))

    @classmethod
    def _from_raw(cls, raw: Mapping[object, object]) -> CiProof:
        unknown = {str(k) for k in raw} - _ALLOWED_TOP_KEYS
        if unknown:
            raise ValueError(f"unknown Ci-Proof fields: {', '.join(sorted(unknown))}")
        version = raw.get("v")
        if type(version) is not int or version != PROOF_VERSION:
            raise ValueError(f"unsupported Ci-Proof version {version!r}")
        surface = _require_str(raw, "surface")
        cmd = _require_str(raw, "cmd")
        tree = _require_str(raw, "tree")
        scope = _require_str(raw, "scope")
        host = _require_str(raw, "host")
        parents = _require_str_list(raw, "parents")
        domains = _require_domains(raw.get("domains"))
        at = raw.get("at")
        if type(at) is not int:
            raise ValueError("field 'at' must be an integer")
        secs = raw.get("secs")
        if secs is not None and type(secs) is not int:
            raise ValueError("field 'secs' must be an integer or null")
        auth = _parse_auth(raw.get("auth"))
        return cls(
            surface=surface,
            cmd=cmd,
            domains=domains,
            tree=tree,
            parents=parents,
            auth=auth,
            scope=scope,
            host=host,
            secs=secs,
            at=at,
            version=version,
        )


def sign_ed25519(
    *,
    surface: str,
    cmd: str,
    domains: Mapping[str, str],
    tree: str,
    parents: Sequence[str],
    private_key_bytes: bytes,
    scope: str = "",
    host: str | None = None,
    secs: int | None = None,
    at: int | None = None,
) -> CiProof:
    """Sign a ``Ci-Proof:`` v3 record with a raw 32-byte Ed25519 private key (needs ``prooft[remote]``)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: PLC0415

    key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    pub_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    kid = ed25519_key_id(pub_hex)
    draft = CiProof.new_stamp(
        surface=surface,
        cmd=cmd,
        domains=domains,
        tree=tree,
        parents=parents,
        scope=scope,
        host=host,
        secs=secs,
        at=at,
    )
    signature = key.sign(draft.signing_bytes())
    sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return replace(draft, auth=Ed25519Auth(kid=kid, val=sig_b64))


def verify_ed25519(proof: CiProof, worker_keys: Sequence[str]) -> bool:
    """Verify an ``Ed25519Auth`` proof against pinned 64-hex Ed25519 public keys."""
    if not isinstance(proof.auth, Ed25519Auth) or not worker_keys:
        return False
    try:
        from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: PLC0415
    except ImportError:
        return False
    sig_bytes = base64.urlsafe_b64decode(proof.auth.val + "==")
    if len(sig_bytes) != 64:
        return False
    payload = proof.signing_bytes()
    for pub_hex in worker_keys:
        if not _HEX_64.fullmatch(pub_hex):
            continue
        if ed25519_key_id(pub_hex) != proof.auth.kid:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(sig_bytes, payload)
        except (InvalidSignature, ValueError):
            continue
        return True
    return False


def _require_str(raw: Mapping[object, object], key: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str):
        raise ValueError(f"field {key!r} must be a string")
    return value


def _require_str_list(raw: Mapping[object, object], key: str) -> tuple[str, ...]:
    value = raw.get(key)
    if not isinstance(value, list):
        raise ValueError(f"field {key!r} must be a list of strings")
    items = cast(list[object], value)
    if not all(isinstance(p, str) for p in items):
        raise ValueError(f"field {key!r} must be a list of strings")
    return tuple(cast(list[str], items))


def _require_domains(raw: object) -> dict[str, str]:
    if not isinstance(raw, Mapping) or not raw:
        raise ValueError("field 'domains' must be a non-empty JSON object")
    items = cast(Mapping[object, object], raw)
    out: dict[str, str] = {}
    for key, val in items.items():
        if not isinstance(key, str) or not isinstance(val, str):
            raise ValueError("field 'domains' must map string domain IDs to 32-hex strings")
        out[key] = check_domain_digest(val)
    return out


def _parse_auth(raw: object) -> ProofAuth:
    if not isinstance(raw, Mapping):
        raise ValueError("field 'auth' must be a JSON object")
    obj = cast(Mapping[object, object], raw)
    raw_kind = obj.get("kind")
    if not isinstance(raw_kind, str):
        raise ValueError("field 'auth.kind' must be a string")
    kind = parse_auth_kind(raw_kind)
    if kind is AuthKind.STAMP:
        if set(obj) != {"kind", "val"}:
            raise ValueError("stamp auth must have exact fields 'kind' and 'val'")
        return StampAuth(val=_require_str(obj, "val"))
    if kind is AuthKind.ED25519:
        if set(obj) != {"kind", "kid", "val"}:
            raise ValueError("ed25519 auth must have exact fields 'kind', 'kid', and 'val'")
        return Ed25519Auth(kid=_require_str(obj, "kid"), val=_require_str(obj, "val"))
    if set(obj) != {"kind", "bundle"}:
        raise ValueError("oidc auth must have exact fields 'kind' and 'bundle'")
    return OidcAuth(bundle=_require_str(obj, "bundle"))


@dataclass(frozen=True)
class ProofTrailers:
    """Every ``Ci-Proof:`` v3 trailer in one commit message."""

    proofs: tuple[CiProof, ...]
    malformed: tuple[str, ...]

    @classmethod
    def parse(cls, message: str) -> ProofTrailers:
        good: list[CiProof] = []
        bad = [f"malformed {PROOF_TRAILER_KEY} trailer: the record is cut off" for _ in _CUT_OFF_RE.finditer(message)]
        for match in _TRAILER_RE.finditer(message):
            try:
                good.append(CiProof.from_json(match.group("body")))
            except (ValueError, json.JSONDecodeError) as exc:
                bad.append(f"malformed {PROOF_TRAILER_KEY} trailer: {exc}")
        return cls(tuple(good), tuple(bad))


@dataclass(frozen=True)
class CommitRecords:
    """Dual-read view of ALL attestation trailers on one commit (v1/v2 legacy + remote + v3)."""

    proofs_v3: tuple[CiProof, ...]
    legacy_attestations: tuple[Attestation, ...]
    remote_records: tuple[RemoteRecord, ...]
    malformed: tuple[str, ...]

    @property
    def has_unreadable(self) -> bool:
        return bool(self.malformed)


def read_commit_records(message: str) -> CommitRecords:
    """Dual-read BOTH legacy ``Ci-Attestation:`` / ``Ci-Remote-Attestation:`` AND ``Ci-Proof:`` v3."""
    v3 = ProofTrailers.parse(message)
    legacy = Trailers.parse(message)
    remote_recs = remote_records(message)
    malformed = (*v3.malformed, *legacy.malformed, *remote_unreadable(message))
    return CommitRecords(
        proofs_v3=v3.proofs,
        legacy_attestations=legacy.attestations,
        remote_records=remote_recs,
        malformed=malformed,
    )


def strip_proofs(message: str) -> str:
    """Remove every ``Ci-Proof:`` trailer, keeping all other trailers and message text."""
    kept = [line for line in message.rstrip("\n").splitlines() if not line.startswith(f"{PROOF_TRAILER_KEY}:")]
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept) + "\n"


def append_proofs(message: str, proofs: Sequence[CiProof]) -> str:
    """Replace ``Ci-Proof:`` trailers for the given surfaces, preserving other surfaces and legacy trailers."""
    replaced = {p.surface for p in proofs}
    existing = [p for p in ProofTrailers.parse(message).proofs if p.surface not in replaced]
    body = strip_proofs(message).rstrip("\n")
    merged = sorted([*existing, *proofs], key=lambda p: p.surface)
    lines = [p.to_trailer() for p in merged]
    if not lines:
        return body + "\n"
    sep = "\n" if _ends_in_trailer_block(body) else "\n\n"
    return body + sep + "\n".join(lines) + "\n"


def _ends_in_trailer_block(body: str) -> bool:
    paragraphs = body.split("\n\n")
    if len(paragraphs) < 2:
        return False
    return all(_ANY_TRAILER_LINE.match(line) for line in paragraphs[-1].splitlines())
