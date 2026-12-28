"""The attestation record: one gate passed on one exact tree.

An attestation travels as a commit-message trailer, never as a file:

    Ci-Attestation: {"at":1790917000,"gate":"rust/all/fmt",...,"stamp":"3b0e...","v":1}

The stamp is ``sha256(tree \\n parents \\n canonical-json-without-stamp)``
truncated to 32 hex digits. It is byte-compatible with ``ci_lint.attestations``
(zackees/ci.yml GATE-010), so a trailer written by either tool verifies in the
other. The stamp is tamper-evident, not a signature.

**Scope.** A record may carry an optional ``scope``: the cache/trust domain that
produced the proof. A scoped record is version 2 and the scope is part of the
stamped body. An unscoped record is still written as version 1, byte-for-byte
as before, so ci.yml GATE-010 keeps reading it; version 2 is read alongside
version 1. The scope is a *correctness guard* (a proof made in one domain is
not silently reused in another), **not a security boundary**: without a
signature, whoever writes the trailer writes the scope. Signing is tracked in
forge-ci/soldr#4278.

**Signature.** A record that also carries ``sig`` is version 3: ``sig`` is the
sha256 of a Sigstore bundle kept in the ledger (see ``prooft.signing``). The
bundle is a DSSE-signed in-toto statement over the git tree, minted from the
job's GitHub OIDC identity. Only a version 3 record checked under
``verify(..., signed=...)`` (``prooft verify --require-signed``) is a security
boundary; versions 1 and 2, and version 3 read without that check, are not.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import Enum
import hashlib
import json
import re
import time
from typing import TypeAlias, cast

from prooft.platforms import host_label

TRAILER_KEY = "Ci-Attestation"
VERSION = 2
"""Scoped record version. Records without a scope are written as ``LEGACY_VERSION``."""
LEGACY_VERSION = 1
SIGNED_VERSION = 3
"""A scoped record that names its Sigstore bundle (``sig``)."""
STAMP_HEX = 32

_SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def check_scope(scope: str) -> str:
    """``scope`` unchanged, or ValueError: it names ledger entries, so it must be filename-safe."""
    if not _SCOPE.fullmatch(scope):
        raise ValueError(f"invalid scope {scope!r}: use 1-64 of A-Z a-z 0-9 . _ - (not starting with a symbol)")
    return scope


_SIG = re.compile(r"[0-9a-f]{64}")


def check_sig(sig: str) -> str:
    """``sig`` unchanged, or ValueError: it is a sha256 hex digest and names a ledger file."""
    if not _SIG.fullmatch(sig):
        raise ValueError(f"invalid sig {sig!r}: want 64 lowercase hex digits (sha256 of the bundle)")
    return sig


class Via(Enum):
    RUN = "run"
    REUSED = "reused"


def parse_via(value: Via | str) -> Via:
    if isinstance(value, Via):
        return value
    try:
        return Via(value)
    except ValueError as exc:
        raise ValueError(f"unsupported via {value!r}") from exc


_TRAILER = re.compile(rf"^{TRAILER_KEY}:\s*(?P<body>\{{.*\}})\s*$", re.MULTILINE)
#: A record that was started (``{``) but never closed, e.g. cut off. Prose naming the key is not one.
_CUT_OFF = re.compile(rf"^{TRAILER_KEY}:[ \t]*\{{(?:.*[^}}\s])?[ \t\r]*$", re.MULTILINE)

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = "JsonScalar | list[JsonValue] | dict[str, JsonValue]"


@dataclass(frozen=True)
class Attestation:
    """Proof that ``gate`` passed on ``tree`` (with ``parents``)."""

    gate: str
    tree: str
    parents: tuple[str, ...]
    lane: str
    key: str = ""
    via: Via = Via.RUN
    secs: int | None = None
    host: str = ""
    at: int = 0
    stamp: str = ""
    scope: str = ""
    sig: str = ""

    @property
    def version(self) -> int:
        if self.sig:
            return SIGNED_VERSION
        return VERSION if self.scope else LEGACY_VERSION

    @classmethod
    def new(
        cls,
        gate: str,
        *,
        tree: str,
        parents: tuple[str, ...] | list[str],
        lane: str,
        key: str = "",
        via: Via | str = Via.RUN,
        secs: int | None = None,
        at: int | None = None,
        host: str | None = None,
        scope: str = "",
        sig: str = "",
    ) -> Attestation:
        """Build and stamp a new attestation (``sig`` needs a ``scope``)."""
        if sig and not scope:
            raise ValueError("a signed (version 3) record needs a scope")
        return cls(
            gate=gate,
            tree=tree,
            parents=tuple(parents),
            lane=lane,
            key=key,
            via=parse_via(via),
            secs=secs,
            host=host_label() if host is None else host,
            at=int(time.time()) if at is None else at,
            scope=check_scope(scope) if scope else "",
            sig=check_sig(sig) if sig else "",
        ).sealed()

    def body(self) -> dict[str, JsonValue]:
        body: dict[str, JsonValue] = {
            "v": self.version,
            "gate": self.gate,
            "tree": self.tree,
            "parents": list(self.parents),
            "lane": self.lane,
            "key": self.key,
            "via": self.via.value,
            "secs": self.secs,
            "host": self.host,
            "at": self.at,
        }
        if self.scope:
            body["scope"] = self.scope
        if self.sig:
            body["sig"] = self.sig
        return body

    def compute_stamp(self) -> str:
        canonical = json.dumps(self.body(), sort_keys=True, separators=(",", ":"))
        payload = f"{self.tree}\n{','.join(self.parents)}\n{canonical}"
        return hashlib.sha256(payload.encode()).hexdigest()[:STAMP_HEX]

    def sealed(self) -> Attestation:
        """Return a copy with a freshly computed stamp."""
        return replace(self, stamp=self.compute_stamp())

    @property
    def intact(self) -> bool:
        """True when the stamp matches the record (nothing was edited)."""
        return bool(self.stamp) and self.stamp == self.compute_stamp()

    def to_json(self) -> str:
        body = self.body()
        body["stamp"] = self.stamp
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def to_trailer(self) -> str:
        return f"{TRAILER_KEY}: {self.to_json()}"

    @classmethod
    def from_json(cls, text: str) -> Attestation:
        raw: object = json.loads(text)
        if not isinstance(raw, Mapping):
            raise ValueError("attestation is not a JSON object")
        return cls._from_raw(cast(Mapping[object, object], raw))

    @classmethod
    def _from_raw(cls, raw: Mapping[object, object]) -> Attestation:
        strings = ("gate", "tree", "lane", "key", "via", "host", "stamp")
        scope, sig = _scope_and_sig(raw)
        values: dict[str, str] = {}

        for name in strings:
            value = raw.get(name)
            if not isinstance(value, str):
                raise ValueError(f"field {name!r} must be a string")
            values[name] = value
        parents = raw.get("parents")
        if not isinstance(parents, list) or not all(isinstance(p, str) for p in parents):  # pyright: ignore[reportUnknownVariableType]
            raise ValueError("field 'parents' must be a list of strings")
        at = raw.get("at")
        if type(at) is not int:
            raise ValueError("field 'at' must be an integer")
        secs = raw.get("secs")
        if secs is not None and type(secs) is not int:
            raise ValueError("field 'secs' must be an integer or null")
        return cls(
            gate=values["gate"],
            tree=values["tree"],
            parents=tuple(str(p) for p in parents),  # pyright: ignore[reportUnknownArgumentType, reportUnknownVariableType]
            lane=values["lane"],
            key=values["key"],
            via=parse_via(values["via"]),
            secs=secs,
            host=values["host"],
            at=at,
            stamp=values["stamp"],
            scope=scope,
            sig=sig,
        )


def _scope_and_sig(raw: Mapping[object, object]) -> tuple[str, str]:
    """The version-dependent fields: ``scope`` (v2, v3) and ``sig`` (v3)."""
    version = raw.get("v")
    if type(version) is not int or version not in (LEGACY_VERSION, VERSION, SIGNED_VERSION):
        raise ValueError(f"unsupported version {version!r}")
    scope = raw.get("scope", "")
    if not isinstance(scope, str) or bool(scope) != (version != LEGACY_VERSION):
        raise ValueError("field 'scope' must be a non-empty string in versions 2 and 3 and absent in version 1")
    if scope:
        check_scope(scope)
    sig = raw.get("sig", "")
    if not isinstance(sig, str) or bool(sig) != (version == SIGNED_VERSION):
        raise ValueError("field 'sig' must be a non-empty string in version 3 and absent otherwise")
    if sig:
        check_sig(sig)
    return scope, sig


@dataclass(frozen=True)
class Trailers:
    """Every ``Ci-Attestation`` trailer in one commit message."""

    attestations: tuple[Attestation, ...]
    malformed: tuple[str, ...]

    @classmethod
    def parse(cls, message: str) -> Trailers:
        good: list[Attestation] = []
        bad = [f"malformed {TRAILER_KEY} trailer: the record is cut off" for _ in _CUT_OFF.finditer(message)]
        for match in _TRAILER.finditer(message):
            try:
                good.append(Attestation.from_json(match.group("body")))
            except (ValueError, json.JSONDecodeError) as exc:
                bad.append(f"malformed {TRAILER_KEY} trailer: {exc}")
        return cls(tuple(good), tuple(bad))


def strip(message: str) -> str:
    """Remove every attestation trailer, keeping the rest of the message."""
    kept = [line for line in message.rstrip("\n").splitlines() if not line.startswith(f"{TRAILER_KEY}:")]
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept) + "\n"


def append(message: str, attestations: list[Attestation] | tuple[Attestation, ...]) -> str:
    """Replace the trailers of ``message`` for the given gates, keep the others.

    Trailers for gates not in ``attestations`` are preserved, so lanes can be
    attested one at a time.
    """
    replaced = {a.gate for a in attestations}
    existing = [a for a in Trailers.parse(message).attestations if a.gate not in replaced]
    body = strip(message).rstrip("\n")
    merged = sorted([*existing, *attestations], key=lambda a: a.gate)
    lines = [a.to_trailer() for a in merged]
    sep = "\n" if _ends_in_trailer_block(body) else "\n\n"
    return body + sep + "\n".join(lines) + "\n" if lines else body + "\n"


_TRAILER_LINE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*: ")


def _ends_in_trailer_block(body: str) -> bool:
    paragraphs = body.split("\n\n")
    if len(paragraphs) < 2:
        return False
    return all(_TRAILER_LINE.match(line) for line in paragraphs[-1].splitlines())
