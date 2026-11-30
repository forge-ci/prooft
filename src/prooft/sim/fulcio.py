"""An offline Fulcio: a self-signed test CA that mints Fulcio-shaped certificates from a fake OIDC token.

    fulcio = FakeFulcio.create()
    signer = fulcio.signer(fake_token(repository_owner_id="100", repository_id="200",
                                      job_workflow_ref="acme/app/.github/workflows/ci.yml@refs/heads/main"))
    trust = fulcio.trust_root()          # prooft.signing.LocalCA over the test CA

The token is an unsigned JWT carrying GitHub Actions claims; like the real
Fulcio, ``FakeFulcio`` copies them into the leaf certificate's extensions.
Bundles use the Sigstore bundle v0.3 JSON shape (no transparency log entry).
Needs ``cryptography`` (``prooft[sign]``). For tests only: never trust it.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import datetime
import json
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from prooft.signing import (
    BUNDLE_MEDIA_TYPE,
    GITHUB_ISSUER,
    GITHUB_URL,
    OID_BUILD_SIGNER_URI,
    OID_ISSUER,
    OID_SOURCE_REPOSITORY_DIGEST,
    OID_SOURCE_REPOSITORY_ID,
    OID_SOURCE_REPOSITORY_OWNER_ID,
    OID_SOURCE_REPOSITORY_REF,
    OID_SOURCE_REPOSITORY_URI,
    PAYLOAD_TYPE,
    LocalCA,
    pae,
)

CERT_LIFETIME = datetime.timedelta(minutes=10)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def fake_token(
    *,
    repository_owner_id: str,
    repository_id: str,
    job_workflow_ref: str,
    ref: str = "refs/heads/main",
    issuer: str = GITHUB_ISSUER,
    repository: str = "",
    sha: str = "",
) -> str:
    """An unsigned JWT with the GitHub Actions claims Fulcio reads."""
    claims = {
        "iss": issuer,
        "aud": "sigstore",
        "repository_owner_id": repository_owner_id,
        "repository_id": repository_id,
        "job_workflow_ref": job_workflow_ref,
        "ref": ref,
        "repository": repository,
        "sha": sha,
    }
    return ".".join([_b64url(b'{"alg":"none"}'), _b64url(json.dumps(claims).encode()), ""])


def _claims(token: str) -> dict[str, str]:
    body = token.split(".")[1]
    raw: dict[str, str] = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    return raw


def _utf8(value: str) -> bytes:
    data = value.encode()
    if len(data) < 0x80:
        return bytes([0x0C, len(data)]) + data
    width = (len(data).bit_length() + 7) // 8
    return bytes([0x0C, 0x80 | width]) + len(data).to_bytes(width, "big") + data


def _ext(oid: str, value: str) -> x509.UnrecognizedExtension:
    return x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), _utf8(value))


@dataclass(frozen=True)
class FakeFulcio:
    key: ec.EllipticCurvePrivateKey
    ca: x509.Certificate
    now: float

    @classmethod
    def create(cls, now: float | None = None) -> FakeFulcio:
        """A fresh CA. ``now`` back-dates every certificate it mints (replay tests)."""
        at = time.time() if now is None else now
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prooft fake fulcio")])
        start = datetime.datetime.fromtimestamp(at, datetime.timezone.utc) - datetime.timedelta(days=1)
        ca = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256())
        )
        return cls(key, ca, at)

    @property
    def ca_pem(self) -> bytes:
        return self.ca.public_bytes(serialization.Encoding.PEM)

    def trust_root(self) -> LocalCA:
        return LocalCA(self.ca_pem)

    def mint(self, token: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
        """A ten-minute leaf certificate for ``token``'s identity."""
        claims = _claims(token)
        key = ec.generate_private_key(ec.SECP256R1())
        start = datetime.datetime.fromtimestamp(self.now, datetime.timezone.utc)
        workflow_uri = GITHUB_URL + claims["job_workflow_ref"]
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(self.ca.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + CERT_LIFETIME)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(workflow_uri)]), critical=True)
            .add_extension(_ext(OID_ISSUER, claims["iss"]), critical=False)
            .add_extension(_ext(OID_SOURCE_REPOSITORY_REF, claims["ref"]), critical=False)
            .add_extension(_ext(OID_SOURCE_REPOSITORY_ID, claims["repository_id"]), critical=False)
            .add_extension(_ext(OID_SOURCE_REPOSITORY_OWNER_ID, claims["repository_owner_id"]), critical=False)
            .add_extension(_ext(OID_BUILD_SIGNER_URI, workflow_uri), critical=False)
            .add_extension(_ext(OID_SOURCE_REPOSITORY_URI, GITHUB_URL + claims["repository"]), critical=False)
            .add_extension(_ext(OID_SOURCE_REPOSITORY_DIGEST, claims["sha"]), critical=False)
            .sign(self.key, hashes.SHA256())
        )
        return key, cert

    def signer(self, token: str) -> FakeSigner:
        return FakeSigner(self, token)


@dataclass(frozen=True)
class FakeSigner:
    fulcio: FakeFulcio
    token: str

    def sign(self, statement: bytes) -> bytes:
        key, cert = self.fulcio.mint(self.token)
        sig = key.sign(pae(PAYLOAD_TYPE, statement), ec.ECDSA(hashes.SHA256()))
        bundle: dict[str, object] = {
            "mediaType": BUNDLE_MEDIA_TYPE,
            "verificationMaterial": {
                "certificate": {"rawBytes": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()},
                "tlogEntries": [],
            },
            "dsseEnvelope": {
                "payload": base64.b64encode(statement).decode(),
                "payloadType": PAYLOAD_TYPE,
                "signatures": [{"sig": base64.b64encode(sig).decode(), "keyid": ""}],
            },
        }
        return json.dumps(bundle, sort_keys=True).encode()
