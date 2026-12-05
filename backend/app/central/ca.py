"""2.5: the central console's internal certificate authority (mutual TLS between console and devices).

Files, in ``<config dir>/central/`` (``/etc/kiosk-mav/central`` on an appliance, created by root's installer
with ``python -m backend.app.manage central-init``):

* ``ca.crt``            the console's own root CA (ECDSA P-256, 10 years). Devices pin it by its SHA-256;
* ``ca.key``            its private key, encrypted with a key derived from the vault key (systemd credential);
* ``agent-server.crt/.key``  the certificate nginx shows on the agent port. Its only name is
  ``AGENT_SERVER_NAME`` (devices check that name through SNI, not the console's IP address, so a new address
  never needs a new certificate) and it may only serve (EKU serverAuth);
* ``agent-secret`` / ``nginx-agent.conf``  a random value nginx adds to every agent request, so the
  application trusts nginx's "client certificate verified" headers only from nginx's agent port.

Device certificates: CN = the device id, one DNS name ``<id>.device.kiosk-mav.internal``, EKU clientAuth only
(so a device certificate can never pose as the console), valid ``central.device_cert_days``.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from backend.app.config import get_config_manager

AGENT_SERVER_NAME = "central.kiosk-mav.internal"
DEVICE_DOMAIN = "device.kiosk-mav.internal"
CA_DAYS = 3650
SERVER_DAYS = 3650


class CAError(RuntimeError):
    pass


def central_dir() -> Path:
    return get_config_manager().config_path.parent / "central"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _vault_passphrase() -> bytes | None:
    """A passphrase for the CA key derived from the vault key (None without one, e.g. a developer machine)."""
    cm = get_config_manager()
    key_path = cm._secrets_key_path()
    if key_path is None or not key_path.exists():
        return None
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    material = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"kiosk-mav-central",
                    info=b"ca-key").derive(key_path.read_bytes().strip())
    return base64.b64encode(material)


def _write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{secrets.token_hex(3)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    tmp.replace(path)


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def is_initialised() -> bool:
    d = central_dir()
    return all((d / n).exists() for n in ("ca.crt", "ca.key", "agent-server.crt", "agent-server.key", "agent-secret"))


def init(force: bool = False) -> dict[str, str]:
    """Creates the CA, the agent-port certificate and the nginx secret once (idempotent). Run by root."""
    d = central_dir()
    d.mkdir(parents=True, exist_ok=True)
    if is_initialised() and not force:
        return {"status": "exists", "fingerprint": ca_fingerprint()}
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kiosk-MAV"),
                      x509.NameAttribute(NameOID.COMMON_NAME, f"Kiosk-MAV central CA {secrets.token_hex(4)}")])
    now = _now()
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
          .not_valid_after(now + timedelta(days=CA_DAYS))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    pw = _vault_passphrase()
    enc: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(pw) if pw else serialization.NoEncryption())
    _write(d / "ca.key", ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc), 0o640)
    _write(d / "ca.crt", ca.public_bytes(serialization.Encoding.PEM), 0o644)

    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv = (x509.CertificateBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, AGENT_SERVER_NAME)]))
           .issuer_name(ca.subject).public_key(srv_key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=SERVER_DAYS))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(AGENT_SERVER_NAME)]), critical=False)
           .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
           .sign(ca_key, hashes.SHA256()))
    # nginx's master process (root) reads these; the key is never readable by other users
    _write(d / "agent-server.key", srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()), 0o600)
    _write(d / "agent-server.crt", srv.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM), 0o644)
    secret = secrets.token_hex(32)
    _write(d / "agent-secret", secret.encode("ascii"), 0o640)
    _write(d / "nginx-agent.conf", f'set $kmav_agent_secret "{secret}";\n'.encode("ascii"), 0o600)
    return {"status": "created", "fingerprint": fingerprint(ca)}


def ca_cert() -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate((central_dir() / "ca.crt").read_bytes())
    except (OSError, ValueError) as exc:
        raise CAError("the central CA is not set up (python -m backend.app.manage central-init)") from exc


def ca_pem() -> str:
    return ca_cert().public_bytes(serialization.Encoding.PEM).decode("ascii")


def ca_fingerprint() -> str:
    return fingerprint(ca_cert())


def _ca_key() -> ec.EllipticCurvePrivateKey:
    try:
        data = (central_dir() / "ca.key").read_bytes()
    except OSError as exc:
        raise CAError("the central CA key is missing") from exc
    pw = _vault_passphrase() if b"ENCRYPTED" in data else None
    key = serialization.load_pem_private_key(data, password=pw)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise CAError("the central CA key is not an EC key")
    return key


def agent_secret() -> str:
    try:
        return (central_dir() / "agent-secret").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def sign_device_csr(csr_pem: str, device_id: str, days: int) -> x509.Certificate:
    """Issues a client certificate for ``device_id`` from a CSR. The device keeps its private key."""
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise CAError("the certificate request is not valid") from exc
    if not csr.is_signature_valid:
        raise CAError("the certificate request's signature is not valid")
    pub = csr.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name not in ("secp256r1", "secp384r1"):
        raise CAError("devices must use an ECDSA P-256 or P-384 key")
    ca = ca_cert()
    key = _ca_key()
    now = _now()
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kiosk-MAV device"),
                                     x509.NameAttribute(NameOID.COMMON_NAME, device_id)]))
            .issuer_name(ca.subject).public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{device_id}.{DEVICE_DOMAIN}")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return cert


def cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def verify_device_cert(escaped_pem: str) -> x509.Certificate:
    """The client certificate nginx passed (``$ssl_client_escaped_cert``): issued by our CA, in date, a client
    certificate. nginx already checked that the peer holds its private key."""
    try:
        cert = x509.load_pem_x509_certificate(unquote(escaped_pem).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise CAError("no valid client certificate") from exc
    ca = ca_cert()
    try:
        cert.verify_directly_issued_by(ca)
    except Exception as exc:
        raise CAError("the client certificate was not issued by this console") from exc
    now = _now()
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise CAError("the client certificate is out of date")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise CAError("the client certificate has no purpose") from exc
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise CAError("the certificate is not a device certificate")
    return cert


def cert_device_id(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else ""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
