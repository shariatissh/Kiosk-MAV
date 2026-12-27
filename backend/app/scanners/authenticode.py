"""2.17: the Authenticode signature of a Windows program (exe, dll, sys, ocx, efi), really checked, without internet.

What is checked:

* the file is exactly what was signed: its digest (everything but the checksum, the pointer to the signature and the
  signature itself), one signature block at the very end, nothing hidden behind it;
* the signature is right and was made with the certificate it names (RSA of 2048 bits and more, or elliptic curves;
  SHA-256, 384 or 512), a certificate for signing code, issued by the authority whose certificate comes with it;
* the time stamp, in the same way, with a certificate for time stamps.

What cannot be checked here, and what is done about it: whether the authority itself deserves trust, and whether a
certificate was withdrawn meanwhile. There is no list of trusted authorities on a kiosk that would fit code signing.
So nothing is trusted because of a name: an administrator trusts one *publisher as certified by one authority*, taken
from a real file (``Signature.pin``), and a later file must carry the same organisation, certified by the same
authority key, and a time stamp of the same time stamp authority when its certificate has run out (``matches``).
"""

from __future__ import annotations

import hashlib
import struct
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_SIGNATURE = 8 * 1024 * 1024
MAX_CERTS = 40
MIN_RSA_BITS = 2048
_HASHES = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
_RSA = {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"}
_ECDSA = {"1.2.840.10045.2.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"}
SIGNED_DATA = "1.2.840.113549.1.7.2"
SPC_INDIRECT = "1.3.6.1.4.1.311.2.1.4"
TST_INFO = "1.2.840.113549.1.9.16.1.4"
A_CONTENT_TYPE, A_DIGEST = "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4"
U_TIMESTAMP = "1.3.6.1.4.1.311.3.3.1"
# the only additions Windows' own tools make after signing: time stamps (new and old form) and a second signature
U_KNOWN = {U_TIMESTAMP, "1.2.840.113549.1.9.6", "1.3.6.1.4.1.311.2.4.1"}
EKU_CODE, EKU_TIME = "1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.8"


class Bad(ValueError):
    """``code`` for the page: none, damaged, changed, weak, unsupported, certificate."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


# ------------------------------------------------------------------------------------------------ DER
@dataclass
class Node:
    tag: int
    start: int      # of the header
    body: int       # of the contents
    end: int
    data: bytes

    @property
    def value(self) -> bytes:
        return self.data[self.body:self.end]

    @property
    def raw(self) -> bytes:
        return self.data[self.start:self.end]

    def children(self) -> list[Node]:
        if not self.tag & 0x20:
            raise Bad("damaged", "not a constructed value")
        out, pos = [], self.body
        while pos < self.end:
            n = read(self.data, pos, self.end)
            out.append(n)
            pos = n.end
            if len(out) > 1000:
                raise Bad("damaged", "too many values")
        return out

    def oid(self) -> str:
        if self.tag != 6 or not self.value or self.value[-1] & 0x80 or len(self.value) > 40:
            raise Bad("damaged", "not an identifier")
        nums, n = [], 0
        for b in self.value:
            n = n << 7 | b & 0x7F
            if not b & 0x80:
                nums.append(n)
                n = 0
        first = min(nums[0] // 40, 2)
        return ".".join(map(str, [first, nums[0] - 40 * first, *nums[1:]]))


def read(data: bytes, pos: int, end: int) -> Node:
    if pos + 2 > end or data[pos] & 0x1F == 0x1F:
        raise Bad("damaged", "unreadable signature")
    tag, n, body = data[pos], data[pos + 1], pos + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or body + k > end:
            raise Bad("damaged", "unreadable signature")
        n = int.from_bytes(data[body:body + k], "big")
        body += k
    if body + n > end:
        raise Bad("damaged", "the signature is cut off")
    return Node(tag, pos, body, body + n, data)


def _want(nodes: list[Node], i: int, tag: int) -> Node:
    if i >= len(nodes) or nodes[i].tag != tag:
        raise Bad("damaged", "the signature is not in the expected form")
    return nodes[i]


def _hash_name(alg: Node) -> str:
    name = _HASHES.get(_want(alg.children(), 0, 6).oid())
    if name is None:
        raise Bad("weak", "the signature uses an old or unknown digest (SHA-1 or MD5)")
    return name


# ------------------------------------------------------------------------------------------------ signed messages
@dataclass
class Signed:
    signer: Any                    # x509 certificates
    issuer: Any
    content: bytes                 # what was signed (the value inside the envelope)
    signature: bytes
    unsigned: dict[str, list[Node]] = field(default_factory=dict)
    others: list[Any] = field(default_factory=list)


def _verify_key(key: Any, sig: bytes, data: bytes, hash_name: str, alg: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    h = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}[hash_name]
    try:
        if isinstance(key, rsa.RSAPublicKey) and alg in _RSA:
            if key.key_size < MIN_RSA_BITS:
                raise Bad("weak", "the signing key is too short")
            key.verify(sig, data, padding.PKCS1v15(), h)
        elif isinstance(key, ec.EllipticCurvePublicKey) and alg in _ECDSA:
            key.verify(sig, data, ec.ECDSA(h))
        else:
            raise Bad("unsupported", "the signature uses a method this kiosk does not check")
    except InvalidSignature:
        raise Bad("changed", "the signature is not right") from None


def _eku(cert: Any) -> set[str]:
    from cryptography import x509

    try:
        return {o.dotted_string for o in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value}
    except (x509.ExtensionNotFound, ValueError):
        return set()


def _is_ca(cert: Any) -> bool:
    from cryptography import x509

    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except (x509.ExtensionNotFound, ValueError):
        return False


def _find_issuer(cert: Any, pool: list[Any]) -> Any:
    from cryptography.exceptions import InvalidSignature

    for c in pool:
        if c.subject == cert.issuer and _is_ca(c):
            try:
                cert.verify_directly_issued_by(c)
                return c
            except (InvalidSignature, ValueError, TypeError):
                continue
    raise Bad("certificate", "the certificate of the issuing authority is not in the file")


def signed_message(der: bytes, content_type: str, usage: str) -> Signed:
    """Checks one CMS "signed data" message completely (one signer, signed attributes)."""
    from cryptography import x509

    top = read(der, 0, len(der))
    outer = top.children()
    if _want(outer, 0, 6).oid() != SIGNED_DATA:
        raise Bad("damaged", "not a signature")
    sd = _want(_want(outer, 1, 0xA0).children(), 0, 0x30).children()
    encap = _want(sd, 2, 0x30).children()
    if _want(encap, 0, 6).oid() != content_type:
        raise Bad("damaged", "the signature is for something else")
    inner = _want(_want(encap, 1, 0xA0).children(), 0, 0x04 if content_type == TST_INFO else 0x30)
    certs: list[Any] = []
    infos: Node | None = None
    for n in sd[3:]:
        if n.tag == 0xA0:
            for c in n.children()[:MAX_CERTS]:
                if c.tag == 0x30:
                    try:
                        certs.append(x509.load_der_x509_certificate(c.raw))
                    except ValueError as exc:
                        raise Bad("damaged", "unreadable certificate") from exc
        elif n.tag == 0x31:
            infos = n
    signers = infos.children() if infos else []
    if len(signers) != 1:
        raise Bad("unsupported", "not exactly one signer")
    si = _want(signers, 0, 0x30).children()
    who = _want(si, 1, 0x30).children()
    serial = int.from_bytes(_want(who, 1, 0x02).value, "big", signed=True)
    leaf = next((c for c in certs if c.serial_number == serial and c.issuer.public_bytes() == who[0].raw), None)
    if leaf is None:
        raise Bad("certificate", "the certificate of the signer is not in the file")
    hash_name = _hash_name(_want(si, 2, 0x30))
    attrs = _want(si, 3, 0xA0)
    signed_attrs = {}
    for a in attrs.children():
        kv = a.children()
        signed_attrs[_want(kv, 0, 6).oid()] = _want(kv, 1, 0x31).children()
    if len(signed_attrs) != len(attrs.children()):
        raise Bad("damaged", "an attribute twice")
    if _want(signed_attrs.get(A_CONTENT_TYPE, []), 0, 6).oid() != content_type:
        raise Bad("damaged", "the signature is for something else")
    if _want(signed_attrs.get(A_DIGEST, []), 0, 0x04).value != hashlib.new(hash_name, inner.value).digest():
        raise Bad("changed", "the signed text was changed")
    alg = _want(_want(si, 4, 0x30).children(), 0, 6).oid()
    sig = _want(si, 5, 0x04).value
    _verify_key(leaf.public_key(), sig, b"\x31" + attrs.raw[1:], hash_name, alg)
    if usage not in _eku(leaf):
        raise Bad("certificate", "the certificate is not for this purpose")
    unsigned: dict[str, list[Node]] = {}
    if len(si) > 6 and si[6].tag == 0xA1:
        for a in si[6].children():
            kv = a.children()
            oid = _want(kv, 0, 6).oid()
            if usage == EKU_CODE and oid not in U_KNOWN:  # nothing protects these: text for an installer could hide here
                raise Bad("unsupported", "something unknown was added to the signature")
            unsigned.setdefault(oid, []).extend(_want(kv, 1, 0x31).children())
    others = [c for c in certs if c is not leaf]
    return Signed(leaf, _find_issuer(leaf, others), inner.value, sig, unsigned, others)


# ------------------------------------------------------------------------------------------------ the program file
def _pe(path: Path) -> tuple[bytes, Any]:
    """(the signature block, a function: digest name -> digest of the file)."""
    size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(4096)
        if len(head) < 256 or head[:2] != b"MZ":
            raise Bad("none", "not a Windows program")
        pe = struct.unpack_from("<I", head, 60)[0]
        if pe + 24 + 160 > len(head) or head[pe:pe + 4] != b"PE\0\0":
            raise Bad("none", "not a Windows program")
        opt = pe + 24
        magic = struct.unpack_from("<H", head, opt)[0]
        dirs = opt + {0x10B: 96, 0x20B: 112}.get(magic, 0)
        if dirs == opt or struct.unpack_from("<I", head, dirs - 4)[0] < 5:
            raise Bad("none", "no signature")
        entry = dirs + 32
        off, length = struct.unpack_from("<II", head, entry)
        if not off and not length:
            raise Bad("none", "no signature")
        if off + length != size or off < entry + 8 or length < 16 or length > MAX_SIGNATURE:
            raise Bad("changed", "there is something after the signature, or it is cut off")
        fh.seek(off)
        table = fh.read(length)
    cert_len, rev, kind = struct.unpack_from("<IHH", table, 0)
    if kind != 2 or rev != 0x0200 or not 8 < cert_len <= length or length - cert_len >= 8:
        raise Bad("unsupported", "more than one signature block")
    der = table[8:]
    msg = read(der, 0, len(der))
    if len(der) - msg.end >= 16 or der[msg.end:].strip(b"\0"):
        raise Bad("changed", "there is something hidden behind the signature")

    def digest(name: str) -> bytes:
        h = hashlib.new(name)
        with path.open("rb") as f:
            for a, b in ((0, opt + 64), (opt + 68, entry), (entry + 8, off)):
                f.seek(a)
                left = b - a
                while left > 0:
                    chunk = f.read(min(left, 1024 * 1024))
                    if not chunk:
                        raise Bad("damaged", "the file is cut off")
                    h.update(chunk)
                    left -= len(chunk)
        return h.digest()

    return msg.raw, digest


@dataclass
class Signature:
    state: str                      # valid | none | damaged | changed | weak | unsupported | certificate
    message: str = ""
    publisher: str = ""
    country: str = ""
    registration: str = ""          # the organisation's register number, in extended certificates
    issuer: str = ""
    issuer_key: str = ""
    valid_from: str = ""
    valid_until: str = ""
    signed_at: str = ""             # from a checked time stamp
    time_authority: str = ""
    time_key: str = ""
    known: bool = False             # the authority leads to a root certificate of this computer's own list

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    @property
    def pin(self) -> dict[str, str]:
        """What an administrator trusts when they say "trust this publisher"."""
        return {k: getattr(self, k) for k in ("publisher", "country", "registration", "issuer", "issuer_key", "time_authority", "time_key")}


def _attr(name: Any, dotted: str) -> str:
    from cryptography.x509 import ObjectIdentifier

    a = name.get_attributes_for_oid(ObjectIdentifier(dotted))
    return str(a[0].value)[:200] if len(a) == 1 else ""


def _title(name: Any) -> str:
    return _attr(name, "2.5.4.3") or _attr(name, "2.5.4.10") or name.rfc4514_string()[:200]


def _key_id(cert: Any) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return hashlib.sha256(cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()


ROOTS = Path("/etc/ssl/certs/ca-certificates.crt")
_roots: dict[str, Any] = {}


def _known(cert: Any, pool: list[Any]) -> bool:
    """Whether the authority leads to a root this computer knows (its list is made for web sites, so "no" is common
    and only means "not confirmed here")."""
    from cryptography import x509

    if not _roots:
        try:
            blocks = ROOTS.read_bytes().split(b"-----END CERTIFICATE-----")[:-1]
        except OSError:
            blocks = []
        with warnings.catch_warnings():  # a few old roots break small rules; that is not this check's business
            warnings.simplefilter("ignore")
            for b in blocks:
                try:
                    c = x509.load_pem_x509_certificate(b + b"-----END CERTIFICATE-----\n")
                    _roots.setdefault(c.subject.rfc4514_string(), []).append(c)
                except ValueError:
                    continue
        _roots.setdefault("", [])
    for _ in range(6):
        if any(_key_id(r) == _key_id(cert) for r in _roots.get(cert.subject.rfc4514_string(), [])):
            return True
        try:
            cert = _find_issuer(cert, [*pool, *_roots.get(cert.issuer.rfc4514_string(), [])])
        except Bad:
            return False
    return False


def _iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _time_stamp(sig: Signed) -> tuple[datetime, Any] | None:
    """The time of a complete, correct time stamp, and its authority; None when there is none that can be used."""
    for tok in sig.unsigned.get(U_TIMESTAMP, [])[:2]:
        try:
            ts = signed_message(tok.raw, TST_INFO, EKU_TIME)
            info = read(ts.content, 0, len(ts.content)).children()
            imprint = _want(info, 2, 0x30).children()
            if _want(imprint, 1, 0x04).value != hashlib.new(_hash_name(_want(imprint, 0, 0x30)), sig.signature).digest():
                continue
            text = _want(info, 4, 0x18).value.decode("ascii")
            when = datetime.strptime(text.rstrip("Z").split(".")[0], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
            if ts.signer.not_valid_before_utc <= when <= ts.signer.not_valid_after_utc:
                return when, ts.issuer
        except (Bad, ValueError, IndexError):
            continue
    return None


def verify(path: Path) -> Signature:
    """Never raises for a strange file; ``state`` says what is wrong."""
    try:
        der, digest = _pe(path)
        sig = signed_message(der, SPC_INDIRECT, EKU_CODE)
        parts = _seq(sig.content)
        alg_digest = _want(parts, 1, 0x30).children()
        name = _hash_name(_want(alg_digest, 0, 0x30))
        if _want(alg_digest, 1, 0x04).value != digest(name):
            raise Bad("changed", "the program was changed after it was signed")
        c = sig.signer
        out = Signature("valid", publisher=_attr(c.subject, "2.5.4.10") or _attr(c.subject, "2.5.4.3"), country=_attr(c.subject, "2.5.4.6"),
                        registration=_attr(c.subject, "2.5.4.5"), issuer=_title(sig.issuer.subject), issuer_key=_key_id(sig.issuer),
                        valid_from=_iso(c.not_valid_before_utc), valid_until=_iso(c.not_valid_after_utc))
        if not out.publisher:
            raise Bad("certificate", "the certificate names no publisher")
        out.known = _known(sig.issuer, sig.others)
        if ts := _time_stamp(sig):
            out.signed_at, out.time_authority, out.time_key = _iso(ts[0]), _title(ts[1].subject), _key_id(ts[1])
        return out
    except Bad as exc:
        return Signature(exc.code, str(exc))
    except Exception as exc:  # whatever a hostile file makes the libraries say: it is not a correct signature
        return Signature("damaged", f"{exc.__class__.__name__}: {exc}"[:200])


def _seq(contents: bytes) -> list[Node]:
    out, pos = [], 0
    while pos < len(contents):
        n = read(contents, pos, len(contents))
        out.append(n)
        pos = n.end
    return out


def matches(sig: Signature, pin: dict[str, str], now: datetime | None = None) -> bool:
    """Whether a checked signature is by the trusted publisher ``pin``, and was made while its certificate was good."""
    if sig.state != "valid" or not pin.get("issuer_key"):
        return False
    if any(getattr(sig, k) != pin.get(k, "") for k in ("publisher", "country", "registration", "issuer_key")):
        return False
    moment = _iso(now or datetime.now(timezone.utc))
    if sig.valid_from <= moment <= sig.valid_until:
        return True
    return bool(sig.signed_at and pin.get("time_key") and sig.time_key == pin["time_key"] and sig.valid_from <= sig.signed_at <= sig.valid_until
                and sig.signed_at <= moment)
