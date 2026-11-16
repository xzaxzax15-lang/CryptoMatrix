"""التوقيع الرقمي والتحقق: Ed25519 و ECDSA (P-256) — سلامة + هوية، لا سرية.
الملخص SHA-256 داخليًا؛ التوقيع بصيغة DER ويعرض Base64."""
import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from utils.errors import (InvalidPemError, SignatureFailedError)
from utils.validation import require_text

ED25519, ECDSA_P256 = "Ed25519", "ECDSA-P256"


def generate_key_pair(kind=ED25519):
    if kind == ECDSA_P256:
        priv = ec.generate_private_key(ec.SECP256R1())
    else:
        priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv_pem.decode("ascii"), pub_pem.decode("ascii")


def _load_private(pem_text, kind):
    try:
        key = serialization.load_pem_private_key((pem_text or "").encode("utf-8"),
                                                 password=None)
    except Exception:
        raise InvalidPemError(kind="private") from None
    if kind == ECDSA_P256 and not isinstance(key, ec.EllipticCurvePrivateKey):
        raise InvalidPemError(kind="private")
    if kind == ED25519 and not isinstance(key, ed25519.Ed25519PrivateKey):
        raise InvalidPemError(kind="private")
    return key


def _load_public(pem_text, kind):
    try:
        key = serialization.load_pem_public_key((pem_text or "").encode("utf-8"))
    except Exception:
        raise InvalidPemError(kind="public") from None
    if kind == ECDSA_P256 and not isinstance(key, ec.EllipticCurvePublicKey):
        raise InvalidPemError(kind="public")
    if kind == ED25519 and not isinstance(key, ed25519.Ed25519PublicKey):
        raise InvalidPemError(kind="public")
    return key


def sign_bytes(data, private_pem, kind=ED25519):
    priv = _load_private(private_pem, kind)
    if kind == ECDSA_P256:
        return priv.sign(data, ec.ECDSA(hashes.SHA256()))
    return priv.sign(data)


def verify_bytes(data, signature_b64, public_pem, kind=ED25519):
    pub = _load_public(public_pem, kind)
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except Exception:
        raise SignatureFailedError() from None
    try:
        if kind == ECDSA_P256:
            pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        else:
            pub.verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        raise SignatureFailedError() from None


def sign_text(text, private_pem, kind=ED25519):
    require_text(text)
    return base64.b64encode(sign_bytes(text.encode("utf-8"), private_pem,
                                       kind)).decode("ascii")


def verify_text(text, signature_b64, public_pem, kind=ED25519):
    require_text(text)
    return verify_bytes(text.encode("utf-8"), signature_b64, public_pem, kind)
