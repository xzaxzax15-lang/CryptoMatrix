"""ECIES (Integrated Encryption Scheme) على منحنيات X25519 / SECP256R1:

ECDH عابر → HKDF-SHA256 → AES-256-GCM. كل عملية تولّد مفتاحًا عابرًا جديدًا
(حماية الهوية الأمامية للرسالة). الحاوية:
[MAGIC CGX1][VER][EPH_LEN][EPH_PUB][SALT16][NONCE12] + CT + TAG(16)
كامل الرأس AAD — أي تعديل يفشل الوسم."""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyInputError, InvalidPemError, NotUtf8Error)
from utils.validation import validate_base64_strict

MAGIC = b"CGX1"
VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
INFO = b"CiphersGateway-ECIES-v1"

CURVES = {"X25519": "x25519", "SECP256R1": "secp256r1"}


def generate_key_pair(curve="X25519"):
    """يعيد (private_pem, public_pem) نصًا."""
    if curve == "X25519":
        priv = X25519PrivateKey.generate()
    elif curve == "SECP256R1":
        priv = ec.generate_private_key(ec.SECP256R1())
    else:
        raise InvalidPemError(kind="curve")
    priv_pem = priv.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv_pem.decode("ascii"), pub_pem.decode("ascii")


def _load_public(pem_text):
    try:
        key = serialization.load_pem_public_key((pem_text or "").encode("utf-8"))
    except Exception:
        raise InvalidPemError(kind="public") from None
    if not isinstance(key, (X25519PublicKey, ec.EllipticCurvePublicKey)):
        raise InvalidPemError(kind="public")
    return key


def _load_private(pem_text):
    try:
        key = serialization.load_pem_private_key((pem_text or "").encode("utf-8"),
                                                 password=None)
    except Exception:
        raise InvalidPemError(kind="private") from None
    if not isinstance(key, (X25519PrivateKey, ec.EllipticCurvePrivateKey)):
        raise InvalidPemError(kind="private")
    return key


def _ephemeral(curve_name):
    return (X25519PrivateKey.generate() if curve_name == "x25519"
            else ec.generate_private_key(ec.SECP256R1()))


def _shared_secret(priv, peer_pub):
    if isinstance(priv, X25519PrivateKey):
        return priv.exchange(peer_pub)
    return priv.exchange(ec.ECDH(), peer_pub)


def _pub_bytes(pub):
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw) \
        if isinstance(pub, X25519PublicKey) else \
        pub.public_bytes(serialization.Encoding.X962,
                         serialization.PublicFormat.UncompressedPoint)


def _pub_from_raw(raw):
    if len(raw) == 32:
        return X25519PublicKey.from_public_bytes(raw)
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def encrypt_bytes(data, public_pem):
    pub = _load_public(public_pem)
    curve_name = ("x25519" if isinstance(pub, X25519PublicKey)
                  else pub.curve.name)
    eph = _ephemeral(curve_name)
    secret = _shared_secret(eph, pub)
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    eph_raw = _pub_bytes(eph.public_key())
    header = MAGIC + bytes([VERSION, len(eph_raw)]) + eph_raw + salt + nonce
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
               info=INFO).derive(secret)
    return header + AESGCM(key).encrypt(nonce, data, header)


def decrypt_bytes(container, private_pem):
    priv = _load_private(private_pem)
    if len(container) < 4 + 2 + 32 + SALT_SIZE + NONCE_SIZE + 16 \
            or container[:4] != MAGIC:
        raise ContainerFormatError()
    if container[4] != VERSION:
        raise ContainerFormatError(version=container[4])
    eph_len = container[5]
    off = 6
    eph_raw = container[off:off + eph_len]; off += eph_len
    if len(eph_raw) != eph_len or eph_len not in (32, 65):
        raise ContainerFormatError()
    salt = container[off:off + SALT_SIZE]; off += SALT_SIZE
    nonce = container[off:off + NONCE_SIZE]; off += NONCE_SIZE
    header = container[:off]
    try:
        peer_pub = _pub_from_raw(eph_raw)
        secret = _shared_secret(priv, peer_pub)
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                   info=INFO).derive(secret)
        return AESGCM(key).decrypt(nonce, container[off:], header)
    except InvalidTag:
        raise AuthenticationFailedError() from None
    except Exception as e:
        raise InvalidPemError(kind="public") from e


def encrypt_text(text, public_pem):
    if not text:
        raise EmptyInputError()
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"),
                                          public_pem)).decode("ascii")


def decrypt_text(token_b64, private_pem):
    plain = decrypt_bytes(validate_base64_strict(token_b64), private_pem)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
