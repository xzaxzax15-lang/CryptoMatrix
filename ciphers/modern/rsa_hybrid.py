"""RSA الهجينة: RSA-OAEP-SHA256 يغلّف مفتاح AES-256 عشوائي فقط،
والبيانات تُشفَّر كاملة بـ AES-256-GCM. لا يُشفَّر أي محتوى مباشرة بـ RSA."""
import base64
import hashlib
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa as _rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyInputError, InvalidPemError, KeySizeError,
                          NotUtf8Error)
from utils.validation import MIN_RSA_BITS, validate_base64_strict, validate_rsa_bits

MAGIC = b"CGR1"
VERSION = 1
WRAP_RSA_OAEP_SHA256 = 1
CONTENT_AES_256_GCM = 1
NONCE_SIZE = 12
ALLOWED_BITS = (2048, 3072, 4096)
_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


def generate_key_pair(bits=2048):
    """يعيد (private_pem, public_pem) نصًا. المفتاح الخاص لا يُكتب على القرص."""
    validate_rsa_bits(bits)
    priv = _rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv_pem = priv.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv_pem.decode("ascii"), pub_pem.decode("ascii")


def load_public_key(pem_text):
    try:
        key = serialization.load_pem_public_key((pem_text or "").encode("utf-8"))
    except Exception:
        raise InvalidPemError(kind="public") from None
    if not isinstance(key, _rsa.RSAPublicKey):
        raise InvalidPemError(kind="public")
    if key.key_size < MIN_RSA_BITS:
        raise KeySizeError(actual=key.key_size,
                           allowed=", ".join(map(str, ALLOWED_BITS)),
                           minimum=MIN_RSA_BITS)
    return key


def load_private_key(pem_text):
    try:
        key = serialization.load_pem_private_key((pem_text or "").encode("utf-8"),
                                                 password=None)
    except Exception:
        raise InvalidPemError(kind="private") from None
    if not isinstance(key, _rsa.RSAPrivateKey):
        raise InvalidPemError(kind="private")
    if key.key_size < MIN_RSA_BITS:
        raise KeySizeError(actual=key.key_size,
                           allowed=", ".join(map(str, ALLOWED_BITS)),
                           minimum=MIN_RSA_BITS)
    return key


def _fingerprint(public_key):
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).digest()[:8]


def encrypt_bytes(data, public_pem):
    pub = load_public_key(public_pem)
    aes_key = os.urandom(32)                 # مفتاح محتوى جديد لكل عملية
    wrapped = pub.encrypt(aes_key, _OAEP)
    nonce = os.urandom(NONCE_SIZE)
    header = (MAGIC + bytes([VERSION, WRAP_RSA_OAEP_SHA256, CONTENT_AES_256_GCM])
              + _fingerprint(pub) + struct.pack(">H", len(wrapped)) + wrapped
              + bytes([len(nonce)]) + nonce)
    return header + AESGCM(aes_key).encrypt(nonce, data, header)   # الرأس AAD


def decrypt_bytes(container, private_pem):
    priv = load_private_key(private_pem)
    minimum = 4 + 3 + 8 + 2 + 1 + NONCE_SIZE
    if len(container) < minimum or container[:4] != MAGIC:
        raise ContainerFormatError()
    if container[4] != VERSION:
        raise ContainerFormatError(version=container[4])
    off = 7
    off += 8                                            # fingerprint (عرض فقط)
    (wrapped_len,) = struct.unpack(">H", container[off:off + 2]); off += 2
    if len(container) < off + wrapped_len + 1 + NONCE_SIZE:
        raise ContainerFormatError()
    wrapped = container[off:off + wrapped_len]; off += wrapped_len
    if container[off] != NONCE_SIZE:
        raise ContainerFormatError()
    off += 1
    nonce = container[off:off + NONCE_SIZE]; off += NONCE_SIZE
    header = container[:off]
    try:
        aes_key = priv.decrypt(wrapped, _OAEP)
    except ValueError:
        raise AuthenticationFailedError() from None
    try:
        return AESGCM(aes_key).decrypt(nonce, container[off:], header)
    except InvalidTag:
        raise AuthenticationFailedError() from None


def encrypt_text(text, public_pem):
    if not text:
        raise EmptyInputError()
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"), public_pem)).decode("ascii")


def decrypt_text(token_b64, private_pem):
    plain = decrypt_bytes(validate_base64_strict(token_b64), private_pem)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None