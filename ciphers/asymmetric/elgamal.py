"""ElGamal التعليمي (هجين): تغليف مفتاح AES-256 عشوائي على زمرة أولي آمن
p = 2q+1 ثم AES-256-GCM للبيانات. الحاوية:
[MAGIC CGE1][VER][LEN2 c1][c1][LEN2 c2][c2][NONCE12] + CT + TAG(16)
المفاتيح بصيغة PEM-style تحمل JSON(p,g,y[,x]) مرمز Base64.
تنبيه: كتب ElGamal الخام textbook-غير مقاوم لـ CCA — هذا النسخة موثقة بـGCM."""
import base64
import json
import os
import re

from Crypto.Util.number import getPrime, isPrime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyInputError, InvalidPemError, NotUtf8Error)
from utils.validation import validate_base64_strict

MAGIC = b"CGE1"
VERSION = 1
NONCE_SIZE = 12
KEY_BITS = 1024                  # تعليمي؛ 2048 أبطأ توليدًا لكن متاح


def _generate_safe_prime(bits):
    """p = 2q+1 حيث q أولي — زمرة أولية الترتيب."""
    while True:
        q = getPrime(bits - 1)
        p = 2 * q + 1
        if isPrime(p):
            return p, q


def _find_generator(p, q):
    """مولد للزمرة الفرعية من الرتبة q."""
    for g in (2, 3, 5, 6, 7, 11, 12, 13, 17, 21):
        if pow(g, q, p) == 1 and pow(g, 2, p) != 1:
            return g
    raise InvalidPemError(kind="elgamal")           # لن يحدث عمليًا


def generate_key_pair(bits=KEY_BITS):
    """يعيد (private_text, public_text) بصيغة PEM-style."""
    p, q = _generate_safe_prime(bits)
    g = _find_generator(p, q)
    x = int.from_bytes(os.urandom(32), "big") % (q - 1) + 1
    y = pow(g, x, p)
    priv = _wrap({"p": p, "g": g, "y": y, "x": x}, "ELGAMAL PRIVATE KEY")
    pub = _wrap({"p": p, "g": g, "y": y}, "ELGAMAL PUBLIC KEY")
    return priv, pub


def _wrap(obj, label):
    body = base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + \
        f"\n-----END {label}-----\n"


def _unwrap(text, label, want_private):
    pattern = rf"-----BEGIN {label}-----(.*?)-----END {label}-----"
    m = re.search(pattern, text or "", re.S)
    if not m:
        raise InvalidPemError(kind="elgamal " + label.split()[1].lower())
    try:
        body = base64.b64decode("".join(m.group(1).split()))
        obj = json.loads(body)
        p, g, y = int(obj["p"]), int(obj["g"]), int(obj["y"])
        if want_private:
            return p, g, y, int(obj["x"])
        if pow(g, 2, p) == 1 or not 1 < y < p:
            raise ValueError
        return p, g, y
    except (KeyError, ValueError, TypeError):
        raise InvalidPemError(kind="elgamal") from None


def load_public(text):
    return _unwrap(text, "ELGAMAL PUBLIC KEY", False)


def load_private(text):
    p, g, y, x = _unwrap(text, "ELGAMAL PRIVATE KEY", True)
    if not 0 < x < p or pow(g, x, p) != y:
        raise InvalidPemError(kind="elgamal")
    return p, g, y, x


def encrypt_bytes(data, public_text):
    p, g, y = load_public(public_text)
    q = (p - 1) // 2
    session = os.urandom(32)                        # مفتاح محتوى AES
    m = int.from_bytes(session, "big")
    if m >= p:                                       # مستحيل عمليًا (p ≥ 1024 بت)
        raise ContainerFormatError()
    k = int.from_bytes(os.urandom(32), "big") % (q - 1) + 1
    c1 = pow(g, k, p)
    s = pow(y, k, p)
    c2 = (m * s) % p
    nonce = os.urandom(NONCE_SIZE)
    c1b, c2b = c1.to_bytes((c1.bit_length() + 7) // 8, "big"), \
        c2.to_bytes((c2.bit_length() + 7) // 8, "big")
    header = (MAGIC + bytes([VERSION]) + len(c1b).to_bytes(2, "big") + c1b
              + len(c2b).to_bytes(2, "big") + c2b + nonce)
    return header + AESGCM(session).encrypt(nonce, data, header)


def decrypt_bytes(container, private_text):
    p, g, y, x = load_private(private_text)
    fixed = 4 + 1 + 2 + 2
    if len(container) < fixed + NONCE_SIZE + 16 or container[:4] != MAGIC:
        raise ContainerFormatError()
    if container[4] != VERSION:
        raise ContainerFormatError(version=container[4])
    off = 5
    l1 = int.from_bytes(container[off:off + 2], "big"); off += 2
    c1 = int.from_bytes(container[off:off + l1], "big"); off += l1
    l2 = int.from_bytes(container[off:off + 2], "big"); off += 2
    c2 = int.from_bytes(container[off:off + l2], "big"); off += l2
    nonce = container[off:off + NONCE_SIZE]; off += NONCE_SIZE
    header = container[:off]
    s = pow(c1, x, p)
    m = (c2 * pow(s, p - 2, p)) % p
    session = m.to_bytes(32, "big")
    from cryptography.exceptions import InvalidTag
    try:
        return AESGCM(session).decrypt(nonce, container[off:], header)
    except InvalidTag:
        raise AuthenticationFailedError() from None


def encrypt_text(text, public_text):
    if not text:
        raise EmptyInputError()
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"),
                                          public_text)).decode("ascii")


def decrypt_text(token_b64, private_text):
    plain = decrypt_bytes(validate_base64_strict(token_b64), private_text)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
