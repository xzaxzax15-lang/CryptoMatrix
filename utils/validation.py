"""قواعد التحقق الإلزامية — ترفض المدخل المخالف ولا تنظّفه بصمت."""
import base64
import binascii
import math
import re

from .errors import (EmptyInputError, EmptyPasswordError, InvalidBase64Error,
                     InvalidHexError, InvalidKeyError, KeySizeError,
                     WeakPasswordError)

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 256
MIN_RSA_BITS = 2048
RSA_ALLOWED_BITS = (2048, 3072, 4096)


def require_text(value, *, field="text"):
    if value is None or not str(value).strip():
        raise EmptyInputError()
    return value


def require_password(password):
    if not password:
        raise EmptyPasswordError()
    if not (MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH):
        raise WeakPasswordError(min_length=MIN_PASSWORD_LENGTH)
    return password


def require_int(value, lo, hi, *, field="key"):
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise InvalidKeyError("error.key_range", field=field, lo=lo, hi=hi) from None
    if not (lo <= v <= hi):
        raise InvalidKeyError("error.key_range", field=field, lo=lo, hi=hi)
    return v


def require_coprime(key, n):
    if not (1 <= key < n) or math.gcd(key, n) != 1:
        raise InvalidKeyError("error.key_coprime", n=n)
    return key


def validate_base64_strict(text):
    if not text or not text.strip():
        raise InvalidBase64Error()
    try:
        data = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise InvalidBase64Error() from None
    if not data:
        raise InvalidBase64Error()
    return data


def validate_hex(text):
    cleaned = re.sub(r"\s+", "", text or "")
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", cleaned or "x"):
        raise InvalidHexError()
    return cleaned


def validate_permutation(key_text, n):
    parts = [p.strip() for p in (key_text or "").split(",")]
    if len(parts) != n or any(not p.isdigit() for p in parts):
        raise InvalidKeyError("error.perm_invalid", max=n - 1)
    values = [int(p) for p in parts]
    if len(set(values)) != n or min(values) != 0 or max(values) != n - 1:
        raise InvalidKeyError("error.perm_invalid", max=n - 1)
    return values


def validate_rsa_bits(bits):
    if bits not in RSA_ALLOWED_BITS:
        raise KeySizeError("error.key_size_gen",
                           allowed=", ".join(map(str, RSA_ALLOWED_BITS)),
                           minimum=MIN_RSA_BITS)
    return bits