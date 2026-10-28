"""LEGACY/تعليمي فقط: RC4 بلا مصادقة — التنفيذ الوحيد (حُذفت النسخة المكررة من main.py)."""
import base64

from utils.errors import AuthenticationFailedError, EmptyKeyError, InvalidKeyError
from utils.validation import require_text, validate_base64_strict

LEGACY_NOTICE = "warn.legacy_rc4"


def _transform(data, key):
    kb = (key or "").encode("utf-8")
    if not kb:
        raise InvalidKeyError("error.empty_key")
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + kb[i % len(kb)]) % 256
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)


def encrypt_text(text, key):
    require_text(text)
    return base64.b64encode(_transform(text.encode("utf-8"), key)).decode("ascii")


def decrypt_text(token_b64, key):
    plain = _transform(validate_base64_strict(token_b64), key)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise AuthenticationFailedError() from None   # RC4 بلا توثيق — مفتاح خاطئ غالبًا


def encrypt_bytes(file_bytes, key):
    return _transform(file_bytes, key)


def decrypt_bytes(file_bytes, key):
    return _transform(file_bytes, key)