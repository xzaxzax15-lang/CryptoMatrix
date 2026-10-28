"""LEGACY/تعليمي فقط: 3DES (Triple DES) ECB — مفتاح 24 بايت بالضبط.
مكسور الأمان بحجم كتلة/فعالية 112-bit — درس تاريخي مع تحذير إلزامي."""
from Crypto.Cipher import DES3
from Crypto.Util.Padding import pad, unpad

from utils.errors import (AuthenticationFailedError, InvalidHexError,
                          InvalidKeyError)
from utils.validation import require_text, validate_hex

BLOCK = 8
KEY_LEN = 24


def _key_bytes(key):
    kb = (key or "").encode("utf-8")
    if len(kb) != KEY_LEN:            # 24 بايتًا — غير ASCII يعد أكثر
        raise InvalidKeyError("error.des3_key")
    return kb


def triple_des_encrypt(text, key):
    require_text(text)
    try:
        cipher = DES3.new(_key_bytes(key), DES3.MODE_ECB)
    except ValueError as e:           # مفاتيح EDE الضعيفة/المتناظرة
        raise InvalidKeyError("error.des3_weak") from e
    return cipher.encrypt(pad(text.encode("utf-8"), BLOCK)).hex()


def triple_des_decrypt(hex_text, key):
    require_text(hex_text)
    raw = bytes.fromhex(validate_hex(hex_text))
    if len(raw) % BLOCK:
        raise InvalidHexError()
    try:
        cipher = DES3.new(_key_bytes(key), DES3.MODE_ECB)
    except ValueError as e:
        raise InvalidKeyError("error.des3_weak") from e
    try:
        return unpad(cipher.decrypt(raw), BLOCK).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise AuthenticationFailedError() from None
