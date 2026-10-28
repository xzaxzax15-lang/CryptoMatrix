"""LEGACY/تعليمي فقط: DES-ECB مكسور عمليًا — درس تاريخي مع تحذير إلزامي بالواجهة."""
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

from utils.errors import AuthenticationFailedError, InvalidHexError, InvalidKeyError
from utils.validation import require_text, validate_hex

LEGACY_NOTICE = "warn.legacy_des"
BLOCK = 8


def _key_bytes(key):
    kb = (key or "").encode("utf-8")
    if len(kb) != BLOCK:      # 8 بايتات — الحروف غير ASCII تعد أكثر من بايت
        raise InvalidKeyError("error.des_key")
    return kb


def des_encrypt(text, key):
    require_text(text)
    cipher = DES.new(_key_bytes(key), DES.MODE_ECB)
    return cipher.encrypt(pad(text.encode("utf-8"), BLOCK)).hex()


def des_decrypt(hex_text, key):
    require_text(hex_text)
    raw = bytes.fromhex(validate_hex(hex_text))
    if len(raw) % BLOCK:
        raise InvalidHexError()
    cipher = DES.new(_key_bytes(key), DES.MODE_ECB)
    try:
        return unpad(cipher.decrypt(raw), BLOCK).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise AuthenticationFailedError() from None