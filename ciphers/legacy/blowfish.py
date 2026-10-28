"""LEGACY/تعليمي فقط: Blowfish ECB — كتلة 64-bit (لذا يُعد قديمًا).
المفتاح 4..56 بايت بعد UTF-8؛ حماية بلا مصادقة — تحذير إلزامي."""
from Crypto.Cipher import Blowfish
from Crypto.Util.Padding import pad, unpad

from utils.errors import (AuthenticationFailedError, InvalidHexError,
                          InvalidKeyError)
from utils.validation import require_text, validate_hex

BLOCK = 8
MIN_KEY, MAX_KEY = 4, 56


def _key_bytes(key):
    kb = (key or "").encode("utf-8")
    if not (MIN_KEY <= len(kb) <= MAX_KEY):
        raise InvalidKeyError("error.blowfish_key", lo=MIN_KEY, hi=MAX_KEY)
    return kb


def blowfish_encrypt(text, key):
    require_text(text)
    cipher = Blowfish.new(_key_bytes(key), Blowfish.MODE_ECB)
    return cipher.encrypt(pad(text.encode("utf-8"), BLOCK)).hex()


def blowfish_decrypt(hex_text, key):
    require_text(hex_text)
    raw = bytes.fromhex(validate_hex(hex_text))
    if len(raw) % BLOCK:
        raise InvalidHexError()
    cipher = Blowfish.new(_key_bytes(key), Blowfish.MODE_ECB)
    try:
        return unpad(cipher.decrypt(raw), BLOCK).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise AuthenticationFailedError() from None
