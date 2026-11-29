"""اللوحة لمرة واحدة (One-Time Pad) — الشفرة المثالية نظريًا (Shannon 1949):
XOR بمفتاح عشوائي بنفس طول الرسالة يُستخدم مرة واحدة فقط.
الناتج Hex. الضمانة مشروطة بثلاث قواعد نصّها التحذير في الواجهة:
عشوائي حقيقي — لا يُعاد استخدام اللوحة أبدًا — تُدمر بعد الاستخدام."""
import base64
import os

from utils.errors import (EmptyInputError, InvalidHexError, NotUtf8Error)
from utils.validation import require_text, validate_hex


def generate_pad(length_bytes: int) -> str:
    """لوحة عشوائية حقيقية (os.urandom) بصيغة Hex."""
    if not 1 <= int(length_bytes) <= 65536:
        raise InvalidHexError()
    return os.urandom(int(length_bytes)).hex()


def _xor(data: bytes, pad: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, pad))


def encrypt_bytes(data: bytes, pad_hex: str) -> bytes:
    pad = bytes.fromhex(validate_hex(pad_hex))
    if len(pad) < len(data):
        from utils.errors import InvalidPadError
        raise InvalidPadError(need=len(data), have=len(pad))
    return _xor(data, pad)


def decrypt_bytes(data: bytes, pad_hex: str) -> bytes:
    pad = bytes.fromhex(validate_hex(pad_hex))
    if len(pad) < len(data):
        from utils.errors import InvalidPadError
        raise InvalidPadError(need=len(data), have=len(pad))
    return _xor(data, pad)


def encrypt_text(text: str, pad_hex: str) -> str:
    if not text:
        raise EmptyInputError()
    return encrypt_bytes(text.encode("utf-8"), pad_hex).hex()


def decrypt_text(hex_text: str, pad_hex: str) -> str:
    require_text(hex_text)
    raw = bytes.fromhex(validate_hex(hex_text))
    plain = decrypt_bytes(raw, pad_hex)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
