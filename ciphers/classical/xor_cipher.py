"""XOR التعليمي بمفتاح نصي متكرر (نمط Vigenère الحديث).
الإخراج Hex؛ البايتات المفكوكة غير الصالحة UTF-8 تُرفض برسالة واضحة."""
from utils.errors import EmptyKeyError, InvalidHexError, NotUtf8Error
from utils.validation import require_text, validate_hex


def _xor(data, key_bytes):
    if not key_bytes:
        raise EmptyKeyError()
    return bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data))


def xor_encrypt_hex(text, key):
    require_text(text)
    kb = (key or "").encode("utf-8")
    if not kb:
        raise EmptyKeyError()
    return _xor(text.encode("utf-8"), kb).hex()


def xor_decrypt_hex(hex_text, key):
    require_text(hex_text)
    kb = (key or "").encode("utf-8")
    if not kb:
        raise EmptyKeyError()
    raw = bytes.fromhex(validate_hex(hex_text))
    plain = _xor(raw, kb)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None


def xor_bytes(data, key):
    kb = (key or "").encode("utf-8")
    if not kb:
        raise EmptyKeyError()
    return _xor(data, kb)
