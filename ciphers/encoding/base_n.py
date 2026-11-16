"""عائلة الترميزات Base-N — ترميز وليس تشفيرًا (لا سرية إطلاقًا).
Base58 تُنفَّذ يدويًا (أبجدية Bitcoin)؛ البقية عبر مكتبة Python القياسية.
الملفات: كل الترميزات تدعم بايتات الملفات إلا Decimal/Octal/URL (نص فقط)."""
import base64 as _b64
import urllib.parse

from utils.errors import InvalidBase64Error, InvalidHexError, NotUtf8Error
from utils.validation import require_text, validate_hex

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
B91_ALPHABET = ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                "0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\"")


# ---------------------------------------------------------------- Base64
def b64_encode(data: bytes) -> str:
    return _b64.b64encode(data).decode("ascii")


def b64_decode(text: str) -> bytes:
    import binascii
    try:
        return _b64.b64decode((text or "").strip(), validate=True)
    except (binascii.Error, ValueError):
        raise InvalidBase64Error() from None


# ---------------------------------------------------------------- Base32
def b32_encode(data: bytes) -> str:
    return _b64.b32encode(data).decode("ascii")


def b32_decode(text: str) -> bytes:
    try:
        return _b64.b32decode((text or "").strip().upper(), casefold=True)
    except Exception:
        raise InvalidBase64Error() from None


# ---------------------------------------------------------------- Base85
def b85_encode(data: bytes) -> str:
    return _b64.b85encode(data).decode("ascii")


def b85_decode(text: str) -> bytes:
    try:
        return _b64.b85decode((text or "").strip())
    except Exception:
        raise InvalidBase64Error() from None


def a85_encode(data: bytes) -> str:
    return _b64.a85encode(data, adobe=False).decode("ascii")


def a85_decode(text: str) -> bytes:
    try:
        return _b64.a85decode((text or "").strip(), adobe=False,
                              ignorechars=b" \t\n\r")
    except Exception:
        raise InvalidBase64Error() from None


# ---------------------------------------------------------------- Base62
def b62_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big") if data else 0
    out = []
    while num > 0:
        num, rem = divmod(num, 62)
        out.append(B62_ALPHABET[rem])
    for byte in data:
        if byte == 0:
            out.append("0")
        else:
            break
    return "".join(reversed(out))


def b62_decode(text: str) -> bytes:
    text = (text or "").strip()
    if not text or any(ch not in B62_ALPHABET for ch in text):
        raise InvalidBase64Error()
    num = 0
    for ch in text:
        num = num * 62 + B62_ALPHABET.index(ch)
    leading = 0
    for ch in text:
        if ch == "0":
            leading += 1
        else:
            break
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * leading + body


# ---------------------------------------------------------------- Base91 (basE91)
def b91_encode(data: bytes) -> str:
    b = 0
    n = 0
    out = []
    for byte in data:
        b |= byte << n
        n += 8
        if n > 13:
            v = b & 8191
            if v > 88:
                b >>= 13
                n -= 13
            else:
                v = b & 16383
                b >>= 14
                n -= 14
            out.append(B91_ALPHABET[v % 91])
            out.append(B91_ALPHABET[v // 91])
    if n:
        out.append(B91_ALPHABET[b % 91])
        if n > 7 or b > 90:
            out.append(B91_ALPHABET[b // 91])
    return "".join(out)


def b91_decode(text: str) -> bytes:
    text = (text or "").strip()
    if not text:
        raise InvalidBase64Error()
    v = -1
    b = 0
    n = 0
    out = bytearray()
    for ch in text:
        try:
            c = B91_ALPHABET.index(ch)
        except ValueError:
            raise InvalidBase64Error() from None
        if v < 0:
            v = c
        else:
            v += c * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n > 7:
                out.append(b & 255)
                b >>= 8
                n -= 8
            v = -1
    if v >= 0:                       # حرف متبقٍ غير مكتمل الزوج
        out.append((b | (v << n)) & 255)
    return bytes(out)


# ---------------------------------------------------------------- Base58
def b58_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big") if data else 0
    out = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(B58_ALPHABET[rem])
    for byte in data:                    # الأصفار البادئة → '1'
        if byte == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out)) or "1"


def b58_decode(text: str) -> bytes:
    text = (text or "").strip()
    if not text or any(ch not in B58_ALPHABET for ch in text):
        raise InvalidBase64Error()
    num = 0
    for ch in text:
        num = num * 58 + B58_ALPHABET.index(ch)
    leading = 0
    for ch in text:
        if ch == "1":
            leading += 1
        else:
            break
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * leading + body


# ---------------------------------------------------------------- Hex / Octal / Decimal(ASCII)
def hex_encode(data: bytes) -> str:
    return data.hex()


def hex_decode(text: str) -> bytes:
    return bytes.fromhex(validate_hex(text))


def octal_encode(text: str) -> str:
    require_text(text)
    return " ".join(format(b, "03o") for b in text.encode("utf-8"))


def octal_decode(text: str) -> str:
    require_text(text)
    import re
    cleaned = re.sub(r"\s+", "", text)
    if not cleaned or not re.fullmatch(r"[0-7]{3}(?:[0-7]{3})*", cleaned):
        raise InvalidHexError()
    data = bytes(int(cleaned[i:i + 3], 8) for i in range(0, len(cleaned), 3))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None


def decimal_encode(text: str) -> str:
    require_text(text)
    return " ".join(str(b) for b in text.encode("utf-8"))


def decimal_decode(text: str) -> str:
    require_text(text)
    import re
    tokens = [t for t in re.split(r"\s+", text.strip()) if t]
    if not tokens or not all(t.isdigit() and 0 <= int(t) <= 255 for t in tokens):
        raise InvalidHexError()
    data = bytes(int(t) for t in tokens)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None


# ---------------------------------------------------------------- URL percent-encoding
def url_encode(text: str) -> str:
    require_text(text)
    return urllib.parse.quote(text, safe="")


def url_decode(text: str) -> str:
    require_text(text)
    try:
        return urllib.parse.unquote(text, errors="strict")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None


def _as_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
