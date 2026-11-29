"""ADFGVX: شبكة 6×6 (A-Z + 0-9) ثم تبديل عمودي بكلمة مفتاحية.
الصيغة: [طول النص الأصلي]|النص — نفس رأس columnar لإعادة الحشو بدقة."""
import math

from utils.errors import ColumnarFormatError, InvalidKeyError, UnsupportedAlphabetError
from utils.validation import require_text

_COORD = "ADFGVX"
_GRID = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_PAD = "*"
_SEP = "|"
_KEY_MIN, _KEY_MAX = 3, 24


def _key_cols(keyword):
    keyword = (keyword or "").strip().upper()
    keyword = "".join(ch for ch in keyword if ch.isalnum())
    if not (_KEY_MIN <= len(keyword) <= _KEY_MAX):
        raise InvalidKeyError("error.adfgvx_key", lo=_KEY_MIN, hi=_KEY_MAX)
    if any(ch not in _GRID for ch in keyword):
        raise UnsupportedAlphabetError(lang="A-Z / 0-9", chars=keyword[:8])
    return sorted(range(len(keyword)), key=lambda i: (keyword[i], i))


def _check(text):
    bad = sorted({ch for ch in text
                  if ch.isalnum() and ch.upper() not in _GRID})
    if bad:
        raise UnsupportedAlphabetError(lang="A-Z / 0-9", chars="".join(bad[:8]))


def adfgvx_encrypt(text, keyword):
    require_text(text)
    _check(text)
    bad = sorted({ch for ch in text if not ch.isalnum()})
    if bad:                       # لا مسافات ولا ترقيم — رفض لا تنظيف
        raise UnsupportedAlphabetError(lang="A-Z / 0-9",
                                       chars="".join(bad[:8]))
    order = _key_cols(keyword)
    coords = "".join(
        _COORD[_GRID.index(ch.upper()) // 6] + _COORD[_GRID.index(ch.upper()) % 6]
        for ch in text if ch.isalnum())
    n = len(coords)
    cols = len(order)
    rows = math.ceil(n / cols)
    padded = coords + _PAD * (rows * cols - n)
    body = "".join(padded[r * cols + c] for c in order for r in range(rows))
    return f"{n}{_SEP}{body}"


def adfgvx_decrypt(code, keyword):
    require_text(code)
    head, sep, body = code.partition(_SEP)
    if not sep or not head.isdigit():
        raise ColumnarFormatError()
    n = int(head)
    order = _key_cols(keyword)
    cols = len(order)
    rows = math.ceil(n / cols)
    if len(body) != rows * cols:
        raise ColumnarFormatError()
    grid = [""] * (rows * cols)
    for j, c in enumerate(order):
        for r in range(rows):
            grid[r * cols + c] = body[j * rows + r]
    coords = "".join(grid)[:n]
    out = []
    for i in range(0, len(coords), 2):
        pair = coords[i:i + 2]
        if len(pair) < 2 or pair[0] not in _COORD or pair[1] not in _COORD:
            raise ColumnarFormatError()
        out.append(_GRID[_COORD.index(pair[0]) * 6 + _COORD.index(pair[1])])
    return "".join(out)
