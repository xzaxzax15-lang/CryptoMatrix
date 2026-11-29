"""Scytale (السكيتالي الإسبارطي) — تبديل مواضع بإحزمة ثابتة:
اكتب الحروف صفوفًا (L حرفًا لكل صف = محيط العصا) واقرأ أعمدةً.
رأس n| يحفظ طول الحروف الأصلية لاقتطاع حشو X بعد الفك."""
import math
import re

from utils.errors import InvalidKeyError, UnsupportedAlphabetError
from utils.validation import require_int, require_text

_PAD = "X"
_SEP = "|"


def _letters(text):
    return [ch for ch in text if ch.isalpha()]


def _check(text):
    bad = sorted({ch for ch in text
                  if ch.isalpha() and not ("a" <= ch.lower() <= "z")})
    if bad:
        raise UnsupportedAlphabetError(lang="English (A-Z)",
                                       chars="".join(bad[:8]))


def scytale_encrypt(text, band):
    require_text(text)
    _check(text)
    bad = sorted({ch for ch in text if not ch.isalpha()})
    if bad:                       # حروف إنجليزية فقط — رفض لا تنظيف
        raise UnsupportedAlphabetError(lang="English (A-Z)",
                                       chars="".join(bad[:8]))
    letters = _letters(text)
    if not letters:
        from utils.errors import EmptyInputError
        raise EmptyInputError()
    band = require_int(int(band), 2, max(2, len(letters)), field="band size")
    rows = math.ceil(len(letters) / band)
    padded = letters + [_PAD] * (rows * band - len(letters))
    body = "".join(padded[r * band + c] for c in range(band) for r in range(rows))
    return f"{len(letters)}{_SEP}{body}"


def scytale_decrypt(cipher, band):
    require_text(cipher)
    head, sep, body = cipher.partition(_SEP)
    if not sep or not head.isdigit():
        from utils.errors import ColumnarFormatError
        raise ColumnarFormatError()
    n = int(head)
    letters = [ch for ch in body.upper() if ch.isalpha()]
    band = require_int(int(band), 2, max(2, len(letters)), field="band size")
    rows = math.ceil(n / band)
    if len(letters) != rows * band:
        from utils.errors import ColumnarFormatError
        raise ColumnarFormatError()
    grid = [""] * (rows * band)
    for j, ch in enumerate(letters):
        c, r = divmod(j, rows)
        grid[r * band + c] = ch
    return "".join(grid)[:n]
