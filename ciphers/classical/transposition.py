"""التبديل العمودي و P-Box — تصحيحات التقرير:
مفاتيح بحروف مكررة (ترتيب ثابت)، طول النص الأصلي محفوظ في رأس،
وتحقق أن permutation كاملة 0..n-1 دون تكرار."""
import math

from utils.errors import ColumnarFormatError, InvalidKeyError
from utils.validation import require_text, validate_permutation

_PAD = "*"
_SEP = "|"


def _column_order(key):
    key = (key or "").strip()
    if not key or len(key) < 2:
        raise InvalidKeyError("error.key_range", field="columnar keyword", lo=2, hi=64)
    return sorted(range(len(key)), key=lambda i: (key[i], i))   # يتعامل مع التكرار بثبات


def columnar_encrypt(text, key):
    require_text(text)
    order = _column_order(key)
    cols = len(order)
    n = len(text)
    rows = math.ceil(n / cols)
    padded = text + _PAD * (rows * cols - n)
    body = "".join(padded[r * cols + c] for c in order for r in range(rows))
    return f"{n}{_SEP}{body}"


def columnar_decrypt(cipher, key):
    require_text(cipher)
    head, sep, body = cipher.partition(_SEP)
    if not sep or not head.isdigit():
        raise ColumnarFormatError()
    n = int(head)
    order = _column_order(key)
    cols = len(order)
    rows = math.ceil(n / cols)
    if len(body) != rows * cols:
        raise ColumnarFormatError()
    grid = [""] * (rows * cols)
    for j, c in enumerate(order):
        for r in range(rows):
            grid[r * cols + c] = body[j * rows + r]
    return "".join(grid)[:n]        # اقتطاع الحشو بعدد معلوم — لا نجوم أصلية تُفقد


def pbox_encrypt(text, key):
    require_text(text)
    perm = validate_permutation(key, len(text))
    out = [""] * len(text)
    for i, k in enumerate(perm):
        out[k] = text[i]
    return "".join(out)


def pbox_decrypt(text, key):
    require_text(text)
    perm = validate_permutation(key, len(text))
    return "".join(text[perm[i]] for i in range(len(text)))