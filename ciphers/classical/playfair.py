"""Playfair 5×5 (إنجليزية فقط، I/J تدمجان):
سياسة صريحة متسقة مع المشروع — المدخل حروف A-Z فقط (مع مسافات اختيارية
تُحذف مع تحذير موثق، لأن الشفرة أصلاً لا تحفظها). لا حروف أرقام أو ترقيم."""
import re

from alphabets import get_alphabet
from utils.errors import InvalidKeyError, UnsupportedAlphabetError
from utils.validation import require_text

_KEY_MIN, _KEY_MAX = 3, 32
_ALPHA = "ABCDEFGHIKLMNOPQRSTUVWXYZ"          # بدون J


def _build_matrix(keyword):
    keyword = re.sub(r"[^A-Za-z]", "", (keyword or "").upper())
    if not (_KEY_MIN <= len(keyword) <= _KEY_MAX):
        raise InvalidKeyError("error.playfair_key", lo=_KEY_MIN, hi=_KEY_MAX)
    seen = []
    for ch in keyword.replace("J", "I"):
        if ch in _ALPHA and ch not in seen:
            seen.append(ch)
    for ch in _ALPHA:
        if ch not in seen:
            seen.append(ch)
    return [seen[r * 5 + c] for r in range(5) for c in range(5)]


def _prepare(text):
    bad = sorted({ch for ch in text
                  if not (ch.isalpha() or ch.isspace()) or (ch.isalpha() and not ch.isascii())})
    if bad:
        raise UnsupportedAlphabetError(
            lang="English letters only", chars="".join(bad[:8]))
    letters = [ch for ch in text.upper() if ch.isalpha()]
    cleaned = [ch if ch != "J" else "I" for ch in letters]
    out = []
    prev = None
    for ch in cleaned:
        if prev == ch:
            out.append("X")            # فصل المحارف المزدوجة
        out.append(ch)
        prev = out[-1]
    if len(out) % 2:
        out.append("X")
    return out


def _digraph_sub(matrix, pair, decrypt):
    pos = {ch: (i // 5, i % 5) for i, ch in enumerate(matrix)}
    (r1, c1), (r2, c2) = pos[pair[0]], pos[pair[1]]
    if r1 == r2:
        step = -1 if decrypt else 1
        return (matrix[r1 * 5 + (c1 + step) % 5], matrix[r2 * 5 + (c2 + step) % 5])
    if c1 == c2:
        step = -1 if decrypt else 1
        return (matrix[((r1 + step) % 5) * 5 + c1], matrix[((r2 + step) % 5) * 5 + c2])
    return (matrix[r1 * 5 + c2], matrix[r2 * 5 + c1])


def playfair(text, keyword, decrypt=False):
    require_text(text)
    matrix = _build_matrix(keyword)
    letters = _prepare(text)
    out = []
    for i in range(0, len(letters), 2):
        a, b = _digraph_sub(matrix, letters[i:i + 2], decrypt)
        out += [a, b]
    return " ".join("".join(out[i:i + 2]) for i in range(0, len(out), 2))
