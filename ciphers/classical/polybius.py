"""Polybius 5×5 (إنجليزية، I/J مدمجتان): كل حرف → إحداثيا رقمان (صف/عمود).
المحارف غير الحرفية تمر كما هي؛ الحروف غير الإنجليزية تُرفض."""
from utils.errors import UnsupportedAlphabetError
from utils.validation import require_text

_GRID = "ABCDEFGHIKLMNOPQRSTUVWXYZ"          # 25 حرفًا بدون J


def _positions():
    return {ch: (i // 5 + 1, i % 5 + 1) for i, ch in enumerate(_GRID)}


def polybius_encode(text):
    require_text(text)
    pos = _positions()
    out = []
    for ch in text:
        if ch.isdigit():
            raise UnsupportedAlphabetError(lang="digits 1-5 pairs", chars=ch)
        up = ch.upper()
        if ch.isalpha():
            if not ("A" <= up <= "Z"):
                raise UnsupportedAlphabetError(lang="English (A-Z)", chars=up)
            out.append("".join(map(str, pos.get(up, pos["I"]))))   # J→I
        else:
            out.append(ch)
    return "".join(out)


def polybius_decode(code):
    require_text(code)
    out, i, n = [], 0, len(code)
    while i < n:
        if code[i].isdigit():
            if i + 1 >= n or not code[i + 1].isdigit():
                raise UnsupportedAlphabetError(lang="digits 1-5 pairs", chars=code[i])
            r, c = int(code[i]), int(code[i + 1])
            if not (1 <= r <= 5 and 1 <= c <= 5):
                raise UnsupportedAlphabetError(lang="digits 1-5 pairs",
                                               chars=f"{r}{c}")
            out.append(_GRID[(r - 1) * 5 + (c - 1)])
            i += 2
        else:
            out.append(code[i])
            i += 1
    return "".join(out)
