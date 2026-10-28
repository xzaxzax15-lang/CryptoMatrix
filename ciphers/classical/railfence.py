"""Rail Fence (زجزاج السكة الحديدية): عدد القضبان 2..n، إزاحة الحلقة 0..k-1.
المحارف غير الحرفية تمر كما هي (تُعد مواضع الزجزاج على الحروف فقط)."""
from utils.errors import EmptyInputError, InvalidKeyError
from utils.validation import require_int, require_text


def _rail_pattern(n_units, rails, offset):
    """قائمة القضيب لكل وحدة حرفية."""
    pattern = []
    r, step = 0, 1
    for _ in range(n_units):
        pattern.append(r)
        if rails > 1:
            if r == 0:
                step = 1
            elif r == rails - 1:
                step = -1
            r += step
    if offset:
        pattern = pattern[-offset:] + pattern[:-offset]   # إزاحة دورية للمفتاح
    return pattern


def _letters(text):
    return [ch for ch in text if ch.isalpha()]


def railfence_cipher(text, rails, offset=0, decrypt=False):
    require_text(text)
    letters = _letters(text)
    if not letters:
        raise EmptyInputError()
    rails = require_int(int(rails), 2, max(2, len(letters)), field="rails")
    offset = require_int(int(offset), 0, rails - 2 if rails > 2 else 0, field="offset")
    pattern = _rail_pattern(len(letters), rails, offset)
    if not decrypt:
        rows = [""] * rails
        for ch, r in zip(letters, pattern):
            rows[r] += ch
        out, li = "".join(rows), 0
    else:
        order = sorted(range(len(letters)), key=lambda i: pattern[i])
        placed = [""] * len(letters)
        for src_pos, ch in zip(order, letters):
            placed[src_pos] = ch
        out, li = "".join(placed), 0
    result, li = [], 0
    for ch in text:                     # إعادة إدراج غير الحروف في مواضعها
        if ch.isalpha():
            result.append(out[li])
            li += 1
        else:
            result.append(ch)
    return "".join(result)
