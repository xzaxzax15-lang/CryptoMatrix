"""Bifid و Four-Square — شفرات مجزِّأة (fractionating) على مربعات Polybius 5×5.
كلاهما إنجليزي A-Z مع I/J مدمجتين؛ غير الحروف يمر، ورأس n| يحفظ عدد
الحروف لاقتطاع حشو X. Bifid: كلمة مفتاحية + فترة. Four-Square: كلمتان."""
from utils.errors import InvalidKeyError, UnsupportedAlphabetError
from utils.validation import require_text

_ALPHA = "ABCDEFGHIKLMNOPQRSTUVWXYZ"                 # 25 حرفًا بدون J
_PAD = "X"
_SEP = "|"


def _square(keyword):
    kw = "".join(ch for ch in (keyword or "").upper() if ch in _ALPHA)
    if keyword and len(kw) < 2:
        raise InvalidKeyError("error.keyword_short")
    seen = []
    for ch in kw + _ALPHA:
        if ch not in seen:
            seen.append(ch)
    return "".join(seen)


def _pos(square):
    return {ch: divmod(i, 5) for i, ch in enumerate(square)}


def _check_letters(text):
    # سياسة المشروع: ارفض لا تنظّف — الأرقام/الترقيم تُرفض لا تُسقط
    bad = sorted({ch for ch in text
                  if ch.isalpha() and not ("a" <= ch.lower() <= "z")
                  or not (ch.isalpha() or ch.isspace())})
    if bad:
        raise UnsupportedAlphabetError(lang="English (A-Z)",
                                       chars="".join(bad[:8]))


def _letters_of(text):
    return [ch.upper().replace("J", "I") if ch.upper() != "J" else "I"
            for ch in text if ch.isalpha()]


def _wrap(n, body):
    return f"{n}{_SEP}{body}"


def _unwrap(cipher):
    head, sep, body = cipher.partition(_SEP)
    if not sep or not head.isdigit() or not head:
        from utils.errors import ColumnarFormatError
        raise ColumnarFormatError()
    return int(head), body


# ---------------------------------------------------------------- Bifid
def bifid_encrypt(text, keyword="", period=5):
    require_text(text)
    _check_letters(text)
    period = int(period)
    if not 2 <= period <= 20:
        raise InvalidKeyError("error.bifid_period")
    square = _square(keyword)
    pos = _pos(square)
    letters = _letters_of(text)
    if not letters:
        from utils.errors import EmptyInputError
        raise EmptyInputError()
    out = []
    for i in range(0, len(letters), period):
        group = letters[i:i + period]
        # الدفق الكلاسيكي: صفوف المجموعة كلها ثم أعمدتها، ثم أزواج متتالية
        stream = [pos[ch][0] for ch in group] + [pos[ch][1] for ch in group]
        pairs = [stream[j:j + 2] for j in range(0, len(stream), 2)]
        out += [square[p[0] * 5 + p[1]] for p in pairs if len(p) == 2]
    return _wrap(len(letters), "".join(out))


def bifid_decrypt(cipher, keyword="", period=5):
    require_text(cipher)
    period = int(period)
    if not 2 <= period <= 20:
        raise InvalidKeyError("error.bifid_period")
    n, body = _unwrap(cipher)
    square = _square(keyword)
    pos = _pos(square)
    letters = [ch for ch in body.upper() if ch in _ALPHA]
    out = []
    for i in range(0, len(letters), period):
        group = letters[i:i + period]
        coords = [c for ch in group for c in pos[ch]]     # r1c1 r2c2 ...
        k = len(group)
        rows, cols = coords[:k], coords[k:]
        out += [square[rows[j] * 5 + cols[j]] for j in range(k)]
    return "".join(out)[:n]


# ---------------------------------------------------------------- Four-Square
def _build_four_squares(kw1, kw2):
    return _square(""), _square(kw1), _square(kw2), _square("")


def foursquare_encrypt(text, keyword1, keyword2):
    require_text(text)
    _check_letters(text)
    tl, tr, bl, br = _build_four_squares(keyword1, keyword2)
    p_tl, p_tr, p_bl, p_br = map(_pos, (tl, tr, bl, br))
    letters = _letters_of(text)
    if not letters:
        from utils.errors import EmptyInputError
        raise EmptyInputError()
    if len(letters) % 2:
        letters.append(_PAD)
    out = []
    for i in range(0, len(letters), 2):
        (r1, c1), (r2, c2) = p_tl[letters[i]], p_br[letters[i + 1]]
        out.append(tr[r1 * 5 + c2])                      # صف الأول × عمود الثاني
        out.append(bl[r2 * 5 + c1])
    return _wrap(len("".join(_letters_of(text))), "".join(out))


def foursquare_decrypt(cipher, keyword1, keyword2):
    require_text(cipher)
    n, body = _unwrap(cipher)
    tl, tr, bl, br = _build_four_squares(keyword1, keyword2)
    p_tr, p_bl = _pos(tr), _pos(bl)
    letters = [ch for ch in body.upper() if ch in _ALPHA]
    if len(letters) % 2:
        from utils.errors import ColumnarFormatError
        raise ColumnarFormatError()
    out = []
    for i in range(0, len(letters), 2):
        (r1, c2), (r2, c1) = p_tr[letters[i]], p_bl[letters[i + 1]]
        out.append(tl[r1 * 5 + c1])                      # المربع الأصلي أعلى-يسار
        out.append(br[r2 * 5 + c2])
    return "".join(out)[:n]
