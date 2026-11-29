"""Bacon (فرانسيس بيكون): كل حرف → مجموعة من 5 رموز (A/B أو 0/1).
المسافات تمر كفواصل كلمات؛ الحروف إنجليزية فقط (24-حرف التاريخي يدمج I/J و U/V)."""
from utils.errors import InvalidBinaryError, UnsupportedAlphabetError
from utils.validation import require_text

_BACON24 = {
    "A": "AAAAA", "B": "AAAAB", "C": "AAABA", "D": "AAABB", "E": "AABAA",
    "F": "AABAB", "G": "AABBA", "H": "AABBB", "I": "ABAAA", "J": "ABAAA",
    "K": "ABAAB", "L": "ABABA", "M": "ABABB", "N": "ABBAA", "O": "ABBAB",
    "P": "ABBBA", "Q": "ABBBB", "R": "BAAAA", "S": "BAAAB", "T": "BAABA",
    "U": "BAABB", "V": "BAABB", "W": "BABAA", "X": "BABAB", "Y": "BABBA",
    "Z": "BABBB",
}
_REV24 = {}
for _k, _v in _BACON24.items():        # أول تعريف يفوز → فك التشفير أحادي
    _REV24.setdefault(_v, _k)


def _check_letters(text):
    # سياسة المشروع: ارفض لا تنظّف — أي محرف غير حرف/مسافة يُرفض صراحة
    bad = sorted({ch for ch in text
                  if ch.isalpha() and not ("a" <= ch.lower() <= "z")
                  or not (ch.isalpha() or ch.isspace())})
    if bad:
        raise UnsupportedAlphabetError(lang="English (A-Z)", chars="".join(bad[:8]))


def bacon_encode(text):
    require_text(text)
    _check_letters(text)
    words = []
    for word in text.split():
        words.append(" ".join(_BACON24[ch.upper()] for ch in word if ch.isalpha()))
    return "  ".join(words)


def bacon_decode(code):
    require_text(code)
    cleaned = code.upper().replace("0", "A").replace("1", "B")
    groups = [g for g in cleaned.split() if g]
    unknown = sorted({g for g in groups if set(g) - {"A", "B"}})
    if unknown:
        raise InvalidBinaryError(chars=" ".join(unknown[:3]), length=0)
    if any(len(g) != 5 for g in groups):
        raise InvalidBinaryError(chars="—", length=5)
    out = []
    for g in groups:
        out.append(_REV24.get(g, "?"))
    return "".join(out)
