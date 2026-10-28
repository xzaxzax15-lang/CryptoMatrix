"""قيصر والجمع — n يُشتق من طول الأبجدية نفسها (مصدر واحد للحقيقة)."""
from alphabets import DISPLAY_NAMES, get_alphabet
from utils.errors import UnsupportedAlphabetError
from utils.validation import require_int, require_text


def _letters_only(text, alphabet, lang):
    allowed = set(alphabet) | (set(alphabet.lower()) if lang == "en" else set())
    bad = sorted({ch for ch in text if ch.isalpha() and ch not in allowed})
    if bad:
        raise UnsupportedAlphabetError(lang=DISPLAY_NAMES.get(lang, lang),
                                       chars="".join(bad[:8]))


def caesar_cipher(text, shift, lang, decrypt=False):
    require_text(text)
    alphabet = get_alphabet(lang)
    n = len(alphabet)
    shift = require_int(shift, 1, n - 1, field="shift key")
    _letters_only(text, alphabet, lang)
    delta = -shift if decrypt else shift
    upper = {c: i for i, c in enumerate(alphabet)}
    lower = {c: i for i, c in enumerate(alphabet.lower())} if lang == "en" else {}
    out = []
    for ch in text:
        if ch in upper:
            out.append(alphabet[(upper[ch] + delta) % n])
        elif ch in lower:
            out.append(alphabet.lower()[(lower[ch] + delta) % n])
        else:
            out.append(ch)      # أرقام/مسافات/ترقيم/تشكيل: سياسة موثقة (تمر كما هي)
    return "".join(out)


def additive_cipher(text, key, lang, decrypt=False):
    """الجمع = قيصر: C = (P + K) mod n."""
    return caesar_cipher(text, key, lang, decrypt)