"""عائلة فيجنير: Vigenère / Autokey / Beaufort — واعية للأبجدية (en/ar).

- الكلمة المفتاحية: حروف من الأبجدية المختارة فقط (تُرفض غير ذلك).
- المحارف غير الأبجدية (أرقام/مسافات/ترقيم) تمر كما هي ولا تستهلك موضع مفتاح.
- الحالة الإنجليزية محفوظة عبر round-trip.
"""
from alphabets import get_alphabet
from ciphers.classical.caesar import _letters_only
from utils.errors import InvalidKeyError
from utils.validation import require_text

KEY_MIN, KEY_MAX = 2, 64


def _key_stream(keyword, lang):
    keyword = (keyword or "").strip()
    if not (KEY_MIN <= len(keyword) <= KEY_MAX):
        raise InvalidKeyError("error.vig_key", lo=KEY_MIN, hi=KEY_MAX)
    alphabet = get_alphabet(lang)
    upper = alphabet
    lower = alphabet.lower()
    out = []
    for ch in keyword:
        if ch in upper:
            out.append(upper.index(ch))
        elif ch in lower and lower != upper:
            out.append(lower.index(ch))
        else:
            raise InvalidKeyError("error.vig_key_chars", chars=ch)
    return out


def _map_text(text, alphabet):
    """قائمة (محرف، موضع أو None، حالة) لكل محارف النص."""
    upper = {c: i for i, c in enumerate(alphabet)}
    lower = ({c: i for i, c in enumerate(alphabet.lower())}
             if alphabet.lower() != alphabet else {})
    out = []
    for ch in text:
        if ch in upper:
            out.append((ch, upper[ch], "u"))
        elif ch in lower:
            out.append((ch, lower[ch], "l"))
        else:
            out.append((ch, None, None))
    return out


def _render(alphabet, pos, case):
    base = alphabet if case == "u" else alphabet.lower()
    return base[pos]


def vigenere_cipher(text, key, lang, decrypt=False):
    """Vigenère القياسية: C=(P+K) mod n."""
    require_text(text)
    alphabet = get_alphabet(lang)
    _letters_only(text, alphabet, lang)
    ks = _key_stream(key, lang)
    n = len(alphabet)
    out, ki = [], 0
    for ch, p, case in _map_text(text, alphabet):
        if p is None:
            out.append(ch)
            continue
        k = ks[ki % len(ks)]
        out.append(_render(alphabet, (p - k) % n if decrypt else (p + k) % n, case))
        ki += 1
    return "".join(out)


def beaufort_cipher(text, key, lang, decrypt=False):
    """Beaufort: C=(K-P) mod n — العملية تنعكس بنفسها (التشفير = الفك)."""
    require_text(text)
    alphabet = get_alphabet(lang)
    _letters_only(text, alphabet, lang)
    ks = _key_stream(key, lang)
    n = len(alphabet)
    out, ki = [], 0
    for ch, p, case in _map_text(text, alphabet):
        if p is None:
            out.append(ch)
            continue
        k = ks[ki % len(ks)]
        out.append(_render(alphabet, (k - p) % n, case))
        ki += 1
    return "".join(out)


def autokey_cipher(text, key, lang, decrypt=False):
    """Autokey: المفتاح = كلمة بادئة ثم النص الأصلي نفسه.
    فك التشفير يعيد بناء المفتاح تدريجيًا من كل محرف مفكوك."""
    require_text(text)
    alphabet = get_alphabet(lang)
    _letters_only(text, alphabet, lang)
    ks = _key_stream(key, lang)
    n = len(alphabet)
    out, stream = [], list(ks)
    for ch, p, case in _map_text(text, alphabet):
        if p is None:
            out.append(ch)
            continue
        k = stream[0]
        c = (p - k) % n if decrypt else (p + k) % n
        recovered = c if decrypt else p   # المفتاح القادم = النص الأصلي دائمًا
        out.append(_render(alphabet, c, case))
        stream.pop(0)
        stream.append(recovered)
    return "".join(out)
