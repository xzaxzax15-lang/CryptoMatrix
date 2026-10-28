"""شفرة Affine: C = (a·P + b) mod n — a أولي نسبيًا مع n.
واعية للأبجدية (en=26 / ar=28) مع حفظ الحالة الإنجليزية."""
from alphabets import get_alphabet
from ciphers.classical.caesar import _letters_only
from utils.errors import InvalidKeyError
from utils.validation import require_coprime, require_int, require_text


def affine_cipher(text, a, b, lang, decrypt=False):
    require_text(text)
    alphabet = get_alphabet(lang)
    n = len(alphabet)
    a = require_coprime(int(a), n)
    b = require_int(int(b), 0, n - 1, field="affine b")
    _letters_only(text, alphabet, lang)
    upper = {c: i for i, c in enumerate(alphabet)}
    lower = ({c: i for i, c in enumerate(alphabet.lower())}
             if alphabet.lower() != alphabet else {})
    a_inv = pow(a, -1, n)
    out = []
    for ch in text:
        if ch in upper:
            p = upper[ch]
            m = (a_inv * (p - b)) % n if decrypt else (a * p + b) % n
            out.append(alphabet[m])
        elif ch in lower:
            p = lower[ch]
            m = (a_inv * (p - b)) % n if decrypt else (a * p + b) % n
            out.append(alphabet.lower()[m])
        else:
            out.append(ch)
    return "".join(out)
