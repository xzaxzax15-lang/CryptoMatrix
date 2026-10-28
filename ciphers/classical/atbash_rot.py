"""شفرات بلا مفتاح: Atbash (انعكاس الأبجدية) و ROT13 (إزاحة 13 ثابتة).
كلتاهما تنعكس بنفسها: التشفير = فك التشفير."""
from alphabets import get_alphabet
from ciphers.classical.caesar import _letters_only
from utils.validation import require_text


def atbash_cipher(text, lang):
    require_text(text)
    alphabet = get_alphabet(lang)
    _letters_only(text, alphabet, lang)
    n = len(alphabet)
    upper = {c: i for i, c in enumerate(alphabet)}
    lower = ({c: i for i, c in enumerate(alphabet.lower())}
             if alphabet.lower() != alphabet else {})
    out = []
    for ch in text:
        if ch in upper:
            out.append(alphabet[n - 1 - upper[ch]])
        elif ch in lower:
            out.append(alphabet.lower()[n - 1 - lower[ch]])
        else:
            out.append(ch)
    return "".join(out)


def rot13_cipher(text):
    """ROT13 — إنجليزية فقط (تعريفها القياسي)."""
    require_text(text)
    from ciphers.classical.caesar import caesar_cipher
    return caesar_cipher(text, 13, "en")
