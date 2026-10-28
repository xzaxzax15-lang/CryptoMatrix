"""تبديل أحادي بمفتاح (Keyed Substitution): مفتاح = تبديل كامل للأبجدية.
مثال إنجليزي: QWERTYUIOPASDFGHJKLZXCVBNM — يجب أن يحوي كل حرف مرة واحدة.
واعي للأبجدية (en/ar) ويحفظ حالة الإنجليزية."""
from alphabets import get_alphabet
from ciphers.classical.caesar import _letters_only
from utils.errors import InvalidKeyError
from utils.validation import require_text


def substitution_cipher(text, key, lang, decrypt=False):
    require_text(text)
    alphabet = get_alphabet(lang)
    _letters_only(text, alphabet, lang)
    key_alpha = (key or "").replace(" ", "").strip().upper()
    n = len(alphabet)
    if (len(key_alpha) != n or len(set(key_alpha)) != n
            or any(ch not in alphabet for ch in key_alpha)):
        raise InvalidKeyError("error.sub_key", n=n)
    pos = {c: i for i, c in enumerate(alphabet)}
    rev = {c: i for i, c in enumerate(key_alpha)}
    lower_a = alphabet.lower()
    out = []
    for ch in text:
        if ch in pos:
            out.append(key_alpha[pos[ch]] if not decrypt else alphabet[rev[ch]])
        elif ch in lower_a and lower_a != alphabet:
            if not decrypt:
                out.append(key_alpha[lower_a.index(ch)].lower())
            else:                      # النص المشفر يعيش في فضاء أبجدية المفتاح
                out.append(lower_a[rev[ch.upper()]])
        else:
            out.append(ch)
    return "".join(out)
