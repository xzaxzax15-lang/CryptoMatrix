from alphabets import get_alphabet
from utils.errors import InvalidKeyError
from utils.validation import require_coprime, require_text
from ciphers.classical.caesar import _letters_only


def multiplicative_cipher(text, key, lang, decrypt=False):
    require_text(text)
    alphabet = get_alphabet(lang)
    n = len(alphabet)
    key = int(key)
    if decrypt:
        try:
            active = pow(key, -1, n)     # معكوس ضربي (Extended Euclid مكافئ)
        except ValueError:
            raise InvalidKeyError("error.key_coprime", n=n) from None
    else:
        require_coprime(key, n)
        active = key
    _letters_only(text, alphabet, lang)
    upper = {c: i for i, c in enumerate(alphabet)}
    lower = {c: i for i, c in enumerate(alphabet.lower())} if lang == "en" else {}
    out = []
    for ch in text:
        if ch in upper:
            out.append(alphabet[(upper[ch] * active) % n])
        elif ch in lower:
            out.append(alphabet.lower()[(lower[ch] * active) % n])
        else:
            out.append(ch)
    return "".join(out)