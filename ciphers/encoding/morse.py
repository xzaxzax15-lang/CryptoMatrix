"""شفرة مورس الدولية (ITU): حروف A-Z وأرقام 0-9 وترقيم أساسي.
الفصل: بين الحروف مسافة، بين الكلمات '/' أو 3 مسافات — كلاهما مقبول في الفك."""
from utils.errors import FormatError
from utils.validation import require_text

_MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "!": "-.-.--", "'": ".----.",
    '"': ".-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    "$": "...-..-", "@": ".--.-.", "/": "-..-.",
}
_REV = {v: k for k, v in _MORSE.items() if k != "/"}


class MorseFormatError(FormatError):
    default_key = "error.morse_invalid"


def morse_encode(text):
    require_text(text)
    out = []
    for ch in text.upper():
        if ch == " ":
            out.append("/")
        elif ch in _MORSE:
            out.append(_MORSE[ch])
        else:
            raise MorseFormatError(chars=ch)
    return " ".join(out)


def morse_decode(code):
    require_text(code)
    out = []
    words = code.replace("\n", " ").split("/")
    for wi, word in enumerate(words):
        if wi:
            out.append(" ")
        for token in word.split():
            if token not in _REV:
                raise MorseFormatError(chars=token[:8])
            out.append(_REV[token])
    return "".join(out)
