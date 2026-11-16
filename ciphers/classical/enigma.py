"""محاكي Enigma I التعليمي: ثلاثة دوارات من I-V، عاكس B، لوحة توصيل،
مع الخطوة المزدوجة الصحيحة (double-stepping). الإعدادات: دوارات مثل
"I II III" ومواضع أولية مثل "AAA" ولوحة توصيل "AB CD EF" (≤10 أزواج).
خاصية الآلة: لا يحرف أي حرف إلى نفسه، والتشفير عكسي ذاته بنفس الإعدادات."""
from utils.errors import InvalidKeyError, UnsupportedAlphabetError
from utils.validation import require_text

ROTORS = {
    "I":   "EKMFLGDQVZNTOWYHXUSPAIBRCJ",
    "II":  "AJDKSIRUXBLHWTMCQGZNPYFVOE",
    "III": "BDFHJLCPRTXVZNYEIWGAKMUSQO",
    "IV":  "ESOVPZJAYQUIRHXLNFTGKDCMWB",
    "V":   "VZBRGITYUPSDNHLXAWMJQOFECK",
}
NOTCHES = {"I": "Q", "II": "E", "III": "V", "IV": "J", "V": "Z"}
REFLECTOR_B = "YRUHQSLDPXNGOKMIEBFZCWVJAT"
MAX_PLUGS = 10


def _parse_rotors(rotors):
    parts = (rotors or "I II III").upper().replace(",", " ").split()
    if len(parts) != 3 or any(p not in ROTORS for p in parts) or len(set(parts)) != 3:
        raise InvalidKeyError("error.enigma_rotors")
    return parts                                   # [أيمن، أوسط، أيسر]


def _parse_positions(positions):
    pos = (positions or "AAA").upper().replace(" ", "")
    if len(pos) != 3 or not all("A" <= c <= "Z" for c in pos):
        raise InvalidKeyError("error.enigma_positions")
    return [ord(c) - 65 for c in pos]               # [أيمن، أوسط، أيسر]


def _parse_plugboard(plugboard):
    pairs = (plugboard or "").upper().replace(",", " ").split()
    mapping = {}
    if len(pairs) > MAX_PLUGS:
        raise InvalidKeyError("error.enigma_plug")
    for pair in pairs:
        if (len(pair) != 2 or not pair.isalpha()
                or pair[0] == pair[1]
                or pair[0] in mapping or pair[1] in mapping):
            raise InvalidKeyError("error.enigma_plug")
        mapping[pair[0]] = pair[1]
        mapping[pair[1]] = pair[0]
    return mapping


def _check_letters(text):
    bad = sorted({ch for ch in text
                  if ch.isalpha() and not ("a" <= ch.lower() <= "z")})
    if bad:
        raise UnsupportedAlphabetError(lang="English (A-Z)",
                                       chars="".join(bad[:8]))


def _forward(wiring, pos, i):
    return (ord(wiring[(i + pos) % 26]) - 65 - pos) % 26


def _backward(wiring, pos, i):
    inner = (i + pos) % 26
    j = wiring.index(chr(65 + inner))
    return (j - pos) % 26


def enigma_cipher(text, rotors="I II III", positions="AAA", plugboard=""):
    require_text(text)
    _check_letters(text)
    names = _parse_rotors(rotors)
    pos = _parse_positions(positions)
    plugs = _parse_plugboard(plugboard)
    wires = [ROTORS[n] for n in names]               # أيمن أولاً
    notches = [NOTCHES[n] for n in names]

    def plug(ch):
        return plugs.get(ch, ch)

    out = []
    for ch in text.upper():
        if not ch.isalpha():
            out.append(ch)                          # غير الحروف يمر كما هو
            continue
        # --- الخطوة (مع الخطوة المزدوجة) ---
        mid_at_notch = chr(65 + pos[1]) == notches[1]
        right_at_notch = chr(65 + pos[0]) == notches[0]
        if mid_at_notch:
            pos[2] = (pos[2] + 1) % 26              # أيسر + أوسط (مزدوجة)
            pos[1] = (pos[1] + 1) % 26
        elif right_at_notch:
            pos[1] = (pos[1] + 1) % 26
        pos[0] = (pos[0] + 1) % 26                  # الأيمن دائمًا
        # --- المسار الكهربائي ---
        i = ord(plug(ch)) - 65
        for w, p in zip(wires, pos):                # أيمن → أوسط → أيسر
            i = _forward(w, p, i)
        i = ord(REFLECTOR_B[i]) - 65
        for w, p in reversed(list(zip(wires, pos))):  # أيسر → أوسط → أيمن
            i = _backward(w, p, i)
        out.append(plug(chr(65 + i)))
    return "".join(out)
