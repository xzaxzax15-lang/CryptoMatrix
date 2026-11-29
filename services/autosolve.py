"""محرك الحل التلقائي — الميزة التنافسية للمنصة.

الفرق عن الكاشف: الكاشف «يخمّن»، والمحلول هنا «يفك فعليًا» ويقص النص المفكوك:
- فك مباشر لكل الترميزات (Base64/32/58/62/85/91، Hex، ثنائي، ثماني، عشري،
  مورس، URL، HTML، A1Z26، بوليبيوس، بيكون) مع التحقق من مقروئية الناتج.
- قيصر: تجربة الإزاحات كلها مرتبة بـχ² وإرجاع أفضل ثلاث كنصوص كاملة.
- فيجنير/بوفورت: استرجاع المفتاح بالأعمدة ثم فك كامل.
- سكة حديدية/سكيتالي: مسح كل الأطوال (2..12) وترتيبها بمربع كاي.
- XOR أحادي البايت: مسح 255 مفتاحًا على مدخل Hex وإرجاع المقروءة.
- أتباش/ROT13: تطبيق مباشر (عكسيان ذاتيًا).
كل ما يحتاج مفتاحًا كبيرًا (عمودي/بلايفير/إنجما/حاويات AEAD) يُذكر كملاحظة
بدل ناتج مضلل. النتائج مرتبة بالجودة، ومقيدة بعدد معقول."""
import base64
import binascii
import re
from collections import Counter

from services.detector import (EN_FREQ, _vig_decrypt, caesar_solutions,
                               chi_squared, index_of_coincidence,
                               vigenere_periods, vigenere_solve)
from utils.errors import CiphersGatewayError

_MIN_LETTERS = 18          # حد التحليل الإحصائي للحروف
_MAX_SOLUTIONS = 8


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 9 <= b <= 13 or 32 <= b < 127 or b >= 128)
    return ok / len(data)


def _letters(text: str) -> str:
    return "".join(ch for ch in text.upper() if "A" <= ch <= "Z")


def _clean_result(text: str) -> bool:
    """يُقبل الناتج إذا كان نصًا مقروءًا بما يكفي."""
    if not text or not text.strip():
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    if printable / len(text) < 0.92:
        return False
    letters = _letters(text)
    # IC معبر فقط للنصوص الطويلة؛ القصيرة (البانغرام) تُحكم بمقروئية + χ² لاحقًا
    if len(letters) >= 60 and index_of_coincidence(letters) < 0.028:
        return False                       # توزيع شبه عشوائي — ناتج خاطئ
    return True


def _direct_decode(text: str):
    """فك مباشر عبر كل فكو الترميزات المقبولة — (معرف، نتيجة، ثقة)."""
    from ciphers.encoding import base_n, binary, morse, web_encodings
    from ciphers.classical import bacon, polybius
    stripped = text.strip()
    compact = re.sub(r"\s+", "", stripped)
    out = []

    def add(aid, result, conf):
        if _clean_result(str(result)):
            out.append((aid, str(result), conf))

    attempts = [
        ("base64", lambda: base_n._as_text(base_n.b64_decode(stripped)), 0.9),
        ("base32", lambda: base_n._as_text(base_n.b32_decode(stripped)), 0.85),
        ("base58", lambda: base_n._as_text(base_n.b58_decode(stripped)), 0.55),
        ("base62", lambda: base_n._as_text(base_n.b62_decode(stripped)), 0.55),
        ("base85", lambda: base_n._as_text(base_n.b85_decode(stripped)), 0.8),
        ("base91", lambda: base_n._as_text(base_n.b91_decode(stripped)), 0.7),
        ("hex", lambda: base_n._as_text(base_n.hex_decode(stripped)), 0.9),
        ("binary", lambda: binary.binary_to_text(stripped), 0.95),
        ("octal", lambda: base_n.octal_decode(stripped), 0.9),
        ("ascii", lambda: base_n.decimal_decode(stripped), 0.9),
        ("morse", lambda: morse.morse_decode(stripped), 0.95),
        ("url", lambda: base_n.url_decode(stripped), 0.85),
        ("htmlent", lambda: web_encodings.html_decode(stripped), 0.7),
        ("a1z26", lambda: web_encodings.a1z26_decode(stripped), 0.9),
        ("polybius", lambda: polybius.polybius_decode(stripped), 0.85),
        ("bacon", lambda: bacon.bacon_decode(stripped), 0.9),
        ("atbash", lambda: _atbash_en(stripped), 0.6),
        ("rot13", lambda: _rot13(stripped), 0.5),
    ]
    for aid, fn, conf in attempts:
        try:
            add(aid, fn(), conf)
        except CiphersGatewayError:
            continue
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue

    # Base64 متداخل (مرتان) — حيلة شائعة
    try:
        once = base64.b64decode(compact, validate=True)
        twice = base64.b64decode(once, validate=True)
        add("base64", twice.decode("utf-8"), 0.95)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        pass
    return out


def _atbash_en(text: str) -> str:
    from ciphers.classical.atbash_rot import atbash_cipher
    return atbash_cipher(text, "en")


def _rot13(text: str) -> str:
    from ciphers.classical.atbash_rot import rot13_cipher
    return rot13_cipher(text)


def _caesar_best(text: str):
    letters = _letters(text)
    if len(letters) < _MIN_LETTERS:
        return []
    sols = caesar_solutions(letters, "en", top=3)
    from ciphers.classical.caesar import caesar_cipher
    out = []
    for shift, score, _preview in sols:
        full = caesar_cipher(text, shift, "en", decrypt=True)
        if _clean_result(full):
            out.append(("caesar", full, max(0.5, 1.0 - score / 200),
                        {"shift": shift}))
    return out


def _refine_key(letters: str, key: str, mode: str = "standard") -> str:
    """تنقيح تنازلي: لكل موضع جرّب الأبجدية كاملة وأبقِ الأفضل لـχ² الكامل."""
    from alphabets import ENGLISH
    from services.detector import chi_squared as _chi
    from services.detector import EN_FREQ as _FREQ
    key = list(key)
    for _pass in range(2):
        for i in range(len(key)):
            best = None
            for c in ENGLISH:
                trial = key.copy()
                trial[i] = c
                plain = _vig_decrypt(letters, "".join(trial), mode)
                sc = _chi(plain, _FREQ)
                if best is None or sc < best[0]:
                    best = (sc, c)
            key[i] = best[1]
    return "".join(key)


def _vigenere_best(text: str):
    letters = _letters(text)
    if len(letters) < 60:                     # الاسترجاع يحتاج نصًا طويلًا
        return []
    periods = vigenere_periods(letters, top=2)
    out = []
    for period, ic in periods:
        key = vigenere_solve(letters, period, "standard")[0]
        key = _refine_key(letters, key)       # يصلح الانحرافات العمودية
        plain = _vig_decrypt(letters, key)
        score = chi_squared(plain, EN_FREQ)
        out.append(("vigenere", plain, max(0.4, 1.0 - score / 200),
                    {"key": key, "period": period}))
        break
    return out


_COMMON_BIGRAMS = ("th", "he", "in", "er", "an", "re", "on", "at", "en",
                   "nd", "ti", "es", "or", "te", "of", "ed", "is", "it",
                   "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as")


def _bigram_score(text: str) -> float:
    """نسبة الثنائيات الشائعة — مقياس التبديلات (التكرارات متطابقة فيها)."""
    s = _letters(text).lower()
    if len(s) < 6:
        return 0.0
    hits = sum(s.count(b) for b in _COMMON_BIGRAMS)
    return hits / (len(s) - 1)


def _transposition_best(text: str):
    """مسح القضبان/الحزام 2..12 وترتيب النواتج بالثنائيات الشائعة."""
    from ciphers.classical import railfence, scytale
    letters = _letters(text)
    if len(letters) < _MIN_LETTERS:
        return []
    out = []
    for r in range(2, 13):
        try:
            cand = railfence.railfence_cipher(text, r, decrypt=True)
            out.append(("railfence", cand, _bigram_score(cand), {"rails": r}))
        except CiphersGatewayError:
            continue
    for band in range(2, 13):
        try:
            cand = scytale.scytale_decrypt(f"{len(letters)}|"
                                            + _letters(text), band)
            out.append(("scytale", cand, _bigram_score(cand), {"band": band}))
        except CiphersGatewayError:
            continue
    out.sort(key=lambda x: -x[2])
    return [(aid, txt, max(0.35, min(0.95, sc * 2.2)), meta)
            for aid, txt, sc, meta in out[:2] if sc > 0.04]


def _xor_single_byte(text: str):
    compact = re.sub(r"\s+", "", text.strip())
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){4,}", compact):
        return []
    try:
        raw = bytes.fromhex(compact)
    except ValueError:
        return []
    out = []
    for k in range(1, 256):
        plain = bytes(b ^ k for b in raw)
        if _printable_ratio(plain) < 0.95:
            continue
        try:
            txt = plain.decode("utf-8")
        except UnicodeDecodeError:
            continue
        score = chi_squared(_letters(txt), EN_FREQ)
        out.append(("xor", txt, max(0.4, 1.0 - score / 250),
                    {"key_hex": format(k, "02x")}))
    out.sort(key=lambda x: -x[2])
    return out[:2]


def _reverse(text: str):
    rev = text[::-1]
    if _clean_result(rev) and _letters(rev):
        ic = index_of_coincidence(_letters(rev))
        if ic > 0.055 and chi_squared(_letters(rev), EN_FREQ) < 90:
            return [("reverse", rev, 0.5, {})]
    return []


def autosolve(text: str):
    """يعيد (solutions, notes):
    solutions: [{algo, result, conf, meta}] مرتبة بالثقة تنازليًا.
    notes: [{label, reason}] لأنواع لا يمكن حلها آليًا بالعدالة."""
    from utils.validation import require_text
    require_text(text)
    solutions = []
    for aid, result, conf, *meta in (
            _direct_decode(text) + _caesar_best(text)
            + _vigenere_best(text) + _transposition_best(text)
            + _xor_single_byte(text) + _reverse(text)):
        solutions.append({"algo": aid, "result": result, "conf": conf,
                          "meta": (meta[0] if meta else {})})
    solutions.sort(key=lambda s: -s["conf"])
    # إزالة مكرر: نفس الناتج من أكثر من مسار
    seen, unique = set(), []
    for s in solutions:
        sig = (s["algo"], s["result"][:120])
        if sig not in seen:
            seen.add(sig)
            unique.append(s)
    notes = _notes_for_unsolvable(text)
    return unique[:_MAX_SOLUTIONS], notes


def _notes_for_unsolvable(text: str):
    notes = []
    compact = re.sub(r"\s+", "", text.strip())
    if compact.startswith("-----BEGIN"):
        notes.append(("pem", "det.note.pem"))
    for magic, note in ((b"CGW1", "det.container_aead"),
                        (b"CGC1", "det.container_cbc"),
                        (b"CGR1", "det.container_rsa"),
                        (b"CGX1", "det.container_ecies"),
                        (b"CGE1", "det.container_elgamal"),
                        (b"CGA2", "det.container_aesmodes"),
                        (b"CGS1", "det.container_cast"),
                        (b"CGT1", "det.container_twofish")):
        import base64 as _b
        try:
            raw = _b.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if raw[:4] == magic:
            notes.append(("__home__", note))
            break
    from ciphers.hashing import HASH_LENGTHS
    low = compact.lower()
    if re.fullmatch(r"[0-9a-f]{32,128}", low) and len(low) in HASH_LENGTHS:
        notes.append(("__hashing__", "det.hash"))
    return notes
