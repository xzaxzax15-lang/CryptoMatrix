"""كاشف الخوارزمية — يحلل نصًا مشفرًا ويقترح الأنواع المحتملة مع طريقة الحل.

طبقتان:
1) بنيوية: شكل المحارف (ثنائي/مورس/هكس/بيس64/...) وحاويات هذا التطبيق المعروفة.
2) إحصائية: معامل التطابق IC ومربع كاي χ² لتصنيف أحادي/متعدد الأبجديات،
   مع حل تلقائي مقترح لقيصر (كل الإزاحات مرتبة) وفيجنير (طول المفتاح + المفتاح).

كل النتائج تخمينات مرتبة بثقة 0..1 — لا يوجد يقين هنا بطبيعة الحال.
"""
import base64
import binascii
import math
import re
from collections import Counter

from alphabets import ARABIC, ENGLISH
from ciphers.hashing import HASH_LENGTHS

# ---------------------------------------------------------------- جداول التواتر
_EN_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ"
_EN_FREQ = [12.70, 9.06, 8.17, 7.51, 6.97, 6.75, 6.33, 6.09, 5.99, 4.25,
            4.03, 2.78, 2.76, 2.41, 2.36, 2.23, 2.02, 1.97, 1.93, 1.49,
            0.98, 0.77, 0.15, 0.15, 0.095, 0.074]
EN_FREQ = {ch: p / 100 for ch, p in zip(_EN_ORDER, _EN_FREQ)}

_AR_ORDER = "اليمرنوهبتدعسفقحكجشصضطظغثخزذ"
_AR_FREQ = [11.5, 9.8, 7.4, 5.2, 5.0, 4.6, 4.0, 3.6, 3.4, 3.3, 2.9, 3.0,
            2.2, 2.0, 2.0, 2.4, 1.7, 1.3, 1.2, 0.8, 1.0, 0.4, 0.6, 0.8,
            0.7, 0.9, 1.1, 1.1]
_tot = sum(_AR_FREQ)
AR_FREQ = {ch: p / _tot for ch, p in zip(_AR_ORDER, _AR_FREQ)}

IC_ENGLISH, IC_ARABIC = 0.0667, 0.0755
IC_RANDOM = lambda n: 1.0 / n          # noqa: E731


# ---------------------------------------------------------------- أدوات إحصائية
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def index_of_coincidence(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def chi_squared(letters: str, table) -> float:
    n = len(letters)
    if not n:
        return float("inf")
    counts = Counter(letters)
    total = sum(table.values())
    score = 0.0
    for ch, p in table.items():
        expected = n * (p / total)
        observed = counts.get(ch, 0)
        score += (observed - expected) ** 2 / max(expected, 1e-9)
    return score


def _shift_letters(letters: str, alphabet: str, delta: int) -> str:
    n = len(alphabet)
    pos = {c: i for i, c in enumerate(alphabet)}
    return "".join(alphabet[(pos[ch] + delta) % n] for ch in letters)


def _try_utf8(data: bytes):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


# ---------------------------------------------------------------- حل قيصر
def caesar_solutions(cipher_letters: str, lang: str = "en", top: int = 5):
    """كل الإزاحات مرتبة بأفضلية χ² — يعيد [(shift, score, preview)]."""
    alphabet = ENGLISH if lang == "en" else ARABIC
    table = EN_FREQ if lang == "en" else AR_FREQ
    out = []
    for k in range(1, len(alphabet)):
        plain = _shift_letters(cipher_letters, alphabet, -k)
        out.append((k, chi_squared(plain, table), plain[:60]))
    out.sort(key=lambda x: x[1])
    return out[:top]


def atbash_score(cipher_letters: str, lang: str = "en"):
    alphabet = ENGLISH if lang == "en" else ARABIC
    table = EN_FREQ if lang == "en" else AR_FREQ
    n = len(alphabet)
    rev = alphabet[::-1]
    plain = "".join(rev[alphabet.index(ch)] for ch in cipher_letters)
    return chi_squared(plain, table), plain[:60]


# ---------------------------------------------------------------- حل فيجنير
def vigenere_periods(cipher_letters: str, max_period: int = 12, top: int = 4):
    """أطوال المفاتيح 2..12 بمتوسط IC — الأفضل ثم أصغر طول قريب منه.
    الأعمدة القصيرة ترفع IC زائفًا، لذا نفضل أصغر طول ضمن 95% من الأعلى."""
    n = len(cipher_letters)
    results = []
    for period in range(2, min(max_period, max(2, n // 6)) + 1):
        ics = [index_of_coincidence(cipher_letters[i::period])
               for i in range(period)]
        results.append((period, sum(ics) / period))
    if not results:
        return []
    best = max(ic for _, ic in results)
    threshold = max(0.045, 0.85 * best)
    strong = [r for r in results if r[1] >= threshold] or results
    primary = min(strong, key=lambda r: r[0])            # أصغر طول قوي
    ranked = [primary] + [r for r in sorted(results, key=lambda x: -x[1])
                          if r[0] != primary[0]]
    return ranked[:top]


def vigenere_solve(cipher_letters: str, period: int, mode: str = "standard"):
    """استرجاع المفتاح عمودًا عمودًا بأقل χ².
    standard: P=(C-K)؛ beaufort: P=(K-C)."""
    from alphabets import ENGLISH
    alphabet = ENGLISH
    n = len(alphabet)
    key, total = [], 0.0
    for col in range(period):
        column = cipher_letters[col::period]
        best = None
        for k in range(n):
            if mode == "beaufort":
                plain = "".join(alphabet[(k - alphabet.index(c)) % n] for c in column)
            else:
                plain = _shift_letters(column, alphabet, -k)
            score = chi_squared(plain, EN_FREQ)
            if best is None or score < best[0]:
                best = (score, k)
        total += best[0]
        key.append(alphabet[best[1]])
    return "".join(key), total / max(period, 1)


def _vig_decrypt(cipher_letters: str, key: str, mode: str = "standard") -> str:
    from alphabets import ENGLISH
    alphabet = ENGLISH
    n = len(alphabet)
    out = []
    for i, ch in enumerate(cipher_letters):
        k = alphabet.index(key[i % len(key)])
        p = alphabet.index(ch)
        if mode == "beaufort":
            out.append(alphabet[(k - p) % n])
        else:
            out.append(alphabet[(p - k) % n])
    return "".join(out)


# ---------------------------------------------------------------- الكشف البنيوي
def _classify_structural(text: str):
    """قائمة مرشحين بنيويين [(id, conf, extra)] — extra بيانات إضافية للعرض."""
    out = []
    stripped = text.strip()
    compact = re.sub(r"\s+", "", stripped)

    # ثنائي
    if compact and set(compact) <= {"0", "1"}:
        ok = len(compact) % 8 == 0
        out.append(("binary", 0.95 if ok else 0.55, {"len": len(compact)}))

    # مورس
    if re.fullmatch(r"[.\-/ ]+", stripped) and ("." in stripped or "-" in stripped):
        out.append(("morse", 0.95, {}))

    # بيكون A/B أو 0/1 بمجموعات 5
    bacon_tokens = stripped.split()
    if bacon_tokens and all(re.fullmatch(r"[ABab01]{5}", t) for t in bacon_tokens):
        out.append(("bacon", 0.9, {"groups": len(bacon_tokens)}))

    # عشري (أرقام مفصولة بمسافات 0..255)
    dec_tokens = stripped.replace(",", " ").split()
    if dec_tokens and all(t.isdigit() and len(t) <= 3 and int(t) <= 255
                          for t in dec_tokens) and any(int(t) > 1 for t in dec_tokens):
        out.append(("decimal", 0.8 if any(int(t) > 7 for t in dec_tokens) else 0.45, {}))

    # ثماني (مجموعات 3 أرقام 0-7)
    if dec_tokens and all(re.fullmatch(r"[0-7]{3}", t) for t in dec_tokens):
        out.append(("octal", 0.85, {}))

    # بوليبيوس (أرقام 1-5 فقط بعد إزالة الفراغات، عدد زوجي)
    if compact.isdigit() and compact and set(compact) <= set("12345"):
        out.append(("polybius", 0.85 if len(compact) % 2 == 0 else 0.4,
                    {"len": len(compact)}))

    # هكس
    if compact and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", compact):
        raw = bytes.fromhex(compact)
        preview = _try_utf8(raw)
        ent = entropy(raw)
        if preview and all(ch.isprintable() or ch in "\n\r\t" for ch in preview):
            out.append(("hex_text", 0.95, {"preview": preview[:80]}))
        else:
            out.append(("hex_blob", 0.8, {"entropy": round(ent, 2)}))
        for length, algos in sorted(HASH_LENGTHS.items()):
            if length == len(compact) and set(compact.lower()) <= set("0123456789abcdef"):
                out.append(("hash", 0.9, {"algos": algos, "length": length}))
                break

    # Base64
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) and len(compact) % 4 == 0:
        try:
            raw = base64.b64decode(compact, validate=True)
            preview = _try_utf8(raw)
            magic = raw[:4]
            if magic == b"CGW1":
                algo = {1: "AES-256-GCM", 2: "ChaCha20-Poly1305"}.get(raw[5], "?")
                out.append(("container_aead", 0.99, {"algo": algo}))
            elif magic == b"CGC1":
                out.append(("container_cbc", 0.99, {}))
            elif magic == b"CGR1":
                out.append(("container_rsa", 0.99, {}))
            elif magic == b"CGX1":
                curve = "X25519" if raw[6] == 32 else "P-256"
                out.append(("container_ecies", 0.99, {"algo": curve}))
            elif magic == b"CGE1":
                out.append(("container_elgamal", 0.99, {}))
            elif magic == b"CGA2":
                mode = {1: "CTR", 2: "ECB", 3: "CFB"}.get(raw[5], "?")
                out.append(("container_aesmodes", 0.99, {"algo": mode}))
            elif magic == b"CGS1":
                out.append(("container_cast", 0.99, {}))
            elif magic == b"CGT1":
                out.append(("container_twofish", 0.99, {}))
            elif preview and all(ch.isprintable() or ch in "\n\r\t" for ch in preview):
                out.append(("base64_text", 0.9, {"preview": preview[:80]}))
            else:
                out.append(("base64_blob", 0.75, {"entropy": round(entropy(raw), 2)}))
        except (binascii.Error, ValueError):
            pass

    # Base32
    if re.fullmatch(r"[A-Z2-7]+={0,6}", compact) and len(compact) % 8 == 0 and len(compact) >= 8:
        try:
            base64.b32decode(compact)
            out.append(("base32", 0.85, {}))
        except (binascii.Error, ValueError):
            pass

    # Base58 (بدون 0OIl)
    if compact and not set(compact) & set("0OIl+/=") and re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", compact):
        try:
            from ciphers.encoding.base_n import b58_decode
            raw = b58_decode(compact)
            preview = _try_utf8(raw)
            out.append(("base58", 0.6 if preview else 0.45,
                        {"preview": (preview or "")[:60]}))
        except Exception:
            pass

    # URL encoding
    if re.search(r"%[0-9a-fA-F]{2}", stripped) or ("&" in stripped and "=" in stripped):
        out.append(("url", 0.85 if "%" in stripped else 0.5, {}))

    # رأس columnar / ADFGVX (طول|)
    if re.match(r"^\d{1,6}\|", stripped):
        body = stripped.split("|", 1)[1]
        if set(body.upper()) <= set("ADFGVX"):
            out.append(("adfgvx", 0.95, {}))
        else:
            out.append(("columnar", 0.95, {}))

    # ADFGVX بلا رأس
    if re.fullmatch(r"[ADFGVXadfgvx ]+", stripped) and len(stripped.replace(" ", "")) >= 6:
        out.append(("adfgvx_raw", 0.6, {}))

    # PEM
    if stripped.startswith("-----BEGIN"):
        out.append(("pem", 0.99, {}))

    return out


# ---------------------------------------------------------------- الكشف الإحصائي
def _classify_statistical(text: str):
    """تحليل حروفي: mono/poly/transposition + حل قيصر مقترح."""
    out = []
    en_letters = "".join(ch for ch in text.upper() if "A" <= ch <= "Z")
    ar_letters = "".join(ch for ch in text if ch in ARABIC)
    lang, letters = ("en", en_letters) if len(en_letters) >= len(ar_letters) else ("ar", ar_letters)
    if len(letters) < 20:
        return out, None
    alphabet = ENGLISH if lang == "en" else ARABIC
    table = EN_FREQ if lang == "en" else AR_FREQ
    ic_value = index_of_coincidence(letters)
    expected_ic = IC_ENGLISH if lang == "en" else IC_ARABIC
    stats = {"lang": lang, "ic": round(ic_value, 4), "letters": len(letters),
             "expected_ic": round(expected_ic, 3)}

    if ic_value >= expected_ic * 0.85:                 # أحادي الأبجدية
        chi_plain = chi_squared(letters, table)
        if chi_plain < 60 and lang == "en":            # ترددات إنجليزية سليمة
            out.append(("english_or_transposition", 0.7, {}))
        else:
            sols = caesar_solutions(letters, lang, top=1)
            if sols and sols[0][1] < 80:
                out.append(("caesar", 0.85,
                            {"shift": sols[0][0], "preview": sols[0][2]}))
            else:
                ab_score, ab_preview = atbash_score(letters, lang)
                if ab_score < 80:
                    out.append(("atbash", 0.7, {"preview": ab_preview}))
                else:
                    out.append(("mono_substitution", 0.75, {}))
    else:                                              # متعدد الأبجديات
        periods = vigenere_periods(letters)
        if periods:
            best_period = periods[0][0]
            extra = {"period": best_period, "ic": round(periods[0][1], 4)}
            if lang == "en":
                std_key, std_score = vigenere_solve(letters, best_period, "standard")
                bf_key, bf_score = vigenere_solve(letters, best_period, "beaufort")
                if std_score <= bf_score:
                    extra.update({"key": std_key, "mode": "standard",
                                  "preview": _vig_decrypt(letters, std_key)[:60]})
                else:
                    extra.update({"key": bf_key, "mode": "beaufort",
                                  "preview": _vig_decrypt(letters, bf_key, "beaufort")[:60]})
            out.append(("polyalphabetic", 0.8, extra))
    return out, stats


# ---------------------------------------------------------------- الواجهة
def detect(text: str):
    """يعيد (candidates, stats) — المرشحون مرتبون تنازليًا بالثقة.
    تطابق بنيوي ≥0.9 (حاوية/هاش/مورس…) يُسكِت التخمين الإحصائي المشوش."""
    from utils.errors import EmptyInputError
    from utils.validation import require_text
    require_text(text)
    cands = [{"id": cid, "conf": conf, "extra": extra}
             for cid, conf, extra in _classify_structural(text)]
    if not any(c["conf"] >= 0.9 for c in cands):
        stat_cands, stats = _classify_statistical(text)
        cands += [{"id": c, "conf": conf, "extra": e} for c, conf, e in stat_cands]
    else:
        _, stats = _classify_statistical(text)     # الإحصاءات تُحسب دائمًا للعرض
    cands.sort(key=lambda c: -c["conf"])
    # إزالة تكرار نفس المعرف مع إبقاء الأعلى
    seen, unique = set(), []
    for c in cands:
        if c["id"] not in seen:
            seen.add(c["id"])
            unique.append(c)
    if stats is None:
        stats = {"lang": "-", "ic": 0.0, "letters": 0, "expected_ic": 0.0}
    stats["entropy"] = round(entropy(text.encode("utf-8")), 2)
    stats["length"] = len(text)
    return unique[:8], stats


# أدوات كشف مرتبطة بصفحة الخوارزمية في الواجهة
TOOL_MAP = {
    "binary": "binary", "morse": "morse", "bacon": "bacon", "decimal": "ascii",
    "octal": "octal", "polybius": "polybius", "hex_text": "hex", "hex_blob": "hex",
    "hash": "__hashing__", "base64_text": "base64", "base64_blob": "base64",
    "base32": "base32", "base58": "base58", "url": "url", "columnar": "columnar",
    "adfgvx": "adfgvx", "adfgvx_raw": "adfgvx", "container_aead": "__home__",
    "container_cbc": "aescbc", "container_rsa": "rsa", "pem": "__keys__",
    "english_or_transposition": "railfence", "caesar": "caesar", "atbash": "atbash",
    "mono_substitution": "substitution", "polyalphabetic": "vigenere",
    "container_ecies": "ecies", "container_elgamal": "elgamal",
    "container_aesmodes": "aesmodes", "container_cast": "cast",
    "container_twofish": "twofish",
}
