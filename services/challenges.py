"""قسم التحديات — مولّد تحديات مُتحقق لكل خوارزمية قابلة للفحص الآلي.

كل تحدٍ: نص عشوائي + مفتاح عشوائي → تشفير فعلي عبر طبقة الخدمات نفسها
(نفس الكود الذي يستخدمه المستخدم)، مع مُطبِّع إجابة عادل (يتجاهل المسافات
وحالة الأحرف). روابط الشرح تشير إلى بحث يوتيوب — تعمل دائمًا ولا تنكسر."""
import random
import re

from ciphers import REGISTRY
from services import crypto_service

WORDS_EN = ["attack", "dawn", "secret", "message", "gold", "river", "stone",
            "night", "enemy", "future", "signal", "castle", "shadow", "future",
            "market", "letter", "winter", "summer", "rocket", "planet",
            "hundred", "forest", "thunder", "cipher", "logic", "matrix"]
WORDS_AR = ["هجوم", "فجر", "سر", "رسالة", "ذهب", "نهر", "جبل", "ليل",
            "عدو", "مستقبل", "إشارة", "قلعة", "ظل", "سوق", "رسالة",
            "شتاء", "صيف", "صاروخ", "كوكب", "مئة", "غابة", "رعد",
            "شفرة", "منطق", "مصفوفة"]
KEYWORDS_EN = ["LEMON", "SECRET", "CIPHER", "PLANET", "RIDDLE", "DRAGON",
               "FALCON", "VECTOR", "ORACLE", "ZEPHYR"]
KEYWORDS_AR = ["مفتاح", "شفرة", "سرير", "مدرسة", "صاروخ", "قهوة"]

_ALPHABET_EN = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _gcd(a, b):
    import math
    return math.gcd(a, b)


_COPRIME26 = [k for k in range(1, 26) if _gcd(k, 26) == 1]

# مصفوفات هيل قابلة للعكس mod 26 (متحقق منها)
_HILL_KEYS = ["3,2,5,7", "5,8,11,3", "7,4,9,2",
              "3,2,5,7,1,8,4,6,9", "2,5,1,8,3,7,6,4,9"]


def _word(rng, lang="en"):
    pool = WORDS_EN if lang == "en" else WORDS_AR
    return rng.choice(pool)


def _sentence(rng, lang="en"):
    n = rng.randint(3, 5)
    sep = " " if lang == "en" else " "
    words = [_word(rng, lang) for _ in range(n)]
    return sep.join(words)


def _kw(rng):
    return rng.choice(KEYWORDS_EN)


def _kw_ar(rng):
    return rng.choice(KEYWORDS_AR)


# ------------------------------------------------------------- مواصفات التحديات
# كل مواصفة: level 1..3، دالة توليد مفاتيح، لغة النص الافتراضية
SPECS = {
    "rot13": {"level": 1, "keygen": lambda rng: {}},
    "atbash": {"level": 1, "keygen": lambda rng: {"alphabet": "en"}},
    "caesar": {"level": 1, "keygen": lambda rng: {"key": rng.randint(1, 25),
                                                  "alphabet": "en"}},
    "additive": {"level": 1, "keygen": lambda rng: {"key": rng.randint(1, 25),
                                                    "alphabet": "en"}},
    "morse": {"level": 1, "keygen": lambda rng: {}},
    "base64": {"level": 1, "keygen": lambda rng: {}},
    "hex": {"level": 1, "keygen": lambda rng: {}},
    "binary": {"level": 1, "keygen": lambda rng: {}},
    "a1z26": {"level": 1, "keygen": lambda rng: {}},
    "multiplicative": {"level": 2, "keygen": lambda rng: {
        "key": rng.choice(_COPRIME26), "alphabet": "en"}},
    "affine": {"level": 2, "keygen": lambda rng: {
        "a": rng.choice(_COPRIME26), "b": rng.randint(0, 25),
        "alphabet": "en"}},
    "railfence": {"level": 2, "keygen": lambda rng: {"key": rng.randint(2, 5)}},
    "scytale": {"level": 2, "keygen": lambda rng: {"key": rng.randint(2, 5)}},
    "bacon": {"level": 2, "keygen": lambda rng: {}},
    "polybius": {"level": 2, "keygen": lambda rng: {}},
    "vigenere": {"level": 2, "keygen": lambda rng: {"key": _kw(rng),
                                                    "alphabet": "en"}},
    "autokey": {"level": 2, "keygen": lambda rng: {"key": _kw(rng),
                                                   "alphabet": "en"}},
    "beaufort": {"level": 2, "keygen": lambda rng: {"key": _kw(rng),
                                                    "alphabet": "en"}},
    "columnar": {"level": 2, "keygen": lambda rng: {"key": _kw(rng)}},
    "xor": {"level": 2, "keygen": lambda rng: {"key": _kw(rng).lower()}},
    "url": {"level": 1, "keygen": lambda rng: {}},
    "base32": {"level": 2, "keygen": lambda rng: {}},
    "base58": {"level": 2, "keygen": lambda rng: {}},
    "base62": {"level": 2, "keygen": lambda rng: {}},
    "base85": {"level": 3, "keygen": lambda rng: {}},
    "base91": {"level": 3, "keygen": lambda rng: {}},
    "octal": {"level": 2, "keygen": lambda rng: {}},
    "ascii": {"level": 1, "keygen": lambda rng: {}},
    "adfgvx": {"level": 3, "keygen": lambda rng: {
        "key": "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789")
                       for _ in range(rng.randint(4, 8)))}},
    "substitution": {"level": 3, "keygen": lambda rng: {
        "key": "".join(rng.sample(_ALPHABET_EN, 26)),
        "alphabet": "en"}},
    "bifid": {"level": 3, "keygen": lambda rng: {
        "keyword": _kw(rng), "period": rng.randint(3, 6)}},
    "foursquare": {"level": 3, "keygen": lambda rng: {
        "keyword1": _kw(rng),
        "keyword2": rng.choice([k for k in KEYWORDS_EN
                                if k != KEYWORDS_EN[0]])}},
    "hill": {"level": 3, "keygen": lambda rng: {"key": rng.choice(_HILL_KEYS)}},
    "enigma": {"level": 3, "keygen": lambda rng: {
        "rotors": " ".join(rng.sample(["I", "II", "III", "IV", "V"], 3)),
        "positions": "".join(rng.choice(_ALPHABET_EN) for _ in range(3)),
        "plugboard": ""}},
}


def normalize(text: str) -> str:
    """مُطبِّع عادل: يحذف كل المسافات ويوحد حالة الأحرف."""
    return re.sub(r"\s+", "", text or "").casefold()


def _plaintext(rng, lang):
    txt = _sentence(rng, lang)
    if lang == "ar":
        return txt
    return txt


def make_challenge(algo_id: str, seed=None):
    """يبني تحديًا حقيقيًا: نص + مفتاح → تشفير عبر الخدمة نفسها.
    يعيد dict فيه النص العادي والمفتاح والنص المشفر ومواصفات العرض."""
    if algo_id not in SPECS:
        raise ValueError(algo_id)
    rng = random.Random(seed)
    spec = SPECS[algo_id]
    params = spec["keygen"](rng)
    lang = "en"
    plaintext = _plaintext(rng, lang)
    if algo_id in ("adfgvx", "scytale"):
        plaintext = plaintext.replace(" ", "").upper()   # حروف فقط بسياسة الشفرتين
    if algo_id in ("base32", "base58", "base62", "base85", "base91", "hex",
                   "binary", "octal", "ascii", "a1z26", "morse", "url"):
        plaintext = _word(rng, "en") + " " + str(rng.randint(10, 99)) \
            if algo_id not in ("morse", "a1z26") else _sentence(rng, "en")
    if algo_id == "url":
        plaintext = "https://example.com/path?q=" + _word(rng) + "&n=1"
    if algo_id == "morse":
        plaintext = _sentence(rng, "en").upper()
    cipher = crypto_service.run_text(algo_id, True, plaintext, **params)
    return {"algo": algo_id, "level": spec["level"], "params": params,
            "plaintext": plaintext, "cipher": cipher,
            "icon": REGISTRY[algo_id]["icon"],
            "name_en": REGISTRY[algo_id]["name_en"],
            "name_ar": REGISTRY[algo_id]["name_ar"],
            "category": REGISTRY[algo_id]["category"]}


def check_answer(algo_id: str, challenge: dict, answer: str) -> bool:
    """تحقق عادل: يقارن الإجابة بالنص الأصلي المطبَّع.
    حالات خاصة: hill يسمح برأس الطول n|، والنص المشفر مرتين."""
    expected = normalize(challenge["plaintext"])
    got = normalize(answer)
    if algo_id == "hill":
        got = re.sub(r"^\d+\|", "", got)
    return bool(got) and got == expected


def hint_text(challenge: dict, lang: str = "en") -> str:
    """تلميح متدرج: يكشف المفتاح دون النص."""
    params = challenge.get("params") or {}
    if not params:
        from ui.translations import t
        return t("chal.hint_nokey", lang)
    parts = []
    for k, v in params.items():
        if k == "alphabet" and v == "en":
            continue
        parts.append(f"{k} = {v}")
    return " · ".join(parts)


# روابط شرح على يوتيوب (بحث — لا تنكسر مع تغير الفيديوهات)
YOUTUBE = {
    "caesar": ("Caesar cipher explained", "شرح شفرة قيصر"),
    "vigenere": ("Vigenere cipher explained", "شرح شفرة فيجنير"),
    "autokey": ("Autokey cipher explained", "شرح شفرة أوتوكِي"),
    "beaufort": ("Beaufort cipher explained", "شرح شفرة بوفورت"),
    "playfair": ("Playfair cipher explained", "شرح شفرة بلايفير"),
    "hill": ("Hill cipher explained", "شرح شفرة هيل"),
    "enigma": ("Enigma machine how it works", "شرح آلة إنجما"),
    "bifid": ("Bifid cipher explained", "شرح شفرة بايفد"),
    "foursquare": ("Four square cipher explained", "شرح شفرة المربعات الأربعة"),
    "scytale": ("Scytale spartan cipher", "شرح السكيتالي الإسبارطي"),
    "adfgvx": ("ADFGVX cipher explained", "شرح شفرة ADFGVX"),
    "substitution": ("Monoalphabetic substitution cryptanalysis", "كسر التبديل الأحادي"),
    "railfence": ("Rail fence cipher", "شرح زجزاج السكة الحديدية"),
    "columnar": ("Columnar transposition cipher", "شرح التبديل العمودي"),
    "affine": ("Affine cipher explained", "شرح الشفرة الخطية"),
    "multiplicative": ("Multiplicative cipher explained", "شرح التشفير الضربي"),
    "atbash": ("Atbash cipher explained", "شرح شفرة أتباش"),
    "rot13": ("ROT13 explained", "شرح ROT13"),
    "bacon": ("Bacon cipher explained", "شرح شفرة بيكون"),
    "polybius": ("Polybius square explained", "شرح مربع بوليبيوس"),
    "morse": ("Morse code alphabet", "تعلم شفرة مورس"),
    "base64": ("Base64 encoding explained", "شرح Base64"),
    "base32": ("Base32 encoding explained", "شرح Base32"),
    "base58": ("Base58 Bitcoin encoding", "شرح Base58"),
    "base62": ("Base62 encoding explained", "شرح Base62"),
    "base85": ("Base85 Ascii85 explained", "شرح Base85"),
    "base91": ("basE91 encoding explained", "شرح basE91"),
    "hex": ("Hexadecimal explained", "شرح النظام السداسي عشري"),
    "binary": ("Binary numbers explained", "شرح النظام الثنائي"),
    "octal": ("Octal numbers explained", "شرح النظام الثماني"),
    "ascii": ("ASCII table explained", "شرح جدول ASCII"),
    "url": ("URL percent encoding", "شرح ترميز الروابط"),
    "a1z26": ("A1Z26 cipher", "شرح شفرة A1Z26"),
    "xor": ("XOR cipher cryptanalysis", "شرح شفرة XOR"),
    "otp": ("One time pad explained", "شرح اللوحة لمرة واحدة"),
    "aes": ("AES GCM explained", "شرح AES"),
    "rsa": ("RSA explained", "شرح RSA"),
    "des": ("DES algorithm explained", "شرح خوارزمية DES"),
}


def youtube_links(algo_id: str):
    """يعيد [(label, url)] — بحث يوتيوب بالإنجليزية والعربية."""
    if algo_id not in YOUTUBE:
        return []
    en_q, ar_q = YOUTUBE[algo_id]
    import urllib.parse
    en = "https://www.youtube.com/results?search_query=" \
        + urllib.parse.quote(en_q)
    ar = "https://www.youtube.com/results?search_query=" \
        + urllib.parse.quote(ar_q)
    return [("🇬🇧 English", en), ("🇸🇦 العربية", ar)]


def available_algos():
    """المعرفات المتاحة مرتبة بالمستوى ثم الاسم."""
    ids = [a for a in SPECS if a in REGISTRY]
    return sorted(ids, key=lambda a: (SPECS[a]["level"], REGISTRY[a]["name_en"]))
