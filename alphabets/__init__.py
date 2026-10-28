"""سجل الأبجديات للشفرات الكلاسيكية — مستقل تمامًا عن لغة الواجهة.

سياسة Unicode الموثقة:
- الحروف خارج الأبجدية المختارة تُرفض مع أمثلة منها (لا تُترك ولا تُحذف بصمت).
- الأرقام والمسافات وعلامات الترقيم تمر كما هي.
- التشكيل العربي والتطويل ليسا ضمن الأبجدية؛ normalize_arabic() خيار صريح فاقد
  للمعلومات لا يُطبق تلقائيًا أبدًا.
- الإنجليزية: حالة الأحرف تُحفظ عبر round-trip."""
ARABIC = "ابتثجحخدذرزسشصضطظعغفقكلمنهوي"          # 28 حرفًا — ترتيب ثابت
ENGLISH = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

ALPHABETS = {"ar": ARABIC, "en": ENGLISH}
DISPLAY_NAMES = {"ar": "العربية (28)", "en": "English (26)"}
RTL_LANGS = {"ar", "fa", "ur"}

_AR_NORMALIZE = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ى": "ي", "ة": "ه", "ـ": ""})


def normalize_arabic(text):
    """تطبيع عربي اختياري صريح (فاقد) — لا يُستدعى تلقائيًا."""
    return (text or "").translate(_AR_NORMALIZE)


def get_alphabet(lang_code):
    try:
        return ALPHABETS[lang_code]
    except KeyError:
        from utils.errors import UnsupportedAlphabetError
        raise UnsupportedAlphabetError(lang=lang_code, chars="") from None