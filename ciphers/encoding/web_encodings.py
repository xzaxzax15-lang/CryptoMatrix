"""ترميزات الويب والتحويلات النصية: HTML Entities و JWT Decoder و A1Z26.
كلها ترميز/فك — لا سرية. JWT للفك والقراءة فقط (لا تتحقق من التوقيع)."""
import base64
import json
import re

from utils.errors import EmptyInputError, InvalidJwtError
from utils.validation import require_text


# ---------------------------------------------------------------- HTML Entities
def html_encode(text):
    import html
    require_text(text)
    return html.escape(text, quote=True)


def html_decode(text):
    import html
    require_text(text)
    return html.unescape(text)


# ---------------------------------------------------------------- JWT
def _b64url_json(segment, what):
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        return json.dumps(json.loads(raw.decode("utf-8")),
                          indent=2, ensure_ascii=False)
    except (ValueError, UnicodeDecodeError):
        raise InvalidJwtError(part=what) from None


def jwt_decode(token):
    """يعيد نصًا منسقًا: الترويسة + الحمولة + التوقيع الخام (بلا تحقق)."""
    require_text(token)
    parts = token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise InvalidJwtError(part="structure")
    if not all(re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in parts):
        raise InvalidJwtError(part="base64url")
    return ("=== HEADER ===\n" + _b64url_json(parts[0], "header")
            + "\n\n=== PAYLOAD ===\n" + _b64url_json(parts[1], "payload")
            + "\n\n=== SIGNATURE (not verified) ===\n" + parts[2])


# ---------------------------------------------------------------- A1Z26
def a1z26_encode(text):
    require_text(text)
    words = []
    for word in text.split():
        nums = []
        for ch in word:
            if ch.isalpha():
                if not ("a" <= ch.lower() <= "z"):
                    raise InvalidJwtError(part="a1z26")
                nums.append(str(ord(ch.lower()) - 96))
            elif ch.isdigit():
                raise InvalidJwtError(part="a1z26")   # التباس مع الأرقام — نرفض
        if not nums:
            raise InvalidJwtError(part="a1z26")
        words.append("-".join(nums))
    return " ".join(words)


def a1z26_decode(code):
    require_text(code)
    words = []
    for word in code.replace("\n", " ").split():
        if not re.fullmatch(r"\d{1,2}(-\d{1,2})*", word):
            raise InvalidJwtError(part="a1z26")
        nums = [int(n) for n in word.split("-")]
        if any(not 1 <= n <= 26 for n in nums):
            raise InvalidJwtError(part="a1z26")
        words.append("".join(chr(64 + n) for n in nums))   # A=1 … Z=26 (أحرف كبيرة)
    if not words:
        raise EmptyInputError()
    return " ".join(words)
