"""ترميز ثنائي (ليس تشفيرًا): UTF-8 → 8 بت لكل بايت.
سياسة الإدخال: فواصل مسموحة = مسافة/سطر/Tab؛ أي محرف آخر يُرفض لا يُحذف."""
from services.files import MAX_BINARY_VIEW_BYTES
from utils.errors import (EmptyInputError, FileTooLargeError,
                          InvalidBinaryError, NotUtf8Error)
from utils.validation import require_text

_SEPARATORS = str.maketrans({" ": "", "\n": "", "\t": "", "\r": ""})


def _clean(bits):
    cleaned = (bits or "").translate(_SEPARATORS)
    if not cleaned:
        raise EmptyInputError()
    invalid = set(cleaned) - {"0", "1"}
    if invalid:
        raise InvalidBinaryError(chars="".join(sorted(invalid))[:8], length=len(cleaned))
    if len(cleaned) % 8 != 0:
        raise InvalidBinaryError(chars="—", length=len(cleaned))
    return cleaned


def text_to_binary(text):
    require_text(text)
    return " ".join(format(b, "08b") for b in text.encode("utf-8"))


def binary_to_text(bits):
    require_text(bits)
    cleaned = _clean(bits)
    data = bytes(int(cleaned[i:i + 8], 2) for i in range(0, len(cleaned), 8))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None


def file_to_binary(file_bytes):
    if len(file_bytes) > MAX_BINARY_VIEW_BYTES:
        raise FileTooLargeError(max_mb=MAX_BINARY_VIEW_BYTES // (1024 * 1024))
    return " ".join(format(b, "08b") for b in file_bytes)


def binary_to_file(bits):
    require_text(bits)
    cleaned = _clean(bits)
    return bytes(int(cleaned[i:i + 8], 2) for i in range(0, len(cleaned), 8))