"""حدود الملفات وأسماء الإخراج الآمنة — لا ثقة باسم/نوع الملف الوارد."""
import re

from utils.errors import FileTooLargeError

MAX_FILE_BYTES = 25 * 1024 * 1024          # حد معلن وقابل للتعديل
MAX_BINARY_VIEW_BYTES = 1 * 1024 * 1024

_UNSAFE = re.compile(r'[\\/:*?"<>|\x00-\x1f]')


def check_file_size(size_bytes, *, max_bytes=MAX_FILE_BYTES):
    if size_bytes > max_bytes:
        raise FileTooLargeError(max_mb=max_bytes // (1024 * 1024))


def sanitize_filename(name, default="file"):
    name = (name or "").strip()
    name = name.split("\\")[-1].split("/")[-1]     # إزالة أي مسار
    name = _UNSAFE.sub("_", name).strip(". ")
    return name[:120] or default


def encrypted_output_name(original_name):
    stem = sanitize_filename(original_name)
    if stem.lower().endswith(".enc"):
        stem = stem[:-4]
    return stem + ".enc"


def decrypted_output_name(uploaded_name):
    stem = sanitize_filename(uploaded_name, "decrypted")
    if stem.lower().endswith(".enc"):
        stem = stem[:-4]
    return stem or "decrypted.bin"