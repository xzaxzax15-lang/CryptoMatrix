import base64
import os

import pytest

from ciphers.modern import aes_gcm as aes
from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          InvalidBase64Error, NotUtf8Error, WeakPasswordError)

SAMPLES = ["Hello, World!", "مرحبا بالعالم",
           "مرحبا Hello 123! café 中文 😀\n\t  spaces  ", "a", "x" * 5000]


@pytest.mark.parametrize("text", SAMPLES)
def test_roundtrip_text(text):
    token = aes.encrypt_text(text, "Correct-Horse-1")
    assert aes.decrypt_text(token, "Correct-Horse-1") == text


def test_roundtrip_bytes_random():
    blob = os.urandom(70000)
    assert aes.decrypt_bytes(aes.encrypt_bytes(blob, "p@ssw0rd-9"), "p@ssw0rd-9") == blob


def test_unique_salt_per_encryption():
    a = aes.encrypt_bytes(b"same", "pw-123456")
    b = aes.encrypt_bytes(b"same", "pw-123456")
    assert a != b and a[17:33] != b[17:33]     # الملح: بايت الطول عند 16، الملح نفسه 17..32


def test_wrong_password():
    token = aes.encrypt_text("secret", "password1")
    with pytest.raises(AuthenticationFailedError):
        aes.decrypt_text(token, "password2")


def test_tamper_ciphertext_fails_auth():
    raw = bytearray(base64.b64decode(aes.encrypt_text("attack at dawn", "password1")))
    raw[-1] ^= 1                                # آخر بايت من الـ tag
    with pytest.raises(AuthenticationFailedError):
        aes.decrypt_bytes(bytes(raw), "password1")


def test_tamper_header_salt_fails_auth():
    # الملح جزء من الرأس المستخدم كـ AAD — أي تعديل عليه يفشل المصادقة
    raw = bytearray(base64.b64decode(aes.encrypt_text("attack at dawn", "password1")))
    raw[20] ^= 1
    with pytest.raises(AuthenticationFailedError):
        aes.decrypt_bytes(bytes(raw), "password1")


def test_tamper_algo_id_is_format_error():
    # البايت 5 = معرف الخوارزمية؛ تعديله يرفضه الفحص البنيوي قبل المصادقة
    raw = bytearray(base64.b64decode(aes.encrypt_text("attack at dawn", "password1")))
    raw[5] ^= 1
    with pytest.raises(ContainerFormatError):
        aes.decrypt_bytes(bytes(raw), "password1")


def test_truncated_and_bad_b64():
    with pytest.raises(ContainerFormatError):
        aes.decrypt_bytes(b"CGW1\x01\x01\x01\x00", "password1")
    with pytest.raises(InvalidBase64Error):
        aes.decrypt_text("not-base64!!!", "password1")


def test_password_min_length():
    with pytest.raises(WeakPasswordError):
        aes.encrypt_text("x", "short")


def test_decrypt_text_rejects_non_utf8_plaintext():
    container = aes.encrypt_bytes(b"\xff\xfe\x00 \x80 not-utf8", "password1")
    token = base64.b64encode(container).decode("ascii")
    with pytest.raises(NotUtf8Error):
        aes.decrypt_text(token, "password1")
