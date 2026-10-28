"""LEGACY/تعليمي فقط: Salsa20 — شفرة تدفق سريعة بلا مصادقة.
مفتاح 32 بايت مشتق SHA-256 من كلمة المرور؛ nonce عشوائي 8 بايت يسبق الناتج.
نعرض الناتج Base64. غير موصى به عمليًا مقارنة بـ ChaCha20-Poly1305."""
import base64
import hashlib
import os

from Crypto.Cipher import Salsa20

from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyKeyError)
from utils.validation import require_text, validate_base64_strict

NONCE_SIZE = 8


def _key(password):
    if not password:
        raise EmptyKeyError()
    return hashlib.sha256(password.encode("utf-8")).digest()


def encrypt_bytes(data, password):
    nonce = os.urandom(NONCE_SIZE)
    cipher = Salsa20.new(key=_key(password), nonce=nonce)
    return nonce + cipher.encrypt(data)


def decrypt_bytes(container, password):
    if len(container) < NONCE_SIZE:
        raise ContainerFormatError()
    nonce, body = container[:NONCE_SIZE], container[NONCE_SIZE:]
    cipher = Salsa20.new(key=_key(password), nonce=nonce)
    # بلا مصادقة — التحقق الوحيد الممكن هو UTF-8 عند الطلب النصي
    return cipher.decrypt(body)


def encrypt_text(text, password):
    require_text(text)
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"), password)).decode("ascii")


def decrypt_text(token_b64, password):
    plain = decrypt_bytes(validate_base64_strict(token_b64), password)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise AuthenticationFailedError() from None
