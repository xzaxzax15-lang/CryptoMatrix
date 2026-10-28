"""Fernet (مكتبة cryptography): AES-128-CBC + HMAC-SHA256 داخل توكن واحد.
المفتاح مشتق من كلمة المرور عبر scrypt بملح عشوائي لكل عملية — التنسيق:
base64( salt[16] + fernet_token ) بحيث تظل التوكنات قياسية بعد الفك."""
import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from Crypto.Protocol.KDF import scrypt

from services.container_format import (SCRYPT_N_DEFAULT, SCRYPT_P_DEFAULT,
                                       SCRYPT_R_DEFAULT)
from utils.errors import (AuthenticationFailedError, EmptyInputError,
                          InvalidBase64Error, NotUtf8Error)
from utils.validation import require_password, validate_base64_strict

SALT_SIZE = 16


def _fernet_key(password, salt):
    raw = scrypt(password.encode("utf-8"), salt, key_len=32,
                 N=SCRYPT_N_DEFAULT, r=SCRYPT_R_DEFAULT, p=SCRYPT_P_DEFAULT)
    return base64.urlsafe_b64encode(raw)


def encrypt_bytes(data, password):
    require_password(password)
    salt = os.urandom(SALT_SIZE)
    token = Fernet(_fernet_key(password, salt)).encrypt(data)   # urlsafe-b64 نص
    return salt + token


def decrypt_bytes(container, password):
    require_password(password)
    if len(container) <= SALT_SIZE:
        raise InvalidBase64Error()
    salt, token = container[:SALT_SIZE], container[SALT_SIZE:]
    try:
        return Fernet(_fernet_key(password, salt)).decrypt(token)
    except InvalidToken:
        raise AuthenticationFailedError() from None


def encrypt_text(text, password):
    if not text:
        raise EmptyInputError()
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"), password)).decode("ascii")


def decrypt_text(token_b64, password):
    data = decrypt_bytes(validate_base64_strict(token_b64), password)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
