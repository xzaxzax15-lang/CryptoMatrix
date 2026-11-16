"""CAST-128-CBC + HMAC-SHA256 (encrypt-then-MAC) — بديل حقيقي متاح في
pycryptodome (معيار OpenPGP، 64-بت كتلة، مفتاح 5..16 بايتًا).
ملاحظة موثقة: طلبنا الأصلي Camellia لكن لا توجد مكتبة بايثون قابلة للتثبيت
له في هذه البيئة، وتنفيذ يدوي غير مُتحقق من متجهات RFC يخالف سياسة المشروع
(لا تنفيذ مشفر بلا متجهات مرجعية) — فاستُبدل بـ CAST-128 بنفس البنية.
الحاوية: [MAGIC CGS1][VER][SALT16][IV8] + CT + MAC(32)."""
import base64
import hashlib
import hmac as _hmac
import os

from Crypto.Cipher import CAST
from Crypto.Protocol.KDF import scrypt
from Crypto.Util.Padding import pad, unpad

from services.container_format import (SCRYPT_N_DEFAULT, SCRYPT_P_DEFAULT,
                                       SCRYPT_R_DEFAULT)
from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyInputError, NotUtf8Error)
from utils.validation import require_password, validate_base64_strict

MAGIC = b"CGS1"
VERSION = 1
SALT_SIZE = 16
IV_SIZE = 8                     # كتلة CAST-128 = 8 بايتات
MAC_SIZE = 32
BLOCK = 8


def _keys(password, salt):
    material = scrypt(password.encode("utf-8"), salt, key_len=64,
                      N=SCRYPT_N_DEFAULT, r=SCRYPT_R_DEFAULT,
                      p=SCRYPT_P_DEFAULT)
    return material[:16], material[32:]          # مفتاح CAST ≤16 بايتًا


def encrypt_bytes(data, password):
    require_password(password)
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    enc_key, mac_key = _keys(password, salt)
    header = MAGIC + bytes([VERSION]) + salt + iv
    ct = CAST.new(enc_key, CAST.MODE_CBC, iv).encrypt(pad(data, BLOCK))
    mac = _hmac.new(mac_key, header + ct, hashlib.sha256).digest()
    return header + ct + mac


def decrypt_bytes(container, password):
    require_password(password)
    fixed = 4 + 1 + SALT_SIZE + IV_SIZE
    if len(container) < fixed + MAC_SIZE or container[:4] != MAGIC:
        raise ContainerFormatError()
    if container[4] != VERSION:
        raise ContainerFormatError(version=container[4])
    salt = container[5:5 + SALT_SIZE]
    iv = container[5 + SALT_SIZE:fixed]
    ct = container[fixed:-MAC_SIZE]
    mac = container[-MAC_SIZE:]
    enc_key, mac_key = _keys(password, salt)
    expected = _hmac.new(mac_key, container[:-MAC_SIZE], hashlib.sha256).digest()
    if not _hmac.compare_digest(mac, expected):
        raise AuthenticationFailedError() from None
    try:
        return unpad(CAST.new(enc_key, CAST.MODE_CBC, iv).decrypt(ct), BLOCK)
    except ValueError:
        raise AuthenticationFailedError() from None


def encrypt_text(text, password):
    if not text:
        raise EmptyInputError()
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"),
                                          password)).decode("ascii")


def decrypt_text(token_b64, password):
    data = decrypt_bytes(validate_base64_strict(token_b64), password)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
