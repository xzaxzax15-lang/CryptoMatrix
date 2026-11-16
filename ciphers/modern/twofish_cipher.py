"""Twofish-256-CBC + HMAC-SHA256 — نهائي مسابقة AES لـ Schneier et al.

التنفيذ: pure-Python مدمج وموثق ضد المتجه الرسمي لمسابقة AES
(مفتاح صفر/نص صفر → 9F589F5C…) مع إسناد MIT في _twofish_impl.py.
الكتلة 16 بايتًا؛ CBC يدوي على مستوى الكتلة.
الحاوية: [MAGIC CGT1][VER][SALT16][IV16] + CT + MAC(32)."""
import base64
import hashlib
import hmac as _hmac
import os

from Crypto.Protocol.KDF import scrypt
from Crypto.Util.Padding import pad, unpad

from ciphers.modern import _twofish_impl
from services.container_format import (SCRYPT_N_DEFAULT, SCRYPT_P_DEFAULT,
                                       SCRYPT_R_DEFAULT)
from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyInputError, NotUtf8Error)
from utils.validation import require_password, validate_base64_strict

MAGIC = b"CGT1"
VERSION = 1
SALT_SIZE = 16
IV_SIZE = 16
MAC_SIZE = 32
BLOCK = 16


def _keys(password, salt):
    material = scrypt(password.encode("utf-8"), salt, key_len=64,
                      N=SCRYPT_N_DEFAULT, r=SCRYPT_R_DEFAULT,
                      p=SCRYPT_P_DEFAULT)
    return material[:32], material[32:]          # مفتاح Twofish-256


def _ecb(tf_enc, tf_dec, data, iv, encrypt):
    """CBC يدوي — دوال الكتلة عبر واجهة hex للتنفيذ المدمج."""
    out, prev = b"", iv
    blocks = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
    for block in blocks:
        if encrypt:
            enc = bytes.fromhex(_twofish_impl.TwoFish_encrypt(
                (bytes(a ^ b for a, b in zip(block, prev))).hex(),
                tf_enc.hex(), "ECB"))
            out += enc
            prev = enc
        else:
            dec = bytes.fromhex(_twofish_impl.TwoFish_decrypt(
                block.hex(), tf_dec.hex(), "ECB"))
            out += bytes(a ^ b for a, b in zip(dec, prev))
            prev = block
    return out


def encrypt_bytes(data, password):
    require_password(password)
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    enc_key, mac_key = _keys(password, salt)
    header = MAGIC + bytes([VERSION]) + salt + iv
    ct = _ecb(enc_key, None, pad(data, BLOCK), iv, encrypt=True)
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
    if len(ct) % BLOCK:
        raise ContainerFormatError()
    try:
        return unpad(_ecb(None, enc_key, ct, iv, encrypt=False), BLOCK)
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
