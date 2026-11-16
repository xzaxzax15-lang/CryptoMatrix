"""أوضاع AES التعليمية: CTR / ECB / CFB — بلا مصادقة (المقارنة مع GCM هي الدرس).

الحاوية: [MAGIC CGA2][VER][MODE 1=CTR 2=ECB 3=CFB][SALT16][NONCE_LEN+NONCE]
ثم النص المشفر. الوضع يُقرأ من الحاوية عند الفك فلا يحتاج المستخدم تذكره.
scrypt كما في بقية AEAD — لكن دون وسم؛ أي عبث يعطي نتيجة خاطئة بلا إنذار."""
import base64
import os

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.Util.Padding import pad, unpad

from services.container_format import (SCRYPT_N_DEFAULT, SCRYPT_P_DEFAULT,
                                       SCRYPT_R_DEFAULT)
from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyInputError, InvalidKeyError, NotUtf8Error)
from utils.validation import require_password, validate_base64_strict

MAGIC = b"CGA2"
VERSION = 1
SALT_SIZE = 16
MODES = {"CTR": 1, "ECB": 2, "CFB": 3}
_IDS = {v: k for k, v in MODES.items()}


def _derive(password, salt):
    return scrypt(password.encode("utf-8"), salt, key_len=32,
                  N=SCRYPT_N_DEFAULT, r=SCRYPT_R_DEFAULT, p=SCRYPT_P_DEFAULT)


def _mode_id(mode):
    mid = MODES.get(str(mode).upper())
    if not mid:
        raise InvalidKeyError("error.aes_mode")
    return mid


def encrypt_bytes(data, password, mode="CTR"):
    require_password(password)
    mid = _mode_id(mode)
    salt = os.urandom(SALT_SIZE)
    key = _derive(password, salt)
    if mid == MODES["ECB"]:
        nonce = b""
        ct = AES.new(key, AES.MODE_ECB).encrypt(pad(data, 16))
    elif mid == MODES["CTR"]:
        nonce = os.urandom(8)                    # عداد 64-بت ضمن nonce 8 بايتات
        cipher = AES.new(key, AES.MODE_CTR, nonce=nonce, initial_value=0)
        ct = cipher.encrypt(data)
    else:                                        # CFB — مقطع 128 بت (كامل الكتلة)
        nonce = os.urandom(16)
        ct = AES.new(key, AES.MODE_CFB, iv=nonce, segment_size=128).encrypt(data)
    header = MAGIC + bytes([VERSION, mid]) + salt + bytes([len(nonce)]) + nonce
    return header + ct


def decrypt_bytes(container, password, mode=None):     # mode يُقرأ من الحاوية
    require_password(password)
    fixed = 4 + 1 + 1 + SALT_SIZE + 1
    if len(container) < fixed or container[:4] != MAGIC:
        raise ContainerFormatError()
    if container[4] != VERSION:
        raise ContainerFormatError(version=container[4])
    mid = container[5]
    if mid not in _IDS:
        raise ContainerFormatError()
    salt = container[6:6 + SALT_SIZE]
    nlen = container[6 + SALT_SIZE]
    off = fixed
    if len(container) < off + nlen:
        raise ContainerFormatError()
    nonce = container[off:off + nlen]; off += nlen
    body = container[off:]
    key = _derive(password, salt)
    try:
        if mid == MODES["ECB"]:
            if len(body) % 16:
                raise ContainerFormatError()
            return unpad(AES.new(key, AES.MODE_ECB).decrypt(body), 16)
        if mid == MODES["CTR"]:
            return AES.new(key, AES.MODE_CTR, nonce=nonce,
                           initial_value=0).decrypt(body)
        if len(nonce) != 16:
            raise ContainerFormatError()
        return AES.new(key, AES.MODE_CFB, iv=nonce,
                       segment_size=128).decrypt(body)
    except ValueError:
        raise AuthenticationFailedError() from None


def encrypt_text(text, password, mode="CTR"):
    if not text:
        raise EmptyInputError()
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"), password,
                                          mode)).decode("ascii")


def decrypt_text(token_b64, password, mode=None):
    data = decrypt_bytes(validate_base64_strict(token_b64), password, mode)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
