"""منطق AEAD مشترك (AES-GCM / ChaCha20-Poly1305):
salt عشوائي لكل تشفير + nonce فريد + حاوية موثقة + AAD للرأس."""
import base64
import os

from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Protocol.KDF import scrypt

from services.container_format import (ALGO_AES_GCM, KDF_SCRYPT, SCRYPT_N_DEFAULT,
                                       SCRYPT_P_DEFAULT, SCRYPT_R_DEFAULT, TAG_SIZE,
                                       pack_header, parse_header)
from utils.errors import (AuthenticationFailedError, ContainerFormatError,
                          EmptyInputError, NotUtf8Error)
from utils.validation import require_password, validate_base64_strict

KDF_ID = KDF_SCRYPT
KDF_PARAMS = (SCRYPT_N_DEFAULT, SCRYPT_R_DEFAULT, SCRYPT_P_DEFAULT)
SALT_SIZE = 16
NONCE_SIZE = 12


def _derive_key(password, salt, n, r, p):
    return scrypt(password.encode("utf-8"), salt, key_len=32, N=n, r=r, p=p)


def aes_factory(key, nonce):
    return AES.new(key, AES.MODE_GCM, nonce=nonce)


def chacha_factory(key, nonce):
    return ChaCha20_Poly1305.new(key=key, nonce=nonce)


def aead_encrypt(data, password, algo_id, factory):
    require_password(password)
    salt = os.urandom(SALT_SIZE)      # ملح جديد لكل عملية
    nonce = os.urandom(NONCE_SIZE)    # nonce فريد — لا يُعاد استخدامه مع نفس المفتاح
    header = pack_header(algo_id, KDF_ID, KDF_PARAMS, salt, nonce)
    key = _derive_key(password, salt, *KDF_PARAMS)
    cipher = factory(key, nonce)
    cipher.update(header)             # AAD
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return header + ciphertext + tag


def aead_decrypt(container, password, algo_id, factory):
    require_password(password)
    header, meta, offset = parse_header(container)
    if meta["algo_id"] != algo_id or meta["kdf_id"] != KDF_ID:
        raise ContainerFormatError()
    key = _derive_key(password, meta["salt"], meta["N"], meta["r"], meta["p"])
    cipher = factory(key, meta["nonce"])
    cipher.update(header)
    try:
        return cipher.decrypt_and_verify(container[offset:-TAG_SIZE],
                                         container[-TAG_SIZE:])
    except ValueError:
        raise AuthenticationFailedError() from None


def encrypt_text_generic(text, password, algo_id, factory):
    if not text:
        raise EmptyInputError()
    container = aead_encrypt(text.encode("utf-8"), password, algo_id, factory)
    return base64.b64encode(container).decode("ascii")


def decrypt_text_generic(token_b64, password, algo_id, factory):
    container = validate_base64_strict(token_b64)
    plain = aead_decrypt(container, password, algo_id, factory)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None