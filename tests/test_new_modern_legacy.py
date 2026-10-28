import pytest

from ciphers.legacy import blowfish, salsa20_cipher, triple_des
from ciphers.modern import aes_cbc_hmac, fernet_cipher
from utils.errors import (AuthenticationFailedError, InvalidKeyError,
                          WeakPasswordError)

PW = "correct horse battery staple"


def test_aes_cbc_hmac_roundtrip_text():
    ct = aes_cbc_hmac.encrypt_text("مرحبا سر", PW)
    assert aes_cbc_hmac.decrypt_text(ct, PW) == "مرحبا سر"


def test_aes_cbc_hmac_roundtrip_bytes():
    data = bytes(range(256)) * 4
    ct = aes_cbc_hmac.encrypt_bytes(data, PW)
    assert aes_cbc_hmac.decrypt_bytes(ct, PW) == data


def test_aes_cbc_hmac_tamper_rejected():
    import base64
    ct = bytearray(aes_cbc_hmac.encrypt_bytes(b"secret payload", PW))
    ct[45] ^= 0x01                       # قلب بت داخل النص المشفر
    with pytest.raises(AuthenticationFailedError):
        aes_cbc_hmac.decrypt_bytes(bytes(ct), PW)


def test_aes_cbc_hmac_wrong_password():
    ct = aes_cbc_hmac.encrypt_text("x", PW)
    with pytest.raises(AuthenticationFailedError):
        aes_cbc_hmac.decrypt_text(ct, "wrong password")


def test_aes_cbc_hmac_weak_password_rejected():
    with pytest.raises(WeakPasswordError):
        aes_cbc_hmac.encrypt_text("x", "short")


def test_fernet_roundtrip_text_and_bytes():
    ct = fernet_cipher.encrypt_text("hello ص", PW)
    assert fernet_cipher.decrypt_text(ct, PW) == "hello ص"
    data = b"\x00\x01\x02binary"
    assert fernet_cipher.decrypt_bytes(fernet_cipher.encrypt_bytes(data, PW), PW) == data


def test_fernet_wrong_password():
    with pytest.raises(AuthenticationFailedError):
        fernet_cipher.decrypt_text(fernet_cipher.encrypt_text("x", PW), "nope nope")


def test_triple_des_roundtrip():
    key = "abcdefghijklmnopqrstuvwx"          # 24 بايتًا
    ct = triple_des.triple_des_encrypt("hello world", key)
    assert triple_des.triple_des_decrypt(ct, key) == "hello world"


def test_triple_des_key_length():
    with pytest.raises(InvalidKeyError):
        triple_des.triple_des_encrypt("x", "short")


def test_triple_des_weak_key_rejected():
    # مفتاح متناظر: k1==k2==k3 → DES فعليًا
    with pytest.raises(InvalidKeyError):
        triple_des.triple_des_encrypt("x", "aaaaaaaaaaaaaaaaaaaaaaaa")


def test_blowfish_roundtrip():
    ct = blowfish.blowfish_encrypt("hello", "secretkey")
    assert blowfish.blowfish_decrypt(ct, "secretkey") == "hello"


def test_blowfish_key_bounds():
    with pytest.raises(InvalidKeyError):
        blowfish.blowfish_encrypt("x", "abc")          # < 4 بايت


def test_salsa20_roundtrip():
    ct = salsa20_cipher.encrypt_text("مرحبا", PW)
    assert salsa20_cipher.decrypt_text(ct, PW) == "مرحبا"
    data = b"\xff" * 100
    assert salsa20_cipher.decrypt_bytes(
        salsa20_cipher.encrypt_bytes(data, PW), PW) == data
