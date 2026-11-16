import base64

import pytest

from ciphers.modern import aes_modes, cast_cipher, kdf_tools, twofish_cipher
from utils.errors import (AuthenticationFailedError, CiphersGatewayError,
                          InvalidKeyError)

PW = "correct horse battery staple"


@pytest.mark.parametrize("mode", ["CTR", "ECB", "CFB"])
def test_aes_modes_roundtrip(mode):
    ct = aes_modes.encrypt_text("مرحبا modes 123", PW, mode)
    assert aes_modes.decrypt_text(ct, PW) == "مرحبا modes 123"


def test_aes_modes_wrong_password_ecb():
    from utils.errors import ContainerFormatError
    ct = aes_modes.encrypt_text("x", PW, "ECB")
    # ECB بلا MAC: كلمة خاطئة تعطي padding error موثق
    with pytest.raises((AuthenticationFailedError, ContainerFormatError)):
        aes_modes.decrypt_text(ct, "wrong password 123")


def test_cast_roundtrip_and_tamper():
    ct = cast_cipher.encrypt_text("cast ص", PW)
    assert cast_cipher.decrypt_text(ct, PW) == "cast ص"
    raw = bytearray(cast_cipher.encrypt_bytes(b"tamper target!!", PW))
    raw[50] ^= 0x01
    with pytest.raises(AuthenticationFailedError):
        cast_cipher.decrypt_bytes(bytes(raw), PW)


def test_twofish_roundtrip_and_tamper():
    ct = twofish_cipher.encrypt_text("twofish ص 123", PW)
    assert twofish_cipher.decrypt_text(ct, PW) == "twofish ص 123"
    raw = bytearray(twofish_cipher.encrypt_bytes(b"tamper target!!!", PW))
    raw[50] ^= 0x01
    with pytest.raises(AuthenticationFailedError):
        twofish_cipher.decrypt_bytes(bytes(raw), PW)


def test_twofish_official_vector_via_impl():
    from ciphers.modern import _twofish_impl
    ct = _twofish_impl.TwoFish_encrypt("00" * 16, "00" * 16, "ECB")
    assert ct.upper() == "9F589F5CF6122C32B6BFEC2F2AE8C35A"


def test_kdf_all_algos():
    for algo in kdf_tools.ALGOS:
        key, salt, ms = kdf_tools.derive("mypass", algo)
        assert len(key) == 64 and len(salt) == 32
        key2, salt2, _ = kdf_tools.derive("mypass", algo, salt)
        assert key2 == key and salt2 == salt       # حتمية بنفس الملح
        key3, _, _ = kdf_tools.derive("other", algo, salt)
        assert key3 != key                          # كلمة مختلفة = مفتاح مختلف


def test_kdf_bad_salt():
    from utils.errors import InvalidHexError
    with pytest.raises(InvalidHexError):
        kdf_tools.derive("pw", "scrypt", "zz")
