import pytest

from ciphers.encoding import base_n, morse
from utils.errors import InvalidBase64Error, InvalidHexError


def test_base64_roundtrip_utf8():
    s = "مرحبا World"
    assert base_n._as_text(base_n.b64_decode(base_n.b64_encode(s.encode()))) == s


def test_base64_known_vector():
    assert base_n.b64_encode(b"Hello") == "SGVsbG8="
    assert base_n.b64_decode("SGVsbG8=") == b"Hello"


def test_base64_strict_rejects_junk():
    with pytest.raises(InvalidBase64Error):
        base_n.b64_decode("not valid b64!!!")


def test_base32_roundtrip():
    assert base_n.b32_decode(base_n.b32_encode(b"Hello 123")) == b"Hello 123"


def test_base58_roundtrip_and_vector():
    assert base_n.b58_decode(base_n.b58_encode(b"Hello World")) == b"Hello World"
    # متجه معروف من Bitcoin
    assert base_n.b58_decode("16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM") == \
        bytes.fromhex("00010966776006953D5567439E5E39F86A0D273BEED61967F6")


def test_base85_roundtrip():
    assert base_n.b85_decode(base_n.b85_encode(b"any carnal pleasure")) == \
        b"any carnal pleasure"


def test_hex_roundtrip():
    assert base_n.hex_decode(base_n.hex_encode(b"\x00\xff hello")) == b"\x00\xff hello"


def test_hex_rejects_odd():
    with pytest.raises(InvalidHexError):
        base_n.hex_decode("abc")


def test_octal_roundtrip():
    assert base_n.octal_decode(base_n.octal_encode("Hello")) == "Hello"


def test_decimal_roundtrip():
    assert base_n.decimal_decode(base_n.decimal_encode("Hi ص")) == "Hi ص"


def test_decimal_rejects_range():
    with pytest.raises(InvalidHexError):
        base_n.decimal_decode("300")


def test_url_roundtrip():
    assert base_n.url_decode(base_n.url_encode("a b&c=1?ص")) == "a b&c=1?ص"


def test_morse_roundtrip():
    assert morse.morse_decode(morse.morse_encode("SOS WE ARE 123")) == "SOS WE ARE 123"


def test_morse_known_vector():
    assert morse.morse_encode("SOS") == "... --- ..."


def test_morse_rejects_unknown():
    with pytest.raises(Exception):
        morse.morse_encode("Ω")     # محرف خارج الجدول الدولي
