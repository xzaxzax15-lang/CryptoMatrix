import pytest

from ciphers.encoding import base_n, web_encodings
from utils.errors import InvalidBase64Error, InvalidJwtError


def test_html_entities_roundtrip():
    s = '<b>ص & "quo"</b>'
    assert web_encodings.html_decode(web_encodings.html_encode(s)) == s


def test_jwt_decode_full():
    token = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
             "eyJzdWIiOiIxMjMiLCJuYW1lIjoiSm9obiJ9."
             "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c")
    out = web_encodings.jwt_decode(token)
    assert "HS256" in out and "123" in out and "SflKxw" in out


def test_jwt_rejects_malformed():
    with pytest.raises(InvalidJwtError):
        web_encodings.jwt_decode("not.a-jwt")


def test_a1z26_roundtrip():
    assert web_encodings.a1z26_decode(
        web_encodings.a1z26_encode("HELLO WORLD")) == "HELLO WORLD"


def test_a1z26_known_vector():
    assert web_encodings.a1z26_encode("HI") == "8-9"


def test_a1z26_rejects_bad_range():
    with pytest.raises(InvalidJwtError):
        web_encodings.a1z26_decode("27")


@pytest.mark.parametrize("size", [1, 2, 8, 20, 33, 64, 100, 255])
def test_base62_roundtrip(size):
    import os
    data = os.urandom(size)
    assert base_n.b62_decode(base_n.b62_encode(data)) == data


@pytest.mark.parametrize("size", [1, 2, 8, 20, 33, 64, 100, 255])
def test_base91_roundtrip(size):
    import os
    data = os.urandom(size)
    assert base_n.b91_decode(base_n.b91_encode(data)) == data


def test_base62_known_vector():
    assert base_n.b62_encode(b"\x00\x01") == "01"       # بايت صفري بادئ → '0'
    assert base_n.b62_decode("01") == b"\x00\x01"


def test_base91_rejects_foreign_chars():
    # حرفا الشرطة والفاصلة العليا خارج أبجدية basE91
    with pytest.raises(InvalidBase64Error):
        base_n.b91_decode("bad-char")
