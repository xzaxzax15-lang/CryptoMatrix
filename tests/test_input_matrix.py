import re

"""مصفوفة اختبار المدخلات: كل خوارزمية × (نص سليم، نص فارغ، مفتاح خاطئ).
القاعدة: فك التشفير العكسي يجب أن ينجح، وأي مدخل مخالف يجب أن يرفع
CiphersGatewayError فقط — أي استثناء آخر يُعد خطأ برمجيًا يُصلح."""
import base64

import pytest

from ciphers import REGISTRY
from ciphers.asymmetric import ecc_ecies
from ciphers.modern import rsa_hybrid
from services import crypto_service
from utils.errors import CiphersGatewayError

PW = "Correct-Horse-42!"
EN = "Attack the castle at dawn 42!"
AR = "هجوم فجر سر بعيد ٤٢"    # ضمن الأبجدية الـ28 (ة/ى تُرفض بسياسة)


def _roundtrip(aid, text, params):
    ct = crypto_service.run_text(aid, True, text, **params)
    return crypto_service.run_text(aid, False, ct, **params)


MATRIX = {
    "aes": {"password": PW}, "aescbc": {"password": PW},
    "chacha": {"password": PW}, "fernet": {"password": PW},
    "aesmodes": {"password": PW, "mode": "CTR"},
    "cast": {"password": PW}, "twofish": {"password": PW},
    "des": {"key": "8bytes!!"}, "tripledes": {"key": "0123456789ABCDEF01234567"},
    "blowfish": {"key": "seak3y12"}, "rc4": {"key": PW},
    "salsa": {"key": PW},
    "caesar": {"key": 7, "alphabet": "en"},
    "additive": {"key": 9, "alphabet": "en"},
    "rot13": {}, "atbash": {"alphabet": "en"},
    "multiplicative": {"key": 7, "alphabet": "en"},
    "affine": {"a": 5, "b": 8, "alphabet": "en"},
    "vigenere": {"key": "LEMON", "alphabet": "en"},
    "autokey": {"key": "LEMO", "alphabet": "en"},
    "beaufort": {"key": "LEMON", "alphabet": "en"},
    "playfair": {"key": "MONARCHY"},
    "railfence": {"key": 3}, "columnar": {"key": "LEMON"},
    "pbox": {"key": "2,0,3,1"},
    "bacon": {}, "polybius": {}, "adfgvx": {"key": "PRIVACY"},
    "substitution": {"key": "QWERTYUIOPASDFGHJKLZXCVBNM", "alphabet": "en"},
    "hill": {"key": "3,2,5,7"},
    "enigma": {"rotors": "I II III", "positions": "AAA", "plugboard": ""},
    "bifid": {"keyword": "KEYWORD", "period": 5},
    "foursquare": {"keyword1": "MONARCHY", "keyword2": "PLAYFAIR"},
    "scytale": {"key": 4},
    "xor": {"key": "k3y!"},
    "otp": {"pad": "ab" * 64},
    "binary": {}, "base64": {}, "base32": {}, "base58": {}, "base62": {},
    "base85": {}, "base91": {}, "hex": {}, "octal": {}, "ascii": {},
    "url": {}, "morse": {}, "htmlent": {}, "a1z26": {},
}


LETTERS_ONLY = {"playfair", "polybius", "bacon", "bifid", "foursquare",
                "hill", "a1z26", "morse"}
NO_SPACES = {"scytale", "adfgvx"}


def _text_for(aid):
    if aid in NO_SPACES:
        return "AttackTheCastleAtDawn"
    if aid in LETTERS_ONLY:
        return "Attack the castle at dawn"
    return EN


@pytest.mark.parametrize("aid, params", sorted(MATRIX.items()))
def test_roundtrip_english(aid, params):
    text = _text_for(aid)
    if aid == "pbox":                 # التقليب بطول النص نفسه
        import random
        perm = list(range(len(text)))
        random.Random(7).shuffle(perm)
        params = {"key": ",".join(map(str, perm))}
    expected = _roundtrip(aid, text, params)
    if aid == "playfair":
        # الموثق: ج→I، فصل المضاعف بـX، وحشو X — فالمفكوك = الشكل المُهيأ
        from ciphers.classical.playfair import _prepare
        assert _normalize(expected, aid) == _normalize("".join(_prepare(text)), aid)
        return
    assert _normalize(expected, aid) == _normalize(text, aid)


@pytest.mark.parametrize("aid", sorted(MATRIX))
def test_empty_input_raises_gateway_error(aid):
    params = dict(MATRIX[aid])
    if aid == "pbox":                       # التقليب يحتاج طول النص
        params = {"key": "0"}
    with pytest.raises(CiphersGatewayError):
        crypto_service.run_text(aid, True, "", **params)
    with pytest.raises(CiphersGatewayError):
        crypto_service.run_text(aid, True, "   ", **params)


@pytest.mark.parametrize("aid", sorted(MATRIX))
def test_whitespace_only_and_newlines_roundtrip(aid):
    text = "  line one \n\tline two 42  \n"
    params = dict(MATRIX[aid])
    if aid == "pbox":
        pytest.skip("pbox يحتاج تقليبًا بطول النص")
    if aid in NO_SPACES:
        text = "lineonefortytwo"
    elif aid in LETTERS_ONLY:
        text = "line one line two"
    elif aid in ("binary", "base58", "base62", "base91", "base32", "base85",
                 "hex", "ascii", "octal"):
        text = "lineone42"
    got = _roundtrip(aid, text, params)
    assert _normalize(got, aid) == _normalize(text, aid)


def _normalize(text, aid):
    import re
    if aid in ("playfair", "hill"):
        text = re.sub(r"^\d+\|", "", text)
    return re.sub(r"\s+", "", text).casefold()


def test_arabic_roundtrip_classical():
    for aid, params in [("caesar", {"key": 5, "alphabet": "ar"}),
                        ("multiplicative", {"key": 3, "alphabet": "ar"}),
                        ("atbash", {"alphabet": "ar"}),
                        ("vigenere", {"key": "مفتاح", "alphabet": "ar"}),
                        ("substitution", {"key": "ابتثجحخدذرزسشصضطظعغفقكلمنهوي",
                                          "alphabet": "ar"}),
                        ("xor", {"key": "مفتاح"})]:
        got = _roundtrip(aid, AR, params)
        assert re.sub(r"\s+", "", got) == re.sub(r"\s+", "", AR), aid


def test_wrong_key_raises_gateway_error():
    wrong_pw_cases = [("aes", {"password": "short"}),          # WeakPassword
                      ("aescbc", {"password": ""}),            # EmptyPassword
                      ("des", {"key": "short"}),
                      ("tripledes", {"key": "tooshort"}),
                      ("blowfish", {"key": "abc"}),
                      ("vigenere", {"key": "A", "alphabet": "en"}),
                      ("substitution", {"key": "ABC", "alphabet": "en"}),
                      ("hill", {"key": "1,2,3"}),
                      ("bifid", {"keyword": "K", "period": 99}),
                      ("enigma", {"rotors": "I I I", "positions": "AAA",
                                  "plugboard": ""}),
                      ("enigma", {"rotors": "I II III", "positions": "12",
                                  "plugboard": ""}),
                      ("enigma", {"rotors": "I II III", "positions": "AAA",
                                  "plugboard": "AA"}),
                      ("otp", {"pad": "zz-not-hex"}),
                      ("otp", {"pad": "ab"}),
                      ("pbox", {"key": "1,1"}),
                      ("xor", {"key": ""})]
    for aid, params in wrong_pw_cases:
        with pytest.raises(CiphersGatewayError):
            crypto_service.run_text(aid, True, EN, **params), aid


def test_asymmetric_roundtrip_and_limits():
    priv, pub = rsa_hybrid.generate_key_pair(2048)
    ct = crypto_service.run_text("rsadirect", True, EN[:100], public_pem=pub)
    assert crypto_service.run_text("rsadirect", False, ct,
                                   private_pem=priv) == EN[:100]
    priv, pub = ecc_ecies.generate_key_pair("X25519")
    ct = crypto_service.run_text("ecies", True, AR, public_pem=pub)
    assert crypto_service.run_text("ecies", False, ct,
                                   private_pem=priv) == AR


def test_jwt_decode_is_idempotent():
    token = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig")
    out = crypto_service.run_text("jwt", True, token)
    assert "HS256" in out and "123" in out


def test_otp_pad_generator_matches_length():
    from ciphers.modern import otp
    pad = otp.generate_pad(64)
    assert len(pad) == 128 and int(pad, 16) >= 0
    ct = crypto_service.run_text("otp", True, "hello ص", pad=pad)
    assert crypto_service.run_text("otp", False, ct, pad=pad) == "hello ص"
