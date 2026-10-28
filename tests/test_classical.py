import pytest

from ciphers.classical import caesar, multiplicative
from utils.errors import InvalidKeyError, UnsupportedAlphabetError


def test_caesar_roundtrip_en():
    s = "Hello, World! 123"
    e = caesar.caesar_cipher(s, 3, "en")
    assert caesar.caesar_cipher(e, 3, "en", decrypt=True) == s


def test_caesar_roundtrip_ar():
    s = "مرحبا بالعالم 123."
    e = caesar.caesar_cipher(s, 5, "ar")
    assert caesar.caesar_cipher(e, 5, "ar", decrypt=True) == s


def test_caesar_case_preserved():
    assert caesar.caesar_cipher("AbC", 1, "en") == "BcD"


def test_caesar_rejects_mixed_alphabets():
    with pytest.raises(UnsupportedAlphabetError):
        caesar.caesar_cipher("مرحبا Hello", 1, "en")


def test_caesar_shift_bounds():
    with pytest.raises(InvalidKeyError):
        caesar.caesar_cipher("abc", 26, "en")     # n=26 → الحد 25
    with pytest.raises(InvalidKeyError):
        caesar.caesar_cipher("abc", 0, "en")


def test_additive_alias():
    assert caesar.additive_cipher("abc", 1, "en") == "bcd"


def test_multiplicative_roundtrip():
    s = "Attack at dawn!"
    e = multiplicative.multiplicative_cipher(s, 5, "en")
    assert multiplicative.multiplicative_cipher(e, 5, "en", decrypt=True) == s


def test_multiplicative_rejects_non_coprime():
    with pytest.raises(InvalidKeyError):
        multiplicative.multiplicative_cipher("abc", 2, "en")   # gcd(2,26)=2


def test_multiplicative_ar_roundtrip():
    s = "ابتثجحخدذرزسشصضطظعغفقكلمنهوي"
    e = multiplicative.multiplicative_cipher(s, 3, "ar")
    assert multiplicative.multiplicative_cipher(e, 3, "ar", decrypt=True) == s