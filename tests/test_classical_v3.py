import pytest

from ciphers.classical import bifid, enigma, hill, scytale
from utils.errors import InvalidKeyError, UnsupportedAlphabetError


def test_hill_2x2_roundtrip():
    ct = hill.hill_encrypt("ATTACKATDAWN", "3,2,5,7")
    assert hill.hill_decrypt(ct, "3,2,5,7") == "ATTACKATDAWN"


def test_hill_3x3_roundtrip():
    key = "3,2,5,7,1,8,4,6,9"
    ct = hill.hill_encrypt("HELLOWORLD", key)
    assert hill.hill_decrypt(ct, key) == "HELLOWORLD"


def test_hill_non_invertible_rejected():
    # det([[1,2],[3,4]]) = -2 غير أولي نسبي مع 26
    with pytest.raises(InvalidKeyError):
        hill.hill_encrypt("AB", "1,2,3,4")


def test_hill_rejects_non_english():
    with pytest.raises(UnsupportedAlphabetError):
        hill.hill_encrypt("مرحبا", "3,2,5,7")


def test_enigma_self_inverse_and_no_self_map():
    settings = dict(rotors="I II III", positions="AAA", plugboard="AB CD")
    ct = enigma.enigma_cipher("ATTACKATDAWN", **settings)
    assert enigma.enigma_cipher(ct, **settings) == "ATTACKATDAWN"
    out = enigma.enigma_cipher("AAAAAAAAAA", **settings)
    for a, b in zip("AAAAAAAAAA", out):
        assert a != b                     # خاصية إنجما: لا حرف يقابل نفسه


def test_enigma_rejects_duplicate_rotors():
    with pytest.raises(InvalidKeyError):
        enigma.enigma_cipher("AB", "I I III", "AAA", "")


def test_enigma_rejects_bad_plugboard():
    with pytest.raises(InvalidKeyError):
        enigma.enigma_cipher("AB", "I II III", "AAA", "AA")


def test_bifid_roundtrip():
    ct = bifid.bifid_encrypt("HIDETHEGOLD", "KEYWORD", 5)
    assert bifid.bifid_decrypt(ct, "KEYWORD", 5) == "HIDETHEGOLD"


def test_bifid_period_bounds():
    with pytest.raises(InvalidKeyError):
        bifid.bifid_encrypt("HELLO", "K", 21)


def test_foursquare_roundtrip():
    ct = bifid.foursquare_encrypt("HELLOWORLD", "MONARCHY", "PLAYFAIR")
    assert bifid.foursquare_decrypt(ct, "MONARCHY", "PLAYFAIR") == "HELLOWORLD"


def test_scytale_roundtrip():
    ct = scytale.scytale_encrypt("WEAREDISCOVEREDFLEEATONCE", 4)
    assert scytale.scytale_decrypt(ct, 4) == "WEAREDISCOVEREDFLEEATONCE"
