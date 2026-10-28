import pytest

from ciphers.classical import (adfgvx, affine, atbash_rot, bacon, playfair,
                               polybius, railfence, substitution, vigenere,
                               xor_cipher)
from utils.errors import (EmptyKeyError, InvalidKeyError,
                          UnsupportedAlphabetError)


def test_vigenere_roundtrip_en():
    s = "Attack at dawn!"
    e = vigenere.vigenere_cipher(s, "LEMON", "en")
    assert vigenere.vigenere_cipher(e, "LEMON", "en", decrypt=True) == s


def test_vigenere_classic_vector():
    # المتجه التاريخي: ATTACKATDAWN بمفتاح LEMON = LXFOPVEFRNHR
    assert vigenere.vigenere_cipher("ATTACKATDAWN", "LEMON", "en") == "LXFOPVEFRNHR"


def test_vigenere_ar_roundtrip():
    s = "مرحبا بالعالم"
    e = vigenere.vigenere_cipher(s, "مفتاح", "ar")
    assert vigenere.vigenere_cipher(e, "مفتاح", "ar", decrypt=True) == s


def test_autokey_roundtrip():
    s = "THE QUICK BROWN FOX"
    e = vigenere.autokey_cipher(s, "LEMO", "en")
    assert vigenere.autokey_cipher(e, "LEMO", "en", decrypt=True) == s


def test_beaufort_roundtrip_and_self_inverse():
    s = "Attack at dawn!"
    e = vigenere.beaufort_cipher(s, "LEMON", "en")
    assert vigenere.beaufort_cipher(e, "LEMON", "en") == s


def test_vigenere_rejects_short_key():
    with pytest.raises(InvalidKeyError):
        vigenere.vigenere_cipher("abc", "A", "en")


def test_vigenere_rejects_foreign_letters():
    with pytest.raises((InvalidKeyError, UnsupportedAlphabetError)):
        vigenere.vigenere_cipher("abc", "LÉMON", "en")


def test_affine_roundtrip():
    s = "Attack at dawn!"
    e = affine.affine_cipher(s, 5, 8, "en")
    assert affine.affine_cipher(e, 5, 8, "en", decrypt=True) == s


def test_affine_known_vector():
    # متجه محسوب يدويًا: A(0)→I، F(5)→H، I(8)→W، N(13)→V، E(4)→C
    assert affine.affine_cipher("AFFINE", 5, 8, "en") == "IHHWVC"


def test_affine_ar_roundtrip():
    s = "مرحبا بالعالم"
    e = affine.affine_cipher(s, 3, 5, "ar")
    assert affine.affine_cipher(e, 3, 5, "ar", decrypt=True) == s


def test_atbash_self_inverse():
    assert atbash_rot.atbash_cipher(atbash_rot.atbash_cipher("Hello World", "en"),
                                    "en") == "Hello World"
    assert atbash_rot.atbash_cipher(atbash_rot.atbash_cipher("مرحبا", "ar"),
                                    "ar") == "مرحبا"


def test_rot13():
    assert atbash_rot.rot13_cipher(atbash_rot.rot13_cipher("Hello")) == "Hello"
    assert atbash_rot.rot13_cipher("HELLO") == "URYYB"


def test_playfair_known_vector():
    # المتجه الشهير: HIDETHEGOLD بمفتاح MONARCHY
    assert playfair.playfair("HIDETHEGOLD", "MONARCHY") == "BF CK PD FI MP BZ"


def test_playfair_roundtrip_with_padding():
    dec = playfair.playfair(playfair.playfair("HIDETHEGOLD", "MONARCHY"),
                            "MONARCHY", decrypt=True)
    assert dec.replace(" ", "") == "HIDETHEGOLDX"      # حشو X موثق


def test_playfair_rejects_digits():
    with pytest.raises(UnsupportedAlphabetError):
        playfair.playfair("HIDE123", "MONARCHY")


def test_railfence_roundtrip():
    s = "WE ARE DISCOVERED FLEE AT ONCE"
    e = railfence.railfence_cipher(s, 3)
    assert railfence.railfence_cipher(e, 3, decrypt=True) == s


def test_railfence_known_vector():
    assert railfence.railfence_cipher("WEAREDISCOVEREDFLEEATONCE", 3) == \
        "WECRLTEERDSOEEFEAOCAIVDEN"


def test_bacon_roundtrip():
    assert bacon.bacon_decode(bacon.bacon_encode("HELLO WORLD")) == "HELLOWORLD"


def test_polybius_roundtrip():
    s = "ATTACK AT DAWN"
    assert polybius.polybius_decode(polybius.polybius_encode(s)) == s


def test_adfgvx_roundtrip():
    e = adfgvx.adfgvx_encrypt("ATTACKATDAWN123", "PRIVACY")
    assert adfgvx.adfgvx_decrypt(e, "PRIVACY") == "ATTACKATDAWN123"


def test_substitution_roundtrip():
    key = "QWERTYUIOPASDFGHJKLZXCVBNM"
    s = "Attack at dawn!"
    e = substitution.substitution_cipher(s, key, "en")
    assert substitution.substitution_cipher(e, key, "en", decrypt=True) == s


def test_substitution_rejects_incomplete_key():
    with pytest.raises(InvalidKeyError):
        substitution.substitution_cipher("abc", "ABC", "en")


def test_xor_roundtrip_bilingual():
    s = "مرحبا World 123"
    e = xor_cipher.xor_encrypt_hex(s, "k3y!")
    assert xor_cipher.xor_decrypt_hex(e, "k3y!") == s


def test_xor_empty_key():
    with pytest.raises(EmptyKeyError):
        xor_cipher.xor_encrypt_hex("abc", "")
