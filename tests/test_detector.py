from ciphers.classical import caesar, vigenere
from ciphers.hashing import hash_bytes
from ciphers.modern import aes_gcm
from services.detector import (detect, entropy, index_of_coincidence,
                               vigenere_solve, caesar_solutions)

LONG_EN = ("THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG WHILE THE RAIN FELL "
           "GENTLY ON THE HILLS AND THE RIVER CARRIED SMALL BOATS TOWARD THE "
           "OLD STONE BRIDGE WHERE CHILDREN WAITED EVERY MORNING ")


def _top(text):
    return detect(text)[0][0]


def test_entropy_bounds():
    assert entropy(b"\x00" * 100) == 0.0
    assert entropy(bytes(range(256))) > 7.9


def test_ic_transposition_vs_polyalphabetic():
    letters = "".join(ch for ch in LONG_EN if ch.isalpha())
    assert index_of_coincidence(letters) > 0.055          # إنجليزية سليمة
    poly = vigenere.vigenere_cipher(LONG_EN, "SECRET", "en")
    poly_letters = "".join(ch for ch in poly if ch.isalpha())
    assert index_of_coincidence(poly_letters) < 0.05      # متعدد الأبجديات يخفض IC


def test_detect_caesar():
    top = _top(caesar.caesar_cipher("The rolid is waiting at the part and we "
                                    "are ready to go now", 3, "en"))
    assert top["id"] == "caesar" and top["extra"]["shift"] == 3


def test_detect_vigenere_and_key_recovery():
    ct = vigenere.vigenere_cipher(LONG_EN, "LEMON", "en")
    top = _top(ct)
    assert top["id"] == "polyalphabetic"
    assert top["extra"]["key"] == "LEMON"


def test_vigenere_solve_multiple_keys():
    for key in ("SECRET", "CIPHER", "ABC"):
        ct = "".join(ch for ch in vigenere.vigenere_cipher(LONG_EN, key, "en")
                     if ch.isalpha())
        solved, score = vigenere_solve(ct, len(key))
        assert solved == key


def test_detect_base64_text():
    import base64
    top = _top(base64.b64encode(b"Hello World").decode())
    assert top["id"] == "base64_text" and top["extra"]["preview"] == "Hello World"


def test_detect_hash_by_length():
    for algo in ("MD5", "SHA-1", "SHA-256"):
        top = _top(hash_bytes(b"payload", algo))
        assert top["id"] == "hash" and algo in top["extra"]["algos"]


def test_detect_morse():
    top = _top(".... . .-.. .-.. --- / .-- --- .-. .-.. -..")
    assert top["id"] == "morse"


def test_detect_binary():
    top = _top("01001000 01101001")
    assert top["id"] == "binary"


def test_detect_own_aes_container():
    token = aes_gcm.encrypt_text("secret", "password123")
    top = _top(token)
    assert top["id"] == "container_aead" and top["extra"]["algo"] == "AES-256-GCM"


def test_detect_hex_text():
    top = _top("48656c6c6f")
    assert top["id"] == "hex_text" and top["extra"]["preview"] == "Hello"


def test_caesar_solutions_ranked():
    ct = caesar.caesar_cipher("ATTACK AT DAWN WITH FULL FORCE", 7, "en")
    sols = caesar_solutions("".join(ch for ch in ct if ch.isalpha()), "en")
    assert sols[0][0] == 7
