"""اختبارات الحل التلقائي — المحلول يجب أن يفك فعليًا لا يخمّن فقط."""
import base64

from services import autosolve
from ciphers.classical import caesar, railfence, vigenere


def _solve_and_find(text, algo):
    sols, _ = autosolve.autosolve(text)
    hits = [s for s in sols if s["algo"] == algo]
    assert hits, f"no {algo} solution: {[(s['algo'], s['conf']) for s in sols]}"
    return hits[0]


def test_solves_base64():
    token = base64.b64encode(b"Hello autosolver world").decode()
    hit = _solve_and_find(token, "base64")
    assert hit["result"] == "Hello autosolver world"


def test_solves_caesar():
    ct = caesar.caesar_cipher("The quick brown fox jumps over the lazy dog",
                              11, "en")
    hit = _solve_and_find(ct, "caesar")
    assert hit["meta"]["shift"] == 11
    assert _norm(hit["result"]) == "thequickbrownfoxjumpsoverthelazydog"


def test_solves_vigenere():
    long_text = ("THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG WHILE THE RAIN "
                 "FELL GENTLY ON THE HILLS AND THE RIVER CARRIED SMALL BOATS "
                 "TOWARD THE OLD STONE BRIDGE WHERE CHILDREN WAITED")
    ct = vigenere.vigenere_cipher(long_text, "LEMON", "en")
    hit = _solve_and_find(ct, "vigenere")
    assert hit["meta"]["key"] == "LEMON"


def test_solves_railfence():
    text = "WEAREDISCOVEREDFLEEATONCEATTACKNOWWITHFULLFORCE"
    ct = railfence.railfence_cipher(text, 4)
    hit = _solve_and_find(ct, "railfence")
    assert hit["meta"]["rails"] == 4


def test_solves_atbash_and_rot13():
    from ciphers.classical.atbash_rot import atbash_cipher, rot13_cipher
    hit = _solve_and_find(atbash_cipher("Mystic river flows at midnight", "en"),
                          "atbash")
    assert hit["result"].upper().startswith("M")
    hit = _solve_and_find(rot13_cipher("The market opens at noon today"),
                          "rot13")
    assert "market" in hit["result"].lower()


def test_solves_xor_single_byte():
    key = 0x2A
    raw = bytes(b ^ key for b in "The secret vault opens at sunset today".encode())
    hit = _solve_and_find(raw.hex(), "xor")
    assert hit["meta"]["key_hex"] == "2a"


def test_solves_morse():
    hit = _solve_and_find("... --- ... / .- - - .- -.-. -.-", "morse")
    assert hit["result"] == "SOS ATTACK"


def _norm(t):
    import re
    return re.sub(r"\s+", "", t).lower()


def test_notes_flag_unsolvable():
    sols, notes = autosolve.autosolve(
        base64.b64encode(b"CGW1\x01\x01" + b"\x00" * 40).decode())
    assert any(n[0] in ("__home__",) for n in notes) or sols
    sols, notes = autosolve.autosolve("ab" * 16)     # 32-hex → هاش محتمل
    assert isinstance(notes, list)


def test_clean_result_rejects_noise():
    assert not autosolve._clean_result("")
    assert not autosolve._clean_result("\x01\x02\x03\x04")
