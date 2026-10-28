import pytest

from services.files import encrypted_output_name, sanitize_filename
from utils.errors import (InvalidBase64Error, InvalidHexError, InvalidKeyError,
                          WeakPasswordError)
from utils.validation import (require_password, validate_base64_strict,
                              validate_hex, validate_permutation)


def test_password_min_length():
    with pytest.raises(WeakPasswordError):
        require_password("a" * 7)
    assert require_password("a" * 8) == "a" * 8


def test_base64_strict():
    with pytest.raises(InvalidBase64Error):
        validate_base64_strict("abc$")
    assert validate_base64_strict("AQID") == b"\x01\x02\x03"


def test_hex():
    with pytest.raises(InvalidHexError):
        validate_hex("zz123")
    assert validate_hex("aB 12") == "aB12"


def test_permutation():
    assert validate_permutation("2,0,1", 3) == [2, 0, 1]
    with pytest.raises(InvalidKeyError):
        validate_permutation("2,0", 3)


def test_filenames():
    assert encrypted_output_name("../../evil report.pdf") == "evil report.pdf.enc"
    assert sanitize_filename("a/b\\c:d*e?.txt") != "a/b\\c:d*e?.txt"