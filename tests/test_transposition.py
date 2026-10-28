import pytest

from ciphers.classical import transposition as tr
from utils.errors import ColumnarFormatError, InvalidKeyError


def test_columnar_roundtrip_duplicate_letters_and_spaces():
    s = "WE ARE DISCOVERED FLEE AT ONCE"
    e = tr.columnar_encrypt(s, "BANANA")          # مفتاح بحروف مكررة
    assert tr.columnar_decrypt(e, "BANANA") == s


def test_columnar_roundtrip_arabic():
    s = "هذا نص عربي للتأكد من التبديل العمودي"
    e = tr.columnar_encrypt(s, "مفتاح")
    assert tr.columnar_decrypt(e, "مفتاح") == s


def test_columnar_empty_key():
    with pytest.raises(InvalidKeyError):
        tr.columnar_encrypt("abc", "  ")


def test_columnar_bad_header():
    with pytest.raises(ColumnarFormatError):
        tr.columnar_decrypt("no-header-here", "key")


def test_pbox_roundtrip():
    s = "ABCDEFGH"
    e = tr.pbox_encrypt(s, "3,0,7,4,1,6,2,5")
    assert tr.pbox_decrypt(e, "3,0,7,4,1,6,2,5") == s


@pytest.mark.parametrize("bad", ["0,1,1", "0,1,9", "0,1", "-1,2,0", "a,b,c"])
def test_pbox_invalid_permutations(bad):
    with pytest.raises(InvalidKeyError):
        tr.pbox_encrypt("ABC", bad)