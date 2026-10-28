import pytest

from ciphers.encoding import binary
from utils.errors import FileTooLargeError, InvalidBinaryError


def test_roundtrip_multilang():
    s = "مرحبا Hello 123 😀"
    assert binary.binary_to_text(binary.text_to_binary(s)) == s


def test_rejects_invalid_chars():
    with pytest.raises(InvalidBinaryError):
        binary.binary_to_text("01000001 01123")


def test_rejects_bad_length():
    with pytest.raises(InvalidBinaryError):
        binary.binary_to_text("0100000")


def test_bytes_roundtrip():
    blob = bytes(range(256))
    assert binary.binary_to_file(binary.file_to_binary(blob)) == blob


def test_file_size_limit():
    with pytest.raises(FileTooLargeError):
        binary.file_to_binary(b"0" * (2 * 1024 * 1024))