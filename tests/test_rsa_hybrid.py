import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ciphers.modern import rsa_hybrid as rh
from utils.errors import AuthenticationFailedError, InvalidPemError, KeySizeError


@pytest.fixture(scope="module")
def keys():
    priv, pub = rh.generate_key_pair(2048)
    return priv, pub


def test_roundtrip_text(keys):
    priv, pub = keys
    token = rh.encrypt_text("سر Hello 123 😀", pub)
    assert rh.decrypt_text(token, priv) == "سر Hello 123 😀"


def test_roundtrip_bytes(keys):
    priv, pub = keys
    blob = os.urandom(12345)
    assert rh.decrypt_bytes(rh.encrypt_bytes(blob, pub), priv) == blob


def test_wrong_private_key(keys):
    _, pub = keys
    other_priv, _ = rh.generate_key_pair(2048)
    token = rh.encrypt_text("x", pub)
    with pytest.raises(AuthenticationFailedError):
        rh.decrypt_text(token, other_priv)


def test_tamper_detected(keys):
    priv, pub = keys
    raw = bytearray(rh.encrypt_bytes(b"data-1", pub))
    raw[-1] ^= 1
    with pytest.raises(AuthenticationFailedError):
        rh.decrypt_bytes(bytes(raw), priv)


def test_small_public_key_rejected():
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = small.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with pytest.raises(KeySizeError):
        rh.load_public_key(pem)


def test_invalid_pem():
    with pytest.raises(InvalidPemError):
        rh.load_public_key("hello")