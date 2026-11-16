import pytest

from ciphers.asymmetric import ecc_ecies, elgamal, rsa_direct
from utils.errors import (AuthenticationFailedError, InputTooLargeError,
                          InvalidPemError)


@pytest.mark.parametrize("curve", ["X25519", "SECP256R1"])
def test_ecies_roundtrip(curve):
    priv, pub = ecc_ecies.generate_key_pair(curve)
    ct = ecc_ecies.encrypt_text("مرحبا ECIES 123", pub)
    assert ecc_ecies.decrypt_text(ct, priv) == "مرحبا ECIES 123"


def test_ecies_wrong_key_rejected():
    priv1, pub1 = ecc_ecies.generate_key_pair("X25519")
    _, priv2 = ecc_ecies.generate_key_pair("X25519")
    ct = ecc_ecies.encrypt_text("secret", pub1)
    with pytest.raises((AuthenticationFailedError, InvalidPemError)):
        ecc_ecies.decrypt_text(ct, priv2)


def test_ecies_curve_mismatch_rejected():
    _, pub25519 = ecc_ecies.generate_key_pair("X25519")
    priv_p256, _ = ecc_ecies.generate_key_pair("SECP256R1")
    ct = ecc_ecies.encrypt_text("x", pub25519)
    with pytest.raises((AuthenticationFailedError, InvalidPemError,
                        ValueError)):
        ecc_ecies.decrypt_text(ct, priv_p256)


@pytest.mark.slow
def test_elgamal_roundtrip():
    priv, pub = elgamal.generate_key_pair()
    ct = elgamal.encrypt_text("secret data", pub)
    assert elgamal.decrypt_text(ct, priv) == "secret data"


def test_rsa_direct_roundtrip_and_limit():
    from ciphers.modern import rsa_hybrid
    priv, pub = rsa_hybrid.generate_key_pair(2048)
    ct = rsa_direct.encrypt_text("short message", pub)
    assert rsa_direct.decrypt_text(ct, priv) == "short message"
    with pytest.raises(InputTooLargeError):
        rsa_direct.encrypt_text("x" * 300, pub)
