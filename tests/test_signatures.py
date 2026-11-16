import pytest

from ciphers import signatures
from utils.errors import SignatureFailedError


@pytest.mark.parametrize("kind", [signatures.ED25519, signatures.ECDSA_P256])
def test_sign_verify_roundtrip(kind):
    priv, pub = signatures.generate_key_pair(kind)
    sig = signatures.sign_text("رسالة موقعة 123", priv, kind)
    assert signatures.verify_text("رسالة موقعة 123", sig, pub, kind)


@pytest.mark.parametrize("kind", [signatures.ED25519, signatures.ECDSA_P256])
def test_tampered_message_rejected(kind):
    priv, pub = signatures.generate_key_pair(kind)
    sig = signatures.sign_text("original", priv, kind)
    with pytest.raises(SignatureFailedError):
        signatures.verify_text("tampered!", sig, pub, kind)


def test_wrong_public_key_rejected():
    priv, pub = signatures.generate_key_pair(signatures.ED25519)
    _, other_pub = signatures.generate_key_pair(signatures.ED25519)
    sig = signatures.sign_text("msg", priv, signatures.ED25519)
    with pytest.raises(SignatureFailedError):
        signatures.verify_text("msg", sig, other_pub, signatures.ED25519)


def test_garbage_signature_rejected():
    _, pub = signatures.generate_key_pair(signatures.ED25519)
    with pytest.raises(SignatureFailedError):
        signatures.verify_text("msg", "###not-base64###", pub, signatures.ED25519)
