import hashlib
import hmac as std_hmac

import pytest

from ciphers.hashing import (CRACKABLE, HASHES, BUILTIN_WORDLIST, crc32_hex,
                             crack_hash, generate_uuids, hash_bytes, hmac_hex)
from utils.errors import EmptyKeyError, InvalidKeyError


def test_hash_vectors():
    assert hash_bytes(b"abc", "SHA-256") == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hash_bytes(b"", "MD5") == "d41d8cd98f00b204e9800998ecf8427e"
    assert hash_bytes(b"abc", "SHA3-256") == \
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"


def test_hmac_matches_stdlib():
    for algo, pyname in [("MD5", "md5"), ("SHA-1", "sha1"), ("SHA-256", "sha256"),
                         ("SHA3-256", "sha3_256"), ("SHA-512", "sha512")]:
        mine = hmac_hex(b"the data", "the key", algo)
        ref = std_hmac.new(b"the key", b"the data", pyname).hexdigest()
        assert mine == ref, algo


def test_hmac_long_key():
    key = "k" * 300
    assert hmac_hex(b"d", key, "SHA-256") == \
        std_hmac.new(key.encode(), b"d", "sha256").hexdigest()


def test_hmac_empty_key():
    with pytest.raises(EmptyKeyError):
        hmac_hex(b"d", "", "SHA-256")


def test_hmac_rejects_shake():
    with pytest.raises(InvalidKeyError):
        hmac_hex(b"d", "key", "SHAKE-128 (32B)")


def test_crack_found():
    target = hash_bytes(b"letmein", "MD5")
    word, tries = crack_hash(target, "MD5", ["x", "y", "letmein"])
    assert word == "letmein" and tries == 3


def test_crack_not_found():
    target = hash_bytes(b"uncommon-pass-9182", "SHA-256")
    word, tries = crack_hash(target, "SHA-256", BUILTIN_WORDLIST)
    assert word is None and tries == len(BUILTIN_WORDLIST)


def test_crc32():
    assert crc32_hex(b"123456789") == "cbf43926"


def test_uuid_formats():
    for v in ("v1", "v4", "v5"):
        ids = generate_uuids(v, 3)
        assert len(ids) == 3
        for u in ids:
            assert len(u) == 36 and u[14] == v[1]   # رقم الإصدار في موضعه
    # v4/v1 عشوائيان/زمنيان → فريدة؛ v5 حتمي على الاسم نفسه
    assert len(set(generate_uuids("v4", 5))) == 5
    assert len(set(generate_uuids("v5", 3))) == 1


def test_all_crackable_are_hashable():
    for algo in CRACKABLE:
        assert len(hash_bytes(b"x", algo)) >= 8
