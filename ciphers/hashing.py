"""هاش أحادي الاتجاه و HMAC — ليست تشفيرًا ولا يمكن فكها؛ صفحة مستقلة.

يشمل:
- كل عائلات hashlib القياسية + BLAKE2 + SHAKE المتغيرة الطول
- MD4/MD2/RIPEMD-160/Keccak-256 عبر pycryptodome (إن توفرت)
- HMAC بأي خوارزمية مدعومة (تنفيذ يدوي ipad/opad يتوافق مع RFC 2104)
- فك الهاش بمحاولة قاموسية (الكلمات الضعيفة فقط تسقط — تعليمي)
- CRC32 و UUID
"""
import hashlib
import uuid as _uuid
import zlib

from utils.errors import EmptyKeyError, InvalidKeyError

# المعرّف → دالة بلا معاملات ترجع كائن هاش جديد (update/digest)
_CTORS = {
    "MD5": hashlib.md5,
    "SHA-1": hashlib.sha1,
    "SHA-224": hashlib.sha224,
    "SHA-256": hashlib.sha256,
    "SHA-384": hashlib.sha384,
    "SHA-512": hashlib.sha512,
    "SHA3-224": hashlib.sha3_224,
    "SHA3-256": hashlib.sha3_256,
    "SHA3-384": hashlib.sha3_384,
    "SHA3-512": hashlib.sha3_512,
    "SHA-512/224": lambda: hashlib.new("sha512_224"),
    "SHA-512/256": lambda: hashlib.new("sha512_256"),
    "BLAKE2b-512": lambda: hashlib.blake2b(digest_size=64),
    "BLAKE2b-256": lambda: hashlib.blake2b(digest_size=32),
    "BLAKE2s-256": lambda: hashlib.blake2s(digest_size=32),
    "SHAKE-128 (32B)": hashlib.shake_128,
    "SHAKE-256 (64B)": hashlib.shake_256,
}
try:                                   # عائلات pycryptodome الاختيارية
    from Crypto.Hash import MD2, MD4, RIPEMD160
    from Crypto.Hash import keccak as _keccak

    _CTORS.update({
        "MD4": MD4.new, "MD2": MD2.new, "RIPEMD-160": RIPEMD160.new,
        "Keccak-256": lambda: _keccak.new(digest_bits=256),
    })
except Exception:                                            # pragma: no cover
    pass

HASHES = {name: ctor for name, ctor in sorted(_CTORS.items())}
CRACKABLE = [n for n in HASHES if "SHAKE" not in n]

# طول hex → أسماء الخوارزميات المحتملة (يستخدمه كاشف الخوارزمية)
HASH_LENGTHS = {}
for _n in CRACKABLE:
    try:
        _L = len(HASHES[_n]().hexdigest())
        HASH_LENGTHS.setdefault(_L, []).append(_n)
    except Exception:                                        # pragma: no cover
        pass

# قاموس داخلي مصغر لأغراض العرض التعليمي (كلمات شائعة جدًا فقط)
BUILTIN_WORDLIST = [
    "123456", "password", "123456789", "12345678", "12345", "qwerty",
    "abc123", "football", "monkey", "letmein", "dragon", "111111",
    "iloveyou", "admin", "welcome", "sunshine", "princess", "master",
    "login", "passw0rd", "hello", "freedom", "whatever", "qazwsx",
    "trustno1", "batman", "access", "love", "shadow", "superman",
    "secret", "internet", "samsung", "matrix", "computer", "hacker",
    "crypto", "bitcoin", "password1", "p@ssw0rd", "test", "guest",
    "info", "root", "user", "oracle", "changeme", "default",
]


def hash_bytes(data, algo="SHA-256"):
    if algo not in HASHES:
        raise InvalidKeyError("error.hash_unknown", algo=algo)
    h = HASHES[algo]()
    h.update(data)
    if "SHAKE" in algo:
        return h.hexdigest(32 if "128" in algo else 64)
    return h.hexdigest()


def hmac_hex(data, key, algo="SHA-256"):
    """HMAC يدوي وفق RFC 2104 — يعمل مع كل الكائنات المتوافقة مع update/digest."""
    if not key:
        raise EmptyKeyError()
    if algo not in HASHES or "SHAKE" in algo:
        raise InvalidKeyError("error.hmac_algo", algo=algo)
    kb = key.encode("utf-8")
    block = getattr(HASHES[algo](), "block_size", 64) or 64
    if len(kb) > block:
        h = HASHES[algo](); h.update(kb); kb = h.digest()
    kb = kb.ljust(block, b"\x00")
    ipad = bytes(b ^ 0x36 for b in kb)
    opad = bytes(b ^ 0x5C for b in kb)
    inner = HASHES[algo](); inner.update(ipad + data)
    outer = HASHES[algo](); outer.update(opad + inner.digest())
    return outer.hexdigest()


def hmac_sha256_hex(data, key):                # توافق مع النسخة السابقة
    return hmac_hex(data, key, "SHA-256")


def crc32_hex(data):
    return format(zlib.crc32(data) & 0xFFFFFFFF, "08x")


def generate_uuids(version="v4", count=1):
    """v4 عشوائي / v1 زمني-ماك / v5 اسمي SHA-1 على نطاق DNS ثابت."""
    out = []
    for _ in range(max(1, min(int(count), 100))):
        if version == "v1":
            out.append(str(_uuid.uuid1()))
        elif version == "v5":
            out.append(str(_uuid.uuid5(_uuid.NAMESPACE_DNS, "ciphers.gateway")))
        else:
            out.append(str(_uuid.uuid4()))
    return out


def crack_hash(target_hex, algo, words):
    """محاولة قاموسية: يعيد (الكلمة، عدد المحاولات) أو (None، عدد المحاولات).
    تعليمي — يُظهر لماذا كلمات المرور الضعيفة تسقط فورًا."""
    from utils.validation import validate_hex
    target = validate_hex(target_hex).lower()
    if algo not in CRACKABLE:
        raise InvalidKeyError("error.hash_unknown", algo=algo)
    for i, word in enumerate(words, 1):
        if hash_bytes(word.encode("utf-8"), algo).lower() == target:
            return word, i
    return None, len(words)
