"""طبقة الخدمات — الواجهة تستدعي هذه الدوال فقط، والأخطاء موحدة دائمًا.
توجيه جدولي: كل خوارزمية تسجل دالتي (تشفير، فك) وتستقبل معاملاتها كما هي."""
from ciphers.classical import (adfgvx, affine, atbash_rot, bacon, caesar,
                               multiplicative, playfair, polybius, railfence,
                               substitution, transposition, vigenere, xor_cipher)
from ciphers.encoding import base_n, binary, morse
from ciphers.legacy import (blowfish, des_cipher, rc4, salsa20_cipher,
                            triple_des)
from ciphers.modern import aes_cbc_hmac, aes_gcm, chacha20, fernet_cipher, rsa_hybrid

# (encrypt, decrypt) على مستوى النص — كل دالة (data, **params) → نص
TEXT_OPS = {
    "aes": (aes_gcm.encrypt_text, aes_gcm.decrypt_text),
    "aescbc": (aes_cbc_hmac.encrypt_text, aes_cbc_hmac.decrypt_text),
    "chacha": (chacha20.encrypt_text, chacha20.decrypt_text),
    "fernet": (fernet_cipher.encrypt_text, fernet_cipher.decrypt_text),
    "rsa": (rsa_hybrid.encrypt_text, rsa_hybrid.decrypt_text),
    "des": (des_cipher.des_encrypt, des_cipher.des_decrypt),
    "tripledes": (triple_des.triple_des_encrypt, triple_des.triple_des_decrypt),
    "blowfish": (blowfish.blowfish_encrypt, blowfish.blowfish_decrypt),
    "rc4": (rc4.encrypt_text, rc4.decrypt_text),
    "salsa": (salsa20_cipher.encrypt_text, salsa20_cipher.decrypt_text),
    "binary": (binary.text_to_binary, binary.binary_to_text),
    "morse": (morse.morse_encode, morse.morse_decode),
    "url": (base_n.url_encode, base_n.url_decode),
    "octal": (base_n.octal_encode, base_n.octal_decode),
    "ascii": (base_n.decimal_encode, base_n.decimal_decode),
    "bacon": (bacon.bacon_encode, bacon.bacon_decode),
    "polybius": (polybius.polybius_encode, polybius.polybius_decode),
    "caesar": (lambda d, **p: caesar.caesar_cipher(d, int(p["key"]), p["alphabet"], decrypt=False),
               lambda d, **p: caesar.caesar_cipher(d, int(p["key"]), p["alphabet"], decrypt=True)),
    "additive": (lambda d, **p: caesar.additive_cipher(d, int(p["key"]), p["alphabet"], decrypt=False),
                 lambda d, **p: caesar.additive_cipher(d, int(p["key"]), p["alphabet"], decrypt=True)),
    "rot13": (atbash_rot.rot13_cipher, atbash_rot.rot13_cipher),
    "atbash": (lambda d, **p: atbash_rot.atbash_cipher(d, p["alphabet"]),
               lambda d, **p: atbash_rot.atbash_cipher(d, p["alphabet"])),
    "multiplicative": (lambda d, **p: multiplicative.multiplicative_cipher(d, int(p["key"]), p["alphabet"], decrypt=False),
                       lambda d, **p: multiplicative.multiplicative_cipher(d, int(p["key"]), p["alphabet"], decrypt=True)),
    "affine": (lambda d, **p: affine.affine_cipher(d, int(p["a"]), int(p["b"]), p["alphabet"], decrypt=False),
               lambda d, **p: affine.affine_cipher(d, int(p["a"]), int(p["b"]), p["alphabet"], decrypt=True)),
    "vigenere": (lambda d, **p: vigenere.vigenere_cipher(d, p["key"], p["alphabet"], decrypt=False),
                 lambda d, **p: vigenere.vigenere_cipher(d, p["key"], p["alphabet"], decrypt=True)),
    "autokey": (lambda d, **p: vigenere.autokey_cipher(d, p["key"], p["alphabet"], decrypt=False),
                lambda d, **p: vigenere.autokey_cipher(d, p["key"], p["alphabet"], decrypt=True)),
    "beaufort": (lambda d, **p: vigenere.beaufort_cipher(d, p["key"], p["alphabet"]),
                 lambda d, **p: vigenere.beaufort_cipher(d, p["key"], p["alphabet"])),
    "playfair": (lambda d, **p: playfair.playfair(d, p["key"], decrypt=False),
                 lambda d, **p: playfair.playfair(d, p["key"], decrypt=True)),
    "railfence": (lambda d, **p: railfence.railfence_cipher(d, int(p["key"]), 0, decrypt=False),
                  lambda d, **p: railfence.railfence_cipher(d, int(p["key"]), 0, decrypt=True)),
    "columnar": (transposition.columnar_encrypt, transposition.columnar_decrypt),
    "pbox": (lambda d, **p: transposition.pbox_encrypt(d, p["key"]),
             lambda d, **p: transposition.pbox_decrypt(d, p["key"])),
    "adfgvx": (lambda d, **p: adfgvx.adfgvx_encrypt(d, p["key"]),
               lambda d, **p: adfgvx.adfgvx_decrypt(d, p["key"])),
    "substitution": (lambda d, **p: substitution.substitution_cipher(d, p["key"], p["alphabet"], decrypt=False),
                     lambda d, **p: substitution.substitution_cipher(d, p["key"], p["alphabet"], decrypt=True)),
    "xor": (xor_cipher.xor_encrypt_hex, xor_cipher.xor_decrypt_hex),
    "hex": (lambda d, **p: base_n.hex_encode(d.encode("utf-8")),
            lambda d, **p: base_n._as_text(base_n.hex_decode(d))),
    "base64": (lambda d, **p: base_n.b64_encode(d.encode("utf-8")),
               lambda d, **p: base_n._as_text(base_n.b64_decode(d))),
    "base32": (lambda d, **p: base_n.b32_encode(d.encode("utf-8")),
               lambda d, **p: base_n._as_text(base_n.b32_decode(d))),
    "base58": (lambda d, **p: base_n.b58_encode(d.encode("utf-8")),
               lambda d, **p: base_n._as_text(base_n.b58_decode(d))),
    "base85": (lambda d, **p: base_n.b85_encode(d.encode("utf-8")),
               lambda d, **p: base_n._as_text(base_n.b85_decode(d))),
}


def run_text(algo_id, encrypt, data, **params):
    try:
        enc_fn, dec_fn = TEXT_OPS[algo_id]
    except KeyError:
        raise ValueError(f"unknown algorithm: {algo_id}") from None
    return (enc_fn if encrypt else dec_fn)(data, **params)


# (encrypt, decrypt) على مستوى البايتات — كل دالة (data, **params) → بايتات
BYTES_OPS = {
    "aes": (aes_gcm.encrypt_bytes, aes_gcm.decrypt_bytes),
    "aescbc": (aes_cbc_hmac.encrypt_bytes, aes_cbc_hmac.decrypt_bytes),
    "chacha": (chacha20.encrypt_bytes, chacha20.decrypt_bytes),
    "fernet": (fernet_cipher.encrypt_bytes, fernet_cipher.decrypt_bytes),
    "rsa": (rsa_hybrid.encrypt_bytes, rsa_hybrid.decrypt_bytes),
    "rc4": (rc4.encrypt_bytes, rc4.decrypt_bytes),
    "salsa": (salsa20_cipher.encrypt_bytes, salsa20_cipher.decrypt_bytes),
    "xor": (xor_cipher.xor_bytes, xor_cipher.xor_bytes),
    "binary": (lambda d, **p: binary.file_to_binary(d).encode("ascii"),
               lambda d, **p: binary.binary_to_file(d.decode("ascii"))),
    "hex": (base_n.hex_encode, lambda d, **p: base_n.hex_decode(d.decode("ascii"))),
    "base64": (base_n.b64_encode, lambda d, **p: base_n.b64_decode(d.decode("ascii"))),
    "base32": (base_n.b32_encode, lambda d, **p: base_n.b32_decode(d.decode("ascii"))),
    "base58": (base_n.b58_encode, lambda d, **p: base_n.b58_decode(d.decode("ascii"))),
    "base85": (base_n.b85_encode, lambda d, **p: base_n.b85_decode(d.decode("ascii"))),
}


def run_bytes(algo_id, encrypt, data, **params):
    try:
        enc_fn, dec_fn = BYTES_OPS[algo_id]
    except KeyError:
        raise ValueError(f"algorithm does not support files: {algo_id}") from None
    return (enc_fn if encrypt else dec_fn)(data, **params)
