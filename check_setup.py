import importlib
from pathlib import Path

REQUIRED = [
    "README.md", "SECURITY.md", "ALGORITHMS.md",
    "alphabets/__init__.py",
    "ciphers/__init__.py",
    "ciphers/asymmetric/__init__.py", "ciphers/asymmetric/ecc_ecies.py",
    "ciphers/asymmetric/elgamal.py", "ciphers/asymmetric/rsa_direct.py",
    "ciphers/modern/aes_modes.py", "ciphers/modern/cast_cipher.py",
    "ciphers/modern/twofish_cipher.py", "ciphers/modern/_twofish_impl.py",
    "ciphers/modern/kdf_tools.py",
    "ciphers/classical/hill.py", "ciphers/classical/enigma.py",
    "ciphers/classical/bifid.py", "ciphers/classical/scytale.py",
    "ciphers/encoding/web_encodings.py",
    "ciphers/signatures.py",
    "ciphers/classical/caesar.py", "ciphers/classical/multiplicative.py",
    "ciphers/classical/transposition.py", "ciphers/classical/vigenere.py",
    "ciphers/classical/affine.py", "ciphers/classical/atbash_rot.py",
    "ciphers/classical/playfair.py", "ciphers/classical/railfence.py",
    "ciphers/classical/bacon.py", "ciphers/classical/polybius.py",
    "ciphers/classical/adfgvx.py", "ciphers/classical/substitution.py",
    "ciphers/classical/xor_cipher.py",
    "ciphers/encoding/binary.py", "ciphers/encoding/base_n.py",
    "ciphers/encoding/morse.py",
    "ciphers/legacy/des_cipher.py", "ciphers/legacy/rc4.py",
    "ciphers/legacy/triple_des.py", "ciphers/legacy/blowfish.py",
    "ciphers/legacy/salsa20_cipher.py",
    "ciphers/modern/_aead.py", "ciphers/modern/aes_gcm.py",
    "ciphers/modern/chacha20.py", "ciphers/modern/rsa_hybrid.py",
    "ciphers/modern/aes_cbc_hmac.py", "ciphers/modern/fernet_cipher.py",
    "ciphers/hashing.py",
    "services/container_format.py", "services/crypto_service.py",
    "services/files.py", "services/detector.py",
    "ui/theme.py", "ui/styles.css", "ui/translations.py",
    "utils/errors.py", "utils/validation.py",
]
missing = [p for p in REQUIRED if not Path(p).exists()]
print("ملفات ناقصة:", missing or "لا شيء ✓")

MODULES = ["alphabets", "utils.errors", "utils.validation",
           "services.container_format", "services.files", "services.crypto_service",
           "services.detector",
           "ciphers.asymmetric.ecc_ecies", "ciphers.asymmetric.elgamal",
           "ciphers.asymmetric.rsa_direct",
           "ciphers.modern.aes_modes", "ciphers.modern.cast_cipher",
           "ciphers.modern.twofish_cipher", "ciphers.modern.kdf_tools",
           "ciphers.classical.hill", "ciphers.classical.enigma",
           "ciphers.classical.bifid", "ciphers.classical.scytale",
           "ciphers.encoding.web_encodings", "ciphers.signatures",
           "ciphers.classical.caesar", "ciphers.classical.multiplicative",
           "ciphers.classical.transposition", "ciphers.classical.vigenere",
           "ciphers.classical.affine", "ciphers.classical.atbash_rot",
           "ciphers.classical.playfair", "ciphers.classical.railfence",
           "ciphers.classical.bacon", "ciphers.classical.polybius",
           "ciphers.classical.adfgvx", "ciphers.classical.substitution",
           "ciphers.classical.xor_cipher",
           "ciphers.encoding.binary", "ciphers.encoding.base_n",
           "ciphers.encoding.morse",
           "ciphers.legacy.des_cipher", "ciphers.legacy.rc4",
           "ciphers.legacy.triple_des", "ciphers.legacy.blowfish",
           "ciphers.legacy.salsa20_cipher",
           "ciphers.modern.aes_gcm", "ciphers.modern.chacha20",
           "ciphers.modern.rsa_hybrid", "ciphers.modern.aes_cbc_hmac",
           "ciphers.modern.fernet_cipher",
           "ciphers.hashing", "ui.translations", "ui.theme", "ciphers"]

ok = fail = 0
for mod in MODULES:
    try:
        importlib.import_module(mod)
        print("OK  ", mod)
        ok += 1
    except Exception as e:
        print("FAIL", mod, "->", type(e).__name__, e)
        fail += 1
print(f"\n{ok} OK / {fail} FAIL — الخوارزميات في REGISTRY:")
from ciphers import REGISTRY  # noqa: E402
print(len(REGISTRY), "خوارزمية")
