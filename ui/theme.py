"""حقن الثيم — CSS ثابت فقط؛ لا يمر نص المستخدم داخل HTML أبدًا."""
from pathlib import Path

import streamlit as st

_CSS = Path(__file__).with_name("styles.css")

ALGO_ACCENTS = {
    "aes": ("#ff0055", "#2b00ff"), "aescbc": ("#c31432", "#240b36"),
    "chacha": ("#00b09b", "#96c93d"), "fernet": ("#f953c6", "#b91d73"),
    "rsa": ("#6a11cb", "#2575fc"), "binary": ("#00c6ff", "#0072ff"),
    "base64": ("#fc4a1a", "#f7b733"), "base32": ("#8360c3", "#2ebf91"),
    "base58": ("#f7971e", "#ffd200"), "base85": ("#00c6ff", "#782ffc"),
    "hex": ("#aa076b", "#61045f"), "octal": ("#ee0979", "#ff6a00"),
    "ascii": ("#02aab0", "#00cdac"), "url": ("#1a2980", "#26d0ce"),
    "morse": ("#4b6cb7", "#182848"), "caesar": ("#f7971e", "#ffd200"),
    "multiplicative": ("#11998e", "#38ef7d"), "additive": ("#ff512f", "#f09819"),
    "rot13": ("#e53935", "#e35d5b"), "affine": ("#4568dc", "#b06ab3"),
    "atbash": ("#7f00ff", "#e100ff"), "vigenere": ("#fc466b", "#3f5efb"),
    "autokey": ("#20002c", "#cbb4d4"), "beaufort": ("#396afc", "#2948ff"),
    "playfair": ("#606c88", "#3f4c6b"), "railfence": ("#8e2de2", "#4a00e0"),
    "columnar": ("#ec008c", "#fc6767"), "pbox": ("#8E2DE2", "#4A00E0"),
    "bacon": ("#b79891", "#94716b"), "polybius": ("#3c3b3f", "#605c3c"),
    "adfgvx": ("#232526", "#414345"), "substitution": ("#00b4db", "#0083b0"),
    "xor": ("#ff416c", "#7f53ac"), "des": ("#cb2d3e", "#ef473a"),
    "tripledes": ("#93291e", "#ed213a"), "blowfish": ("#00c9ff", "#92fe9d"),
    "rc4": ("#00b09b", "#38ef7d"), "salsa": ("#f857a6", "#ff5858"),
    "detect": ("#f9d423", "#ff4e50"),
}


def inject(algo_id=None, rtl=False):
    css = _CSS.read_text(encoding="utf-8")
    c1, c2 = ALGO_ACCENTS.get(algo_id, ("#00ffcc", "#7b2cbf"))
    css += ":root{--ac1:" + c1 + ";--ac2:" + c2 + ";}"
    if rtl:
        css += ".stApp{direction:rtl;}section[data-testid='stSidebar']{direction:rtl;}"
    st.markdown("<style>" + css + "</style>", unsafe_allow_html=True)