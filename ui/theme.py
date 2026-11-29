"""حقن الثيم — وضعان فقط:
1) dark: الخلفية الغامقة الموحدة (الافتراضية).
2) cipher: هوية متحركة لكل فئة تشفير — كل فئة لها خلفية ورموز معبرة
   (كلاسيكية = پارشمان قديم، حديثة = شبكة سايبر، ترميز = مطر ثنائي،
   تاريخية = سيبيا متآكلة، غير متماثل = مفاتيح ذهبية).
CSS ثابت ورموز ثابتة فقط — لا يمر نص المستخدم داخل HTML أبدًا."""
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
    "ecies": ("#00d2ff", "#3a7bd5"), "elgamal": ("#8360c3", "#2ebf91"),
    "rsadirect": ("#dc2430", "#7b4397"), "aesmodes": ("#f5515f", "#9f041b"),
    "cast": ("#141e30", "#243b55"), "twofish": ("#134e5e", "#71b280"),
    "hill": ("#2193b0", "#6dd5ed"), "enigma": ("#3a6186", "#89253e"),
    "bifid": ("#443c68", "#624aa2"), "foursquare": ("#5f2c82", "#49a09d"),
    "scytale": ("#c33764", "#1d2671"), "base62": ("#009245", "#f47f20"),
    "base91": ("#d1913c", "#ffd194"), "htmlent": ("#43cea2", "#185a9d"),
    "jwt": ("#e52d27", "#b31217"), "a1z26": ("#ff7b00", "#ffd000"),
    "sign": ("#00b8ba", "#7d4fbe"), "kdf": ("#00416a", "#799f0c"),
    "otp": ("#00e5ff", "#00b0ff"), "toolhub": ("#00d2ff", "#7b2cbf"),
    "challenges": ("#ffd54f", "#ff6d00"),
    "detect": ("#f9d423", "#ff4e50"),
}

# هوية كل فئة/صفحة في وضع cipher: (رموز عائمة ثابتة، لونان للوهج)
IDENTITY = {
    "modern": ("🛡️", "🔐", "🌀", "🎟️", "🧱"),
    "asymmetric": ("🔑", "📐", "🧮", "📨", "🔐"),
    "classical": ("📜", "🏛️", "✒️", "⚖️", "🔤"),
    "encoding": ("0", "1", "🧬", "📦", "📡"),
    "legacy": ("🗝️", "⚠️", "🕰️", "🧨", "💀"),
    "home": ("🔐", "🛡️", "🔑", "🧭", "📜"),
    "detect": ("🧭", "🔍", "📡", "🔑", "📜"),
    "hashing": ("#️⃣", "🔑", "🧬", "0", "1"),
    "keys": ("🔑", "🔐", "🗝️", "📜", "📐"),
    "sign": ("✍️", "🖋️", "📜", "✅", "🔑"),
    "kdf": ("🔑", "⚒️", "⚙️", "🔥", "🧱"),
    "toolhub": ("🧰", "🔐", "🔓", "🗝️", "📨"),
    "challenges": ("🎮", "🏆", "🗝️", "🧩", "🚀"),
}
IDENTITY_COLORS = {
    "modern": ("#00e5ff", "#2979ff"),
    "asymmetric": ("#ffd54f", "#ff8f00"),
    "classical": ("#e6c78a", "#a67c3d"),
    "encoding": ("#69f0ae", "#00c853"),
    "legacy": ("#ef9a9a", "#a1887f"),
    "home": ("#7ff7e3", "#b78cff"),
    "detect": ("#f9d423", "#ff4e50"),
    "hashing": ("#80d8ff", "#651fff"),
    "keys": ("#ffd54f", "#7b2cbf"),
    "sign": ("#00b8ba", "#7d4fbe"),
    "kdf": ("#ff9100", "#00416a"),
}


def inject(page_id=None, rtl=False, mode="dark", category=None):
    """page_id: معرف خوارزمية أو صفحة خاصة؛ category: فئة الخوارزمية."""
    css = _CSS.read_text(encoding="utf-8")
    c1, c2 = ALGO_ACCENTS.get(page_id, ("#00ffcc", "#7b2cbf"))
    css += ":root{--ac1:" + c1 + ";--ac2:" + c2 + ";}"
    if rtl:
        css += ".stApp{direction:rtl;}section[data-testid='stSidebar']{direction:rtl;}"
    if mode == "cipher":
        key = category if category in IDENTITY else (
            page_id if page_id in IDENTITY else "home")
        glyphs = IDENTITY[key]
        g1, g2 = IDENTITY_COLORS.get(key, ("#00ffcc", "#7b2cbf"))
        css += ":root{--id1:" + g1 + ";--id2:" + g2 + ";}"
        css += _overlay_css(key, glyphs)
    st.markdown("<style>" + css + "</style>", unsafe_allow_html=True)
    if mode == "cipher":
        key = category if category in IDENTITY else (
            page_id if page_id in IDENTITY else "home")
        glyphs = IDENTITY[key]
        layer = "".join(f"<span class='cm-f cm-f{i+1}'>{g}</span>"
                        for i, g in enumerate(glyphs))
        if key == "encoding":
            cols = "".join(
                f"<div class='cm-col' style='left:{8 + i * 12}%'>"
                + "<b>0</b><b>1</b><b>0</b><b>0</b><b>1</b><b>1</b><b>0</b>"
                "<b>1</b><b>0</b><b>1</b><b>0</b><b>1</b></div>"
                for i in range(8))
        else:
            cols = ""
        st.markdown(
            f"<div class='cm-bg cm-bg-{key}'>{layer}{cols}"
            "<div class='cm-veil'></div></div>",
            unsafe_allow_html=True)


def _overlay_css(key, glyphs):
    """أنماط الطبقة الخلفية + الحركات — ثابتة بالكامل."""
    return f"""
.cm-bg{{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden;}}
[data-testid="stAppViewContainer"],section[data-testid="stSidebar"]{{z-index:1;}}
.cm-veil{{position:absolute;inset:0;}}
.cm-f{{position:absolute;font-size:7rem;opacity:.10;filter:blur(.4px);
animation:cmFloat 14s ease-in-out infinite;will-change:transform;}}
.cm-f1{{top:8%;left:6%;}}.cm-f2{{top:62%;left:78%;animation-delay:-3s;font-size:9rem;}}
.cm-f3{{top:75%;left:12%;animation-delay:-6s;}}
.cm-f4{{top:12%;left:70%;animation-delay:-9s;font-size:8rem;}}
.cm-f5{{top:40%;left:44%;animation-delay:-12s;font-size:6.5rem;}}
@keyframes cmFloat{{0%,100%{{transform:translateY(0) rotate(-6deg);}}
50%{{transform:translateY(-34px) rotate(7deg);}}}}
.cm-bg-classical .cm-veil{{background:
 radial-gradient(900px 500px at 20% 15%,rgba(230,199,138,.16),transparent 60%),
 radial-gradient(800px 480px at 85% 85%,rgba(166,124,61,.15),transparent 60%),
 linear-gradient(160deg,#171310 0%,#241c12 55%,#17120b 100%);}}
.cm-bg-classical .cm-f{{color:#e6c78a;font-family:Georgia,serif;}}
.cm-bg-modern .cm-veil{{background:
 radial-gradient(1000px 560px at 80% -10%,rgba(0,229,255,.14),transparent 60%),
 radial-gradient(900px 520px at 8% 108%,rgba(41,121,255,.16),transparent 60%),
 linear-gradient(160deg,#050a18 0%,#071026 100%);}}
.cm-bg-modern::before{{content:"";position:absolute;inset:-50%;opacity:.10;
background-image:linear-gradient(#00e5ff 1px,transparent 1px),
linear-gradient(90deg,#00e5ff 1px,transparent 1px);background-size:44px 44px;
animation:cmGrid 16s linear infinite;}}
@keyframes cmGrid{{0%{{transform:translate(0,0);}}100%{{transform:translate(44px,44px);}}}}
.cm-bg-encoding .cm-veil{{background:
 radial-gradient(900px 520px at 15% -5%,rgba(105,240,174,.10),transparent 60%),
 linear-gradient(160deg,#02120a 0%,#04170d 100%);}}
.cm-col{{position:absolute;top:-30%;font-family:monospace;font-size:1.5rem;
color:#69f0ae;opacity:.14;line-height:1.5;animation:cmRain 9s linear infinite;}}
.cm-col b{{display:block;}}
.cm-col:nth-child(odd){{animation-duration:12s;}}
.cm-col:nth-child(even){{animation-duration:7s;}}
@keyframes cmRain{{0%{{transform:translateY(-40%);}}100%{{transform:translateY(160%);}}}}
.cm-bg-legacy .cm-veil{{background:
 radial-gradient(760px 460px at 75% 12%,rgba(239,154,154,.10),transparent 55%),
 radial-gradient(820px 500px at 10% 90%,rgba(161,136,127,.13),transparent 60%),
 linear-gradient(160deg,#120d0a 0%,#1d140e 60%,#100b08 100%);}}
.cm-bg-legacy .cm-f{{color:#ef9a9a;}}
.cm-bg-asymmetric .cm-veil{{background:
 radial-gradient(880px 520px at 25% 10%,rgba(255,213,79,.12),transparent 60%),
 radial-gradient(880px 520px at 85% 88%,rgba(255,143,0,.10),transparent 60%),
 linear-gradient(160deg,#0d0b06 0%,#1a1408 100%);}}
.cm-bg-asymmetric .cm-f{{color:#ffd54f;}}
.cm-bg-home .cm-veil{{background:
 radial-gradient(1100px 620px at 80% -8%,rgba(127,247,227,.13),transparent 60%),
 radial-gradient(980px 560px at 6% 106%,rgba(183,140,255,.15),transparent 60%),
 linear-gradient(160deg,#0b0c16 0%,#05060d 100%);}}
.cm-bg-detect .cm-veil{{background:
 radial-gradient(900px 520px at 50% -12%,rgba(249,212,35,.10),transparent 60%),
 linear-gradient(160deg,#0d0b05 0%,#140d06 100%);}}
.cm-bg-detect::after{{content:"";position:absolute;top:30%;left:30%;width:420px;height:420px;
border-radius:50%;border:2px solid rgba(249,212,35,.22);opacity:.5;
animation:cmSweep 5s linear infinite;}}
@keyframes cmSweep{{0%{{transform:rotate(0) scale(.9);opacity:.5;}}
100%{{transform:rotate(360deg) scale(1.05);opacity:.2;}}}}
.cm-bg-hashing .cm-veil{{background:
 radial-gradient(900px 520px at 12% 8%,rgba(128,216,255,.10),transparent 60%),
 linear-gradient(160deg,#070913 0%,#0b0f22 100%);}}
.cm-bg-keys .cm-veil,.cm-bg-sign .cm-veil,.cm-bg-kdf .cm-veil{{background:
 radial-gradient(880px 520px at 80% 0%,rgba(183,140,255,.10),transparent 60%),
 linear-gradient(160deg,#0a0a14 0%,#0d0c18 100%);}}
/* أزرار التشفير/فك التشفير الموحدة — وضوح أعلى في الوضعين */
.stButton>button[kind="primary"]{{box-shadow:0 4px 18px rgba(0,0,0,.35);}}
"""
