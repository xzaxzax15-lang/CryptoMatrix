"""نقطة تشغيل Streamlit فقط: التنقل + اللغة + الثيم + استدعاء الخدمات."""
import streamlit as st

from alphabets import ALPHABETS, DISPLAY_NAMES
from ciphers import ORDER, REGISTRY
from ciphers.hashing import (BUILTIN_WORDLIST, CRACKABLE, HASHES, crc32_hex,
                             crack_hash, generate_uuids, hash_bytes, hmac_hex)
from ciphers.modern import rsa_hybrid
from services import crypto_service, detector
from services.files import (MAX_FILE_BYTES, check_file_size, decrypted_output_name,
                            encrypted_output_name, sanitize_filename)
from ui import theme
from ui.translations import LANGUAGES, is_rtl, t
from utils.errors import CiphersGatewayError
from utils.validation import (require_coprime, require_int, require_password,
                              require_text, validate_permutation)

HOME, KEYS, HASHING, DETECT, SIGN, KDF = ("__home__", "__keys__", "__hashing__",
                                          "__detect__", "__sign__", "__kdf__")

st.set_page_config(page_title="Ciphers Gateway", page_icon="🔐",
                   layout="wide", initial_sidebar_state="expanded")


def _goto_label(label):
    st.session_state["nav"] = label


def _goto_tool(algo_id):
    m = REGISTRY[algo_id]
    _goto_label(m["icon"] + " " + (m["name_ar"] if st.session_state.get("lang") == "ar"
                                   else m["name_en"]))


def _show_err(e, lang):
    if isinstance(e, CiphersGatewayError):
        st.error(t(e.message_key, lang, **getattr(e, "ctx", {})))
    else:
        st.error(t("error.generic", lang))


def _name(meta, lang):
    return meta["name_ar"] if lang == "ar" else meta["name_en"]


def _mode():
    return st.session_state.get("theme_mode", "dark")


# ---------------------------------------------------------------- الشريط الجانبي
def sidebar():
    with st.sidebar:
        lang = st.session_state.get("lang", "en")
        if st.session_state.get("lang_prev") not in (None, lang):
            st.session_state.pop("nav", None)
            st.session_state.pop("home_filter", None)
        st.markdown(
            "<div class='cm-logo'><div class='cm-logo-ico'>🔐</div>"
            "<div class='cm-logo-txt'><b>Ciphers Gateway</b><span>"
            + t("app.tagline", lang)
            + "</span></div></div>", unsafe_allow_html=True)
        lang = st.selectbox("🌐 " + t("ui.language", lang),
                            [c for c, _, _ in LANGUAGES],
                            format_func=lambda c: dict((a, b) for a, b, _ in LANGUAGES)[c],
                            key="lang")
        st.radio("🎨 " + t("ui.theme_mode", lang), ["dark", "cipher"],
                 format_func=lambda v: t("ui.theme." + v, lang),
                 horizontal=True, key="theme_mode")
        query = st.text_input(t("nav.search", lang), key="q").strip().lower()

        pages = [(HOME, t("nav.home", lang)), (DETECT, t("nav.detect", lang)),
                 (KEYS, t("nav.keys", lang)), (HASHING, t("nav.hashing", lang)),
                 (SIGN, t("nav.sign", lang)), (KDF, t("nav.kdf", lang))]
        for cat in ("asymmetric", "modern", "classical", "encoding", "legacy"):
            group = [(aid, m) for aid, m in REGISTRY.items() if m["category"] == cat]
            if query:
                group = [(aid, m) for aid, m in group
                         if query in m["name_en"].lower() or query in m["name_ar"]]
            pages += [(aid, m["icon"] + " " + _name(m, lang)) for aid, m in group]
        labels = [lbl for _, lbl in pages]
        choice = st.radio("nav", labels, key="nav", label_visibility="collapsed")
        st.session_state["lang_prev"] = lang
        return lang, pages[labels.index(choice)][0]


# ---------------------------------------------------------------- الرئيسية
def _card_html(aid, m, lang):
    badge = t("nav.group." + m["category"], lang)
    chip = "✅ modern" if m["secure"] else "🎓 educational"
    return ("<div class='cm-card'><div class='cm-head'><div class='cm-ico'>"
            + m["icon"] + "</div><span class='cm-badge'>" + badge
            + " · " + chip + "</span></div><div class='cm-name'>" + _name(m, lang)
            + "</div><div class='cm-en'>" + m["name_en"] + "</div></div>")


def render_home(lang):
    theme.inject("home", is_rtl(lang), mode=_mode(), category="home")
    st.markdown("<div class='cm-hero'><div class='cm-kicker-home'>"
                + t("home.kicker", lang) + "</div><h1>Ciphers Gateway</h1><p class='lead'>"
                + t("home.lead", lang) + "</p></div>", unsafe_allow_html=True)
    stats = st.columns(5)
    for col, (num, key) in zip(stats, [(str(len(REGISTRY)), "home.stat.algos"),
                                       ("5", "home.stat.cats"),
                                       (str(len(HASHES)), "home.stat.hashes"),
                                       ("UTF-8", "home.stat.utf8"),
                                       ("100%", "home.stat.local")]):
        col.markdown("<div class='cm-stat'><b>" + num + "</b><span>"
                     + t(key, lang) + "</span></div>", unsafe_allow_html=True)
    filt = st.radio("filter", [t("cat.all", lang), t("nav.group.asymmetric", lang),
                               t("nav.group.classical", lang),
                               t("nav.group.modern", lang), t("nav.group.encoding", lang),
                               t("nav.group.legacy", lang)],
                    horizontal=True, key="home_filter", label_visibility="collapsed")
    cat_map = {t("cat.all", lang): None, t("nav.group.asymmetric", lang): "asymmetric",
               t("nav.group.classical", lang): "classical",
               t("nav.group.modern", lang): "modern", t("nav.group.encoding", lang): "encoding",
               t("nav.group.legacy", lang): "legacy"}
    want = cat_map[filt]
    keys = [a for a in ORDER if want is None or REGISTRY[a]["category"] == want]
    for r in range(0, len(keys), 3):
        cols = st.columns(3, gap="medium")
        for col, aid in zip(cols, keys[r:r + 3]):
            with col:
                m = REGISTRY[aid]
                st.markdown(_card_html(aid, m, lang), unsafe_allow_html=True)
                st.button(t("home.explore", lang), key="go_" + aid,
                          on_click=_goto_label, args=(m["icon"] + " " + _name(m, lang),),
                          use_container_width=True)


# ---------------------------------------------------------------- صفحة خوارزمية
def _alphabet_selector(lang, tag):
    return st.selectbox(t("in.alphabet", lang), list(ALPHABETS),
                        format_func=lambda c: DISPLAY_NAMES[c], key=tag + "_alpha")


def _rsa_inputs(lang, tag):
    with st.expander(t("rsa.box", lang)):
        bits = st.selectbox(t("rsa.bits", lang), [2048, 3072, 4096], key="rsa_bits")
        if st.button(t("rsa.generate", lang), key="rsa_gen", type="primary"):
            with st.spinner("…"):
                priv, pub = rsa_hybrid.generate_key_pair(int(bits))
            st.session_state["rsa_priv"], st.session_state["rsa_pub"] = priv, pub
            st.success(t("rsa.gen_ok", lang))
        if st.session_state.get("rsa_pub"):
            d1, d2 = st.columns(2)
            d1.download_button(t("rsa.dl_pub", lang), st.session_state["rsa_pub"],
                               file_name="public.pem", key="rsa_dl_pub")
            d2.download_button(t("rsa.dl_priv", lang), st.session_state["rsa_priv"],
                               file_name="private.pem", key="rsa_dl_priv")
    st.caption(t("rsa.warn", lang))
    pub = st.text_area(t("rsa.public", lang), value=st.session_state.get("rsa_pub", ""),
                       height=130, key=tag + "_pub")
    priv = st.text_area(t("rsa.private", lang), value=st.session_state.get("rsa_priv", ""),
                        height=170, key=tag + "_priv")
    return pub, priv


def _coprime_options(n):
    import math
    return [k for k in range(1, n) if math.gcd(k, n) == 1]


def _ec_inputs(lang, tag):
    from ciphers.asymmetric import ecc_ecies
    with st.expander(t("ec.box", lang)):
        curve = st.selectbox(t("ec.curve", lang), list(ecc_ecies.CURVES),
                             key="ec_curve")
        if st.button(t("rsa.generate", lang), key="ec_gen_" + tag, type="primary"):
            with st.spinner("…"):
                priv, pub = ecc_ecies.generate_key_pair(curve)
            st.session_state["ec_priv"], st.session_state["ec_pub"] = priv, pub
            st.success(t("rsa.gen_ok", lang))
        if st.session_state.get("ec_pub"):
            d1, d2 = st.columns(2)
            d1.download_button(t("rsa.dl_pub", lang), st.session_state["ec_pub"],
                               file_name="ec_public.pem", key="ec_dl_pub_" + tag)
            d2.download_button(t("rsa.dl_priv", lang), st.session_state["ec_priv"],
                               file_name="ec_private.pem", key="ec_dl_priv_" + tag)
    st.caption(t("ec.warn", lang))
    pub = st.text_area(t("rsa.public", lang), value=st.session_state.get("ec_pub", ""),
                       height=110, key=tag + "_pub")
    priv = st.text_area(t("rsa.private", lang), value=st.session_state.get("ec_priv", ""),
                        height=140, key=tag + "_priv")
    return pub, priv


def _elgamal_inputs(lang, tag):
    from ciphers.asymmetric import elgamal
    with st.expander(t("elg.box", lang)):
        st.caption(t("elg.gen_note", lang))
        if st.button(t("rsa.generate", lang), key="elg_gen_" + tag, type="primary"):
            with st.spinner("…"):
                priv, pub = elgamal.generate_key_pair()
            st.session_state["elg_priv"], st.session_state["elg_pub"] = priv, pub
            st.success(t("rsa.gen_ok", lang))
        if st.session_state.get("elg_pub"):
            d1, d2 = st.columns(2)
            d1.download_button(t("rsa.dl_pub", lang), st.session_state["elg_pub"],
                               file_name="elgamal_public.txt", key="elg_dl_pub_" + tag)
            d2.download_button(t("rsa.dl_priv", lang), st.session_state["elg_priv"],
                               file_name="elgamal_private.txt", key="elg_dl_priv_" + tag)
    st.caption(t("elg.warn", lang))
    pub = st.text_area(t("rsa.public", lang), value=st.session_state.get("elg_pub", ""),
                       height=110, key=tag + "_pub")
    priv = st.text_area(t("rsa.private", lang), value=st.session_state.get("elg_priv", ""),
                        height=140, key=tag + "_priv")
    return pub, priv


def _inputs(algo_id, m, lang, tag):
    p, kind = {}, m["inputs"]
    if kind == "password":
        p["password"] = st.text_input(t("in.password", lang), type="password",
                                      help=t("in.password_help", lang, min_length=8),
                                      key=tag + "_pw")
    elif kind == "rsa":
        p["public_pem"], p["private_pem"] = _rsa_inputs(lang, tag)
    elif kind == "shift":
        code = _alphabet_selector(lang, tag)
        n = len(ALPHABETS[code])
        p["key"] = st.number_input(t("in.shift", lang), min_value=1, max_value=n - 1,
                                   value=min(3, n - 1), key=tag + "_k")
        p["alphabet"] = code
    elif kind == "mult_key":
        code = _alphabet_selector(lang, tag)
        n = len(ALPHABETS[code])
        opts = _coprime_options(n)
        default = 5 if 5 in opts else opts[0]
        p["key"] = st.selectbox(t("in.mult_key", lang), opts, index=opts.index(default),
                                key=tag + "_k")
        p["alphabet"] = code
    elif kind == "affine":
        code = _alphabet_selector(lang, tag)
        n = len(ALPHABETS[code])
        opts = _coprime_options(n)
        p["a"] = st.selectbox(t("in.affine_a", lang), opts,
                              index=opts.index(5 if 5 in opts else opts[0]), key=tag + "_a")
        p["b"] = st.number_input(t("in.affine_b", lang), min_value=0, max_value=n - 1,
                                 value=8, key=tag + "_b")
        p["alphabet"] = code
    elif kind == "atbash_alpha":
        p["alphabet"] = _alphabet_selector(lang, tag)
    elif kind == "keyword":                 # columnar / playfair / adfgvx
        p["key"] = st.text_input(t("in.keyword", lang), key=tag + "_k")
    elif kind == "vig_key":
        p["alphabet"] = _alphabet_selector(lang, tag)
        p["key"] = st.text_input(t("in.vig_key", lang), key=tag + "_k")
    elif kind == "sub_key":
        p["alphabet"] = _alphabet_selector(lang, tag)
        p["key"] = st.text_input(t("in.sub_key", lang),
                                 help=t("in.sub_key_help", lang,
                                        n=len(ALPHABETS[p["alphabet"]])),
                                 key=tag + "_k")
    elif kind == "permutation":
        p["key"] = st.text_input(t("in.permutation", lang), key=tag + "_k")
    elif kind == "rails":
        p["key"] = st.number_input(t("in.rails", lang), min_value=2, max_value=16,
                                   value=3, key=tag + "_k")
    elif kind == "des_key":
        p["key"] = st.text_input(t("in.des_key", lang), type="password", key=tag + "_k")
    elif kind == "des3_key":
        p["key"] = st.text_input(t("in.des3_key", lang), type="password", key=tag + "_k")
    elif kind == "blowfish_key":
        p["key"] = st.text_input(t("in.blowfish_key", lang), type="password", key=tag + "_k")
    elif kind == "rc4_key":
        p["key"] = st.text_input(t("in.rc4_key", lang), type="password", key=tag + "_k")
    elif kind == "xor_key":
        p["key"] = st.text_input(t("in.xor_key", lang), type="password", key=tag + "_k")
    elif kind == "aes_mode":
        p["password"] = st.text_input(t("in.password", lang), type="password",
                                      key=tag + "_pw")
        p["mode"] = st.selectbox(t("in.aes_mode", lang), ["CTR", "CFB", "ECB"],
                                 key=tag + "_mode")
    elif kind == "ec_curve":
        p["public_pem"], p["private_pem"] = _ec_inputs(lang, tag)
    elif kind == "elgamal_keys":
        p["public_pem"], p["private_pem"] = _elgamal_inputs(lang, tag)
    elif kind == "hill_key":
        p["key"] = st.text_input(t("in.hill_key", lang),
                                 help=t("in.hill_key_help", lang), key=tag + "_k")
    elif kind == "enigma":
        p["rotors"] = st.text_input(t("in.enigma_rotors", lang), value="I II III",
                                    key=tag + "_rot")
        p["positions"] = st.text_input(t("in.enigma_pos", lang), value="AAA",
                                       key=tag + "_pos")
        p["plugboard"] = st.text_input(t("in.enigma_plug", lang), value="",
                                       help=t("in.enigma_plug_help", lang),
                                       key=tag + "_plug")
    elif kind == "bifid":
        p["keyword"] = st.text_input(t("in.keyword", lang), key=tag + "_kw")
        p["period"] = st.number_input(t("in.bifid_period", lang), min_value=2,
                                      max_value=20, value=5, key=tag + "_per")
    elif kind == "foursquare":
        p["keyword1"] = st.text_input(t("in.keyword1", lang), key=tag + "_k1")
        p["keyword2"] = st.text_input(t("in.keyword2", lang), key=tag + "_k2")
    elif kind == "band":
        p["key"] = st.number_input(t("in.band", lang), min_value=2, max_value=32,
                                   value=4, key=tag + "_k")
    return p


def _validate(m, encrypt, data, params):
    from ciphers.asymmetric import ecc_ecies, elgamal
    from ciphers.classical import transposition
    from ciphers.classical.vigenere import _key_stream
    from ciphers.legacy import blowfish, des_cipher, triple_des
    from ciphers.modern import rsa_hybrid
    from utils.errors import EmptyKeyError, InvalidKeyError
    require_text(data)
    kind = m["inputs"]
    if kind == "password":
        require_password(params["password"])
    elif kind == "shift":
        n = len(ALPHABETS[params["alphabet"]])
        require_int(int(params["key"]), 1, n - 1, field="shift key")
    elif kind == "mult_key":
        require_coprime(int(params["key"]), len(ALPHABETS[params["alphabet"]]))
    elif kind == "affine":
        require_coprime(int(params["a"]), len(ALPHABETS[params["alphabet"]]))
        require_int(int(params["b"]), 0, len(ALPHABETS[params["alphabet"]]) - 1,
                    field="affine b")
    elif kind == "keyword":
        if not (params.get("key") or "").strip():
            raise EmptyKeyError()
    elif kind == "vig_key":
        _key_stream(params["key"], params["alphabet"])
    elif kind == "sub_key":
        from alphabets import get_alphabet
        key = (params["key"] or "").replace(" ", "").upper()
        alphabet = get_alphabet(params["alphabet"])
        if (len(key) != len(alphabet) or len(set(key)) != len(alphabet)
                or any(ch not in alphabet for ch in key)):
            raise InvalidKeyError("error.sub_key", n=len(alphabet))
    elif kind == "permutation":
        validate_permutation(params["key"], len(data))
    elif kind == "des_key":
        des_cipher._key_bytes(params["key"])
    elif kind == "des3_key":
        triple_des._key_bytes(params["key"])
    elif kind == "blowfish_key":
        blowfish._key_bytes(params["key"])
    elif kind in ("rc4_key", "xor_key"):
        if not params.get("key"):
            raise EmptyKeyError()
    elif kind == "aes_mode":
        require_password(params["password"])
    elif kind == "ec_curve":
        pem = params.get("public_pem") if encrypt else params.get("private_pem")
        if not (pem or "").strip():
            raise EmptyKeyError()
        (ecc_ecies._load_public if encrypt else ecc_ecies._load_private)(pem)
    elif kind == "elgamal_keys":
        pem = params.get("public_pem") if encrypt else params.get("private_pem")
        if not (pem or "").strip():
            raise EmptyKeyError()
        (elgamal.load_public if encrypt else elgamal.load_private)(pem)
    elif kind == "hill_key":
        from ciphers.classical.hill import _parse_matrix
        parts = [q for q in (params["key"] or "").replace(" ", "").split(",")]
        size = 3 if len(parts) == 9 else 2
        if len(parts) not in (4, 9):
            from utils.errors import InvalidKeyError
            raise InvalidKeyError("error.hill_key", n=size)
        _parse_matrix(params["key"], size)
    elif kind == "enigma":
        from ciphers.classical.enigma import (_parse_plugboard, _parse_positions,
                                              _parse_rotors)
        _parse_rotors(params["rotors"])
        _parse_positions(params["positions"])
        _parse_plugboard(params["plugboard"])
    elif kind == "bifid":
        if not 2 <= int(params["period"]) <= 20:
            from utils.errors import InvalidKeyError
            raise InvalidKeyError("error.bifid_period")
    elif kind == "foursquare":
        for kw in ("keyword1", "keyword2"):
            if not (params.get(kw) or "").strip():
                raise EmptyKeyError()
    elif kind == "band":
        require_int(int(params["key"]), 2, 32, field="band size")
    elif kind == "rsa":
        pem = params.get("public_pem") if encrypt else params.get("private_pem")
        if not (pem or "").strip():
            raise EmptyKeyError()
        (rsa_hybrid.load_public_key if encrypt else rsa_hybrid.load_private_key)(pem)


def _tool_body(algo_id, m, encrypt, lang):
    tag = algo_id + ("_e" if encrypt else "_d")
    if m["supports_text"] and m["supports_file"]:
        dtype = st.radio(t("dtype.label", lang), ["text", "file"],
                         format_func=lambda v: t("dtype." + v, lang),
                         horizontal=True, key=tag + "_dtype")
    else:
        dtype = "text"
    params = _inputs(algo_id, m, lang, tag)

    if dtype == "text":
        data = st.text_area(t("in.text_enc" if encrypt else "in.text_dec", lang),
                            height=140, key=tag + "_text")
        b1, b2, b3, _ = st.columns([1, 1, 1, 3])
        if b1.button(t("btn.validate", lang), key=tag + "_val"):
            try:
                _validate(m, encrypt, data, params)
                st.success(t("validate.ok", lang))
            except CiphersGatewayError as e:
                _show_err(e, lang)
        if b3.button(t("btn.clear", lang), key=tag + "_clr"):
            st.session_state.pop(tag + "_text", None)
        run_label = t("btn.run", lang) + " · " + (t("op.encrypt", lang) if encrypt
                                                  else t("op.decrypt", lang))
        if b2.button(run_label, key=tag + "_run", type="primary"):
            try:
                result = crypto_service.run_text(algo_id, encrypt, data, **params)
                st.success(t("ok.encrypted" if encrypt else "ok.decrypted", lang))
                st.code(result, language="text")
                st.download_button(t("file.download", lang), result,
                                   file_name=algo_id + (".enc.b64.txt" if encrypt else ".txt"),
                                   mime="text/plain", key=tag + "_dl")
            except CiphersGatewayError as e:
                _show_err(e, lang)
            except Exception:
                _show_err(Exception(), lang)
    else:
        up = st.file_uploader(t("file.uploader", lang), key=tag + "_up")
        st.caption(t("file.max_note", lang, max_mb=MAX_FILE_BYTES // (1024 * 1024)))
        if up is not None and st.button(t("btn.run", lang), key=tag + "_frun", type="primary"):
            try:
                check_file_size(up.size)
                out = crypto_service.run_bytes(algo_id, encrypt, up.getvalue(), **params)
                if algo_id == "binary":
                    default_name = (sanitize_filename(up.name) + ".bits.txt" if encrypt
                                    else "decoded_" + sanitize_filename(up.name))
                elif algo_id in ("base64", "base32", "base58", "base85", "hex"):
                    default_name = (sanitize_filename(up.name) + ".encoded.txt" if encrypt
                                    else "decoded_" + sanitize_filename(up.name))
                else:
                    default_name = (encrypted_output_name(up.name) if encrypt
                                    else decrypted_output_name(up.name))
                st.success(t("ok.encrypted" if encrypt else "ok.decrypted", lang))
                st.download_button(t("file.download", lang), out,
                                   file_name=default_name, key=tag + "_fdl")
            except CiphersGatewayError as e:
                _show_err(e, lang)
            except Exception:
                _show_err(Exception(), lang)


def render_tool(algo_id, lang):
    m = REGISTRY[algo_id]
    theme.inject(algo_id, is_rtl(lang), mode=_mode(),
                 category=m["category"])
    st.markdown("## " + m["icon"] + "  " + _name(m, lang)
                + "  \n`" + m["name_en"] + "`", unsafe_allow_html=False)
    if m.get("notice"):
        st.warning(t(m["notice"], lang))
    if t("algo." + algo_id + ".how", lang) != "algo." + algo_id + ".how":
        with st.expander("📖 " + t("algo.how_title", lang)):
            st.markdown(t("algo." + algo_id + ".how", lang))
    if m["category"] == "legacy":
        if not st.checkbox(t("warn.legacy_ack", lang), key=algo_id + "_ack"):
            return
    tab_e, tab_d = st.tabs([t("op.encrypt", lang), t("op.decrypt", lang)])
    with tab_e:
        _tool_body(algo_id, m, True, lang)
    with tab_d:
        _tool_body(algo_id, m, False, lang)


# ---------------------------------------------------------------- مفاتيح وهاش
def render_keys(lang):
    theme.inject("keys", is_rtl(lang), mode=_mode(), category="keys")
    st.title("🔑 " + t("nav.keys", lang))
    st.caption(t("rsa.warn", lang))
    bits = st.selectbox(t("rsa.bits", lang), [2048, 3072, 4096], key="km_bits")
    if st.button(t("rsa.generate", lang), key="km_gen", type="primary"):
        with st.spinner("…"):
            priv, pub = rsa_hybrid.generate_key_pair(int(bits))
        st.session_state["rsa_priv"], st.session_state["rsa_pub"] = priv, pub
        st.success(t("rsa.gen_ok", lang))
    if st.session_state.get("rsa_pub"):
        st.subheader(t("rsa.public", lang))
        st.code(st.session_state["rsa_pub"], language="text")
        d1, d2 = st.columns(2)
        d1.download_button(t("rsa.dl_pub", lang), st.session_state["rsa_pub"],
                           file_name="public.pem", key="km_dl_pub")
        d2.download_button(t("rsa.dl_priv", lang), st.session_state["rsa_priv"],
                           file_name="private.pem", key="km_dl_priv")


def render_hashing(lang):
    theme.inject("hashing", is_rtl(lang), mode=_mode(), category="hashing")
    st.title("#️⃣ " + t("nav.hashing", lang))
    st.warning(t("warn.hash", lang))
    tab1, tab2, tab3, tab4 = st.tabs([t("hash.tab.hash", lang), t("hash.tab.hmac", lang),
                                      t("hash.tab.crack", lang), t("hash.tab.tools", lang)])
    with tab1:
        algo = st.selectbox(t("hash.algo", lang), list(HASHES), key="hash_algo")
        txt = st.text_area(t("in.text_enc", lang), key="hash_txt", height=120)
        if st.button(t("btn.run", lang), key="hash_run", type="primary"):
            try:
                st.code(hash_bytes(require_text(txt).encode("utf-8"), algo), language="text")
            except CiphersGatewayError as e:
                _show_err(e, lang)
    with tab2:
        algo = st.selectbox(t("hash.hmac_algo", lang), list(HASHES), key="hmac_algo")
        key = st.text_input(t("hash.hmac_key", lang), type="password", key="hmac_key")
        txt = st.text_area(t("in.text_enc", lang), key="hmac_txt", height=120)
        if st.button(t("btn.run", lang), key="hmac_run", type="primary"):
            try:
                st.code(hmac_hex(require_text(txt).encode("utf-8"), key, algo),
                        language="text")
            except CiphersGatewayError as e:
                _show_err(e, lang)
    with tab3:
        st.caption(t("hash.crack_note", lang))
        target = st.text_input(t("hash.target", lang), key="crk_target").strip()
        algo = st.selectbox(t("hash.algo", lang), CRACKABLE, key="crk_algo")
        use_builtin = st.checkbox(t("hash.builtin_list", lang), value=True, key="crk_builtin")
        up = st.file_uploader(t("hash.wordlist", lang), key="crk_up")
        if st.button(t("hash.crack_btn", lang), key="crk_run", type="primary"):
            try:
                words = list(BUILTIN_WORDLIST) if use_builtin else []
                if up is not None:
                    words += [w.decode("utf-8", "ignore").strip()
                              for w in up.getvalue().splitlines() if w.strip()]
                if not words:
                    st.warning(t("hash.no_words", lang))
                else:
                    word, tries = crack_hash(target, algo, words)
                    if word:
                        st.success(t("hash.cracked", lang, word=word, tries=tries))
                        st.code(word, language="text")
                    else:
                        st.info(t("hash.not_cracked", lang, tries=tries))
            except CiphersGatewayError as e:
                _show_err(e, lang)
    with tab4:
        c1, c2 = st.columns(2)
        with c1:
            st.subheader("CRC32")
            txt = st.text_area(t("in.text_enc", lang), key="crc_txt", height=100)
            if st.button(t("btn.run", lang), key="crc_run"):
                try:
                    st.code(crc32_hex(require_text(txt).encode("utf-8")), language="text")
                except CiphersGatewayError as e:
                    _show_err(e, lang)
        with c2:
            st.subheader("UUID")
            ver = st.selectbox("version", ["v4", "v1", "v5"], key="uuid_ver")
            cnt = st.number_input(t("hash.uuid_count", lang), min_value=1, max_value=50,
                                  value=5, key="uuid_cnt")
            if st.button(t("hash.uuid_gen", lang), key="uuid_run"):
                st.code("\n".join(generate_uuids(ver, int(cnt))), language="text")


# ---------------------------------------------------------------- كاشف الخوارزمية
def _ctx(c):
    extra = c.get("extra") or {}
    return {k: v for k, v in extra.items() if isinstance(v, (str, int, float))}


def _extra_lines(c, lang):
    extra = c.get("extra") or {}
    lines = []
    if "preview" in extra:
        lines.append(t("detect.preview", lang) + ": " + str(extra["preview"]))
    if "key" in extra:
        lines.append(t("detect.guessed_key", lang) + ": " + str(extra["key"])
                     + (" (" + extra.get("mode", "") + ")" if extra.get("mode") else ""))
    if "shift" in extra:
        lines.append(t("detect.shift", lang) + ": " + str(extra["shift"]))
    if "period" in extra:
        lines.append(t("detect.period", lang) + ": " + str(extra["period"]))
    if "algo" in extra:
        lines.append(t("detect.container_algo", lang) + ": " + str(extra["algo"]))
    if "algos" in extra:
        lines.append(t("detect.hash_algos", lang) + ": " + ", ".join(extra["algos"]))
    if "entropy" in extra:
        lines.append(t("detect.entropy", lang) + ": " + str(extra["entropy"]))
    return "\n".join(lines)


def render_detect(lang):
    theme.inject("detect", is_rtl(lang), mode=_mode(), category="detect")
    st.markdown("## 🧭 " + t("nav.detect", lang))
    st.caption(t("detect.lead", lang))
    text = st.text_area(t("detect.input", lang), height=160, key="det_text")
    if st.button(t("detect.run", lang), key="det_run", type="primary"):
        try:
            require_text(text)
            cands, stats = detector.detect(text)
            s1, s2, s3, s4 = st.columns(4)
            s1.metric(t("detect.length", lang), stats["length"])
            s2.metric(t("detect.entropy", lang), stats["entropy"])
            s3.metric("IC", stats["ic"] or "—")
            s4.metric(t("detect.letters", lang), stats["letters"])
            for c in cands:
                conf = int(c["conf"] * 100)
                meter = "▰" * (conf // 10) + "▱" * (10 - conf // 10)
                with st.container():
                    st.markdown(f"**{t('det.' + c['id'], lang)}** — `{conf}%` {meter}")
                    st.caption(t("det." + c["id"] + ".why", lang, **_ctx(c)))
                    extra = _extra_lines(c, lang)
                    if extra:
                        st.code(extra, language="text")
                    with st.expander("📖 " + t("detect.how", lang)):
                        st.markdown(t("det." + c["id"] + ".how", lang, **_ctx(c)))
                    tool = detector.TOOL_MAP.get(c["id"])
                    if tool and tool in REGISTRY:
                        st.button(t("detect.open_tool", lang), key="det_go_" + c["id"],
                                  on_click=_goto_tool, args=(tool,))
                    elif tool == HASHING:
                        st.button(t("detect.open_hashing", lang), key="det_go_h_" + c["id"],
                                  on_click=_goto_label,
                                  args=("#️⃣ " + t("nav.hashing", lang),))
            if len(cands) > 1:
                st.info(t("detect.disclaimer", lang))
        except CiphersGatewayError as e:
            _show_err(e, lang)


# ---------------------------------------------------------------- التواقيع
def render_sign(lang):
    theme.inject("sign", is_rtl(lang), mode=_mode(), category="sign")
    st.title("✍️ " + t("nav.sign", lang))
    st.warning(t("warn.sign", lang))
    from ciphers import signatures
    kind = st.radio(t("sig.kind", lang),
                    [signatures.ED25519, signatures.ECDSA_P256],
                    horizontal=True, key="sig_kind")
    c1, c2 = st.columns(2)
    with c1:
        st.subheader(t("sig.sign_title", lang))
        priv = st.text_area(t("rsa.private", lang), key="sig_priv", height=140)
        msg = st.text_area(t("in.text_enc", lang), key="sig_msg", height=110)
        if st.button(t("sig.sign_btn", lang), key="sig_run", type="primary"):
            try:
                require_text(msg)
                if not priv.strip():
                    from utils.errors import EmptyKeyError
                    raise EmptyKeyError()
                sig = signatures.sign_text(msg, priv, kind)
                st.session_state["last_sig"] = sig
                st.success(t("sig.ok", lang))
                st.code(sig, language="text")
                st.download_button(t("file.download", lang), sig,
                                   file_name="signature.b64", key="sig_dl")
            except CiphersGatewayError as e:
                _show_err(e, lang)
    with c2:
        st.subheader(t("sig.verify_title", lang))
        pub = st.text_area(t("rsa.public", lang), key="sig_pub", height=140)
        msg2 = st.text_area(t("in.text_enc", lang), key="sig_msg2", height=110)
        sig2 = st.text_area(t("sig.signature", lang),
                            value=st.session_state.get("last_sig", ""),
                            key="sig_sig", height=90)
        if st.button(t("sig.verify_btn", lang), key="sig_verify"):
            try:
                ok = signatures.verify_text(msg2, sig2.strip(), pub, kind)
                st.success(t("sig.valid", lang)) if ok else st.error(t("error.sig_invalid", lang))
            except CiphersGatewayError as e:
                _show_err(e, lang)
    with st.expander("🔑 " + t("sig.gen_title", lang)):
        if st.button(t("sig.gen_btn", lang), key="sig_gen", type="primary"):
            priv, pub = signatures.generate_key_pair(kind)
            st.session_state["sig_priv"], st.session_state["sig_pub"] = priv, pub
            st.success(t("rsa.gen_ok", lang))
        if st.session_state.get("sig_pub"):
            st.caption(t("sig.priv_here", lang))
            st.code(st.session_state["sig_priv"], language="text")
            st.caption(t("sig.pub_here", lang))
            st.code(st.session_state["sig_pub"], language="text")


# ---------------------------------------------------------------- اشتقاق المفاتيح
def render_kdf(lang):
    theme.inject("kdf", is_rtl(lang), mode=_mode(), category="kdf")
    st.title("🔑 " + t("nav.kdf", lang))
    st.caption(t("kdf.lead", lang))
    from ciphers.modern import kdf_tools
    algo = st.selectbox(t("kdf.algo", lang), kdf_tools.ALGOS, key="kdf_algo")
    pw = st.text_input(t("in.password", lang), type="password", key="kdf_pw")
    c1, c2 = st.columns(2)
    with c1:
        salt_in = st.text_input(t("kdf.salt", lang), key="kdf_salt",
                                help=t("kdf.salt_help", lang))
    with c2:
        if algo == "PBKDF2-HMAC-SHA256":
            iters = st.number_input(t("kdf.iterations", lang), min_value=1000,
                                    max_value=5_000_000, value=200_000,
                                    step=10_000, key="kdf_iter")
            params = {"iterations": int(iters)}
        elif algo == "scrypt":
            n_pow = st.select_slider(t("kdf.scrypt_n", lang),
                                     options=range(12, 21), value=14, key="kdf_n")
            params = {"N": 2 ** int(n_pow)}
        else:
            tc = st.slider(t("kdf.argon_t", lang), 1, 10, 3, key="kdf_tc")
            mc = st.select_slider(t("kdf.argon_m", lang),
                                  options=[16, 32, 64, 128, 256, 512, 1024],
                                  value=64, key="kdf_mc")
            params = {"time_cost": tc, "memory_cost": mc * 1024}
    if st.button(t("kdf.derive", lang), key="kdf_run", type="primary"):
        try:
            require_password(pw)
            key, salt, ms = kdf_tools.derive(pw, algo, salt_in, **params)
            st.success(t("kdf.ok", lang, ms=ms))
            s1, s2 = st.columns(2)
            s1.metric(t("kdf.key", lang), key[:16] + "…")
            s2.metric(t("kdf.time", lang), f"{ms} ms")
            st.code("key  (hex): " + key + "\nsalt (hex): " + salt, language="text")
            st.info(t("kdf.note_" + algo.replace("-", "_"), lang))
        except CiphersGatewayError as e:
            _show_err(e, lang)


# ---------------------------------------------------------------- main
def main():
    lang, page = sidebar()
    if page == HOME:
        render_home(lang)
    elif page == KEYS:
        render_keys(lang)
    elif page == HASHING:
        render_hashing(lang)
    elif page == DETECT:
        render_detect(lang)
    elif page == SIGN:
        render_sign(lang)
    elif page == KDF:
        render_kdf(lang)
    else:
        render_tool(page, lang)


if __name__ == "__main__":
    main()
