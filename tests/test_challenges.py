"""اختبارات قسم التحديات: توليد صحيح لكل خوارزمية + تحقق عادل."""
import pytest

from services import challenges as ch


def test_available_algos_all_in_registry():
    for aid in ch.available_algos():
        assert aid in ch.SPECS and aid in REGISTRY_SAFE()


def REGISTRY_SAFE():
    from ciphers import REGISTRY
    return REGISTRY


@pytest.mark.parametrize("aid", sorted(ch.SPECS))
def test_make_challenge_roundtrip_and_check(aid):
    c1 = ch.make_challenge(aid, seed=1)
    c2 = ch.make_challenge(aid, seed=2)
    assert c1["cipher"] and c1["plaintext"]
    assert c1["level"] == ch.SPECS[aid]["level"]
    # الإجابة الصحيحة تُقبل
    assert ch.check_answer(aid, c1, c1["plaintext"]) is True
    # إجابة بمسافات وحالة مختلفة تُقبل (المطبّع عادل)
    sloppy = c1["plaintext"].upper().replace(" ", "  ")
    assert ch.check_answer(aid, c1, sloppy) is True
    # إجابة خاطئة تُرفض
    assert ch.check_answer(aid, c1, "x" * 40) is False
    # بذرة مختلفة → نص عادةً مختلف
    assert c1["cipher"] != c2["cipher"]


def test_challenge_hint_and_youtube():
    c = ch.make_challenge("vigenere", seed=9)
    hint = ch.hint_text(c)
    assert "key" in hint.lower()
    nokey = ch.hint_text(ch.make_challenge("rot13", seed=1))
    assert nokey
    links = ch.youtube_links("caesar")
    assert len(links) == 2 and links[0][1].startswith("https://www.youtube.com")


def test_hill_answer_accepts_header():
    c = ch.make_challenge("hill", seed=3)
    answer_with_header = "12|" + c["plaintext"]
    assert ch.check_answer("hill", c, answer_with_header) is True
