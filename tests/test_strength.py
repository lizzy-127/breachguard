from breachguard.strength import evaluate


def test_empty_password():
    assert evaluate("")["score"] == 0


def test_common_password_is_very_weak():
    assert evaluate("password")["label"] == "Very weak"


def test_long_mixed_password_is_very_strong():
    assert evaluate("Tr0ub4dor&3xK9!vQ2")["score"] == 4


def test_sequence_lowers_entropy():
    assert evaluate("abcdefgh")["entropy_bits"] < evaluate("bdfhjlnp")["entropy_bits"]


def test_feedback_for_short_password():
    assert any("12 characters" in tip for tip in evaluate("Ab1!")["feedback"])
