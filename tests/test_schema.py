import pytest
from pydantic import ValidationError

from triage.schema import TriageOutput, excerpt_around, number_evidence


def test_excerpt_short_text_unchanged():
    assert excerpt_around("abc", "b", width=10) == "abc"


def test_excerpt_is_centred_on_needle_and_bounded():
    text = "x" * 5000 + "NEEDLE" + "y" * 5000
    out = excerpt_around(text, "NEEDLE", width=200)
    assert len(out) == 200
    assert "NEEDLE" in out


def test_excerpt_without_needle_takes_start():
    assert excerpt_around("a" * 50, "zzz", width=10) == "a" * 10


def test_excerpt_needle_near_end_stays_full_width():
    text = "a" * 1000 + "END"
    out = excerpt_around(text, "END", width=100)
    assert len(out) == 100 and out.endswith("END")


def test_number_evidence_skips_blank():
    ev = number_evidence([("a", "x"), ("b", "  "), ("c", "y")])
    assert [(e.id, e.kind) for e in ev] == [("E1", "a"), ("E2", "c")]


def test_output_contract_rejects_bad_verdict_and_confidence():
    good = dict(verdict="genuine", explanation="e", validation_step="v", remediation="r", confidence=0.7)
    TriageOutput.model_validate(good)
    with pytest.raises(ValidationError):
        TriageOutput.model_validate({**good, "verdict": "maybe"})
    with pytest.raises(ValidationError):
        TriageOutput.model_validate({**good, "confidence": 1.5})
