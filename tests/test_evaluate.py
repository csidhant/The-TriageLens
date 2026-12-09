import pytest

from triage.evaluate import clean_reply, parse_output

GOOD = ('{"verdict": "genuine", "explanation": "e", "validation_step": "v", '
        '"remediation": "r", "confidence": 0.5}')


def test_think_block_and_fence_are_removed():
    raw = "<think>\nlet me reason about { this }\n</think>\n```json\n" + GOOD + "\n```"
    assert clean_reply(raw) == GOOD
    assert parse_output(raw).verdict == "genuine"


def test_plain_json_unchanged():
    assert clean_reply(GOOD) == GOOD


def test_broken_json_still_fails():
    with pytest.raises(Exception):
        parse_output("<think>x</think> not json")
