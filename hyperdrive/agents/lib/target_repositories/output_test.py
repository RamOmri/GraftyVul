"""The head of a capped tool output has to survive.

A test runner puts its diagnosis first (which tests regressed against the
baseline) and the failing assertions last. The realizer used to keep only the
last 4000 characters, so on a long suite the agent was handed stack traces with
no statement of what had broken, and spent its remaining turns guessing.
"""

from .output import cap_output


def test_short_output_is_untouched():
    assert cap_output("tests passed") == "tests passed"


def test_long_output_keeps_both_ends():
    text = "REGRESSED: AdminApiIntegrationTest\n" + ("x" * 50_000) + "\nBUILD FAILURE"

    capped = cap_output(text)

    assert capped.startswith("REGRESSED: AdminApiIntegrationTest")
    assert capped.endswith("BUILD FAILURE")
    assert "omitted" in capped
    assert len(capped) < len(text)
