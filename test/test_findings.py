# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel

# json checks the JSON output, pytest runs the tests
import json
import pytest
# Module under test
from findings import (
    Category, Finding, FindingFormatError, Severity, Source, Status,
    findings_from_json, findings_to_json, normalize_category,
)


# Build a valid finding, with any field overridden
def make(**overrides):
    data = dict(
        source="llm", detector="claude-sonnet-5-5", category="reentrancy",
        vulnerability_type="reentrancy", severity="high",
        contract_name="VulnerableBank", function_name="withdraw",
        line_start=14, line_end=18, description="Sends ETH before updating balance.",
    )
    data.update(overrides)
    return Finding(**data)


# ---------- Building findings ----------

# Test: strings become enums and the defaults are filled in
def test_strings_become_enums():
    f = make(severity="High", source="LLM")
    assert f.severity is Severity.HIGH and f.source is Source.LLM
    assert f.category is Category.REENTRANCY
    assert f.status is Status.CANDIDATE and f.evidence == []

# Test: text fields are trimmed
def test_text_trimmed():
    assert make(function_name="  withdraw ").function_name == "withdraw"

# Test: a known start with line_end 0 means a single line
def test_single_line():
    f = make(line_start=14, line_end=0)
    assert (f.line_start, f.line_end) == (14, 14)

# Test: 0 / 0 means the location is unknown, which is allowed
def test_unknown_location():
    f = make(line_start=0, line_end=0)
    assert (f.line_start, f.line_end) == (0, 0)

# Test: informational is allowed in the common format (for Slither)
def test_informational_allowed():
    assert make(source="slither", severity="informational").severity is Severity.INFORMATIONAL


# ---------- Rejecting bad findings ----------

# Test: each kind of bad value is rejected with a clear message
@pytest.mark.parametrize("overrides,message", [
    ({"severity": "catastrophic"}, "Invalid severity"),
    ({"source": "mythril"}, "Invalid source"),
    ({"status": "maybe"}, "Invalid status"),
    ({"line_start": -1}, "line_start"),
    ({"line_start": "14"}, "line_start"),
    ({"line_start": True}, "line_start"),
    ({"line_start": 20, "line_end": 14}, "before line_start"),
    ({"description": "   "}, "description must not be empty"),
    ({"contract_name": None}, "contract_name must be a string"),
    ({"evidence": "slither-1"}, "evidence"),
])
def test_rejects_bad_values(overrides, message):
    with pytest.raises(FindingFormatError, match=message):
        make(**overrides)

# Test: FindingFormatError is a ValueError, so either can be caught
def test_error_is_value_error():
    assert issubclass(FindingFormatError, ValueError)


# ---------- Categories ----------

# Test: free-text labels map to the right category
@pytest.mark.parametrize("label,expected", [
    ("reentrancy", Category.REENTRANCY),
    ("Re-entrancy", Category.REENTRANCY),
    ("cross-function reentrancy", Category.REENTRANCY),
    ("access control", Category.ACCESS_CONTROL),
    ("Access-Control", Category.ACCESS_CONTROL),
    ("tx.origin authentication", Category.ACCESS_CONTROL),
    ("unprotected selfdestruct", Category.ACCESS_CONTROL),
    ("integer overflow", Category.ARITHMETIC),
    ("unchecked arithmetic block", Category.ARITHMETIC),
    ("unchecked send", Category.UNCHECKED_LOW_LEVEL_CALLS),
    ("unchecked low-level call", Category.UNCHECKED_LOW_LEVEL_CALLS),
    ("ignored return value", Category.UNCHECKED_LOW_LEVEL_CALLS),
    ("denial of service", Category.DENIAL_OF_SERVICE),
    ("DoS with block gas limit", Category.DENIAL_OF_SERVICE),
    ("weak PRNG", Category.BAD_RANDOMNESS),
    ("front-running", Category.FRONT_RUNNING),
    ("block.timestamp dependence", Category.TIME_MANIPULATION),
    ("short address attack", Category.SHORT_ADDRESSES),
    ("locked ether", Category.OTHER),
    ("something new", Category.OTHER),
])
def test_normalize_category(label, expected):
    assert normalize_category(label) is expected

# Test: every category's own value maps back to itself
@pytest.mark.parametrize("category", list(Category))
def test_category_values_round_trip(category):
    assert normalize_category(category.value) is category


# ---------- JSON ----------

# Test: to_dict gives plain strings, ready for json.dumps
def test_to_dict_plain_values():
    d = make().to_dict()
    assert d["source"] == "llm" and d["category"] == "reentrancy"
    assert d["severity"] == "high" and d["status"] == "candidate"
    json.dumps(d)

# Test: findings survive a round trip through JSON unchanged
def test_json_round_trip():
    original = [make(id="llm-1"), make(id="slither-1", source="slither", severity="low",
                                       detector="reentrancy-eth", evidence=["line 14"])]
    assert findings_from_json(findings_to_json(original)) == original

# Test: unknown or missing fields in loaded JSON are reported
def test_from_dict_errors():
    good = make().to_dict()
    with pytest.raises(FindingFormatError, match="Unknown field"):
        Finding.from_dict({**good, "extra": 1})
    with pytest.raises(FindingFormatError, match="Missing field"):
        Finding.from_dict({k: v for k, v in good.items() if k != "description"})
    with pytest.raises(FindingFormatError, match="JSON object"):
        Finding.from_dict(["not", "a", "dict"])

# Test: loading something that isn't a JSON list is reported
def test_from_json_errors():
    with pytest.raises(FindingFormatError, match="Invalid JSON"):
        findings_from_json("not json")
    with pytest.raises(FindingFormatError, match="JSON list"):
        findings_from_json('{"a": 1}')
