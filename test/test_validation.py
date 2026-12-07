# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Output validation tests: AI findings are checked against the real source."""

# pytest runs the tests
import pytest
# Modules under test
from findings import Finding, Status
from validation import normalize_function_name, parse_source, validate_findings

# A small contract used by most tests (20 lines, like VulnerableBank.sol)
BANK = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerableBank {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() public {
        uint256 amount = balances[msg.sender];

        (bool success, ) = msg.sender.call{value: amount}("");

        require(success);

        balances[msg.sender] = 0;
    }
}
"""


# Build a valid LLM finding, with any field overridden
def make(**overrides):
    data = dict(
        id="llm-1", source="llm", detector="claude-sonnet-5-5", category="reentrancy",
        vulnerability_type="reentrancy", severity="high", contract_name="VulnerableBank",
        function_name="withdraw", line_start=14, line_end=14,
        description="Sends ETH before updating balance.",
    )
    data.update(overrides)
    return Finding(**data)


# ---------- Reading the source ----------

# Test: contracts and functions are found with the right line spans
def test_parse_source_spans():
    info = parse_source(BANK)
    assert info.line_count == 20
    bank = info.contract("VulnerableBank")
    assert (bank.start_line, bank.end_line) == (4, 20)
    assert [(f.name, f.start_line, f.end_line) for f in bank.functions] == [
        ("deposit", 7, 9), ("withdraw", 11, 19)]

# Test: declarations inside comments and strings are ignored
def test_parse_ignores_comments_and_strings():
    src = ('// contract Fake { function nope() {} }\n'
           '/* function ghost() {} */\n'
           'contract Real {\n'
           '    string s = "function hidden() {";\n'
           '    function visible() public {}\n'
           '}\n')
    info = parse_source(src)
    assert [c.name for c in info.contracts] == ["Real"]
    assert [f.name for f in info.contracts[0].functions] == ["visible"]

# Test: special functions, modifiers, interfaces, and libraries are recognized
def test_parse_special_declarations():
    src = ('interface IToken { function transfer(address to, uint a) external returns (bool); }\n'
           'library MathLib { function add(uint a, uint b) internal pure returns (uint) { return a + b; } }\n'
           'abstract contract Base {\n'
           '    constructor() {}\n'
           '    modifier onlyOwner { _; }\n'
           '    receive() external payable {}\n'
           '    fallback() external {}\n'
           '    function receiveFunds() external {}\n'
           '}\n')
    info = parse_source(src)
    assert [c.name for c in info.contracts] == ["IToken", "MathLib", "Base"]
    assert [f.name for f in info.contract("IToken").functions] == ["transfer"]
    assert [f.name for f in info.contract("Base").functions] == [
        "constructor", "onlyOwner", "receive", "fallback", "receiveFunds"]

# Test: function labels are cleaned up to a bare name
@pytest.mark.parametrize("label,expected", [
    ("withdraw", "withdraw"),
    ("withdraw()", "withdraw"),
    ("withdraw(uint256)", "withdraw"),
    ("VulnerableBank.withdraw()", "withdraw"),
    ("  withdraw ", "withdraw"),
    ("", ""),
])
def test_normalize_function_name(label, expected):
    assert normalize_function_name(label) == expected


# ---------- Accepting good findings ----------

# Test: a correct finding passes unchanged, with no warnings
def test_valid_finding_kept():
    result = validate_findings([make()], BANK)
    assert result.valid == [make()] and result.rejected == [] and result.warnings == []

# Test: a contract-level finding (no function) is allowed
def test_contract_level_finding_kept():
    result = validate_findings([make(function_name="", line_start=0, line_end=0)], BANK)
    assert len(result.valid) == 1

# Test: an empty result is fine
def test_no_findings():
    result = validate_findings([], BANK)
    assert result.valid == [] and result.rejected == []


# ---------- Rejecting made-up locations ----------

# Test: a contract that isn't in the source is rejected
def test_unknown_contract_rejected():
    result = validate_findings([make(contract_name="Bank")], BANK)
    assert result.valid == []
    assert "contract 'Bank' is not in the source" in result.rejected[0].reason
    assert "VulnerableBank" in result.rejected[0].reason

# Test: a function that isn't in the contract is rejected
def test_unknown_function_rejected():
    result = validate_findings([make(function_name="emergencyWithdraw")], BANK)
    assert result.valid == []
    assert "function 'emergencyWithdraw' is not in contract" in result.rejected[0].reason

# Test: a function from a different contract doesn't count
def test_function_in_wrong_contract_rejected():
    src = BANK + "contract Other {\n    function payout() public {}\n}\n"
    result = validate_findings([make(function_name="payout")], src)
    assert result.valid == [] and "payout" in result.rejected[0].reason

# Test: the AI may not mark its own findings as verified
@pytest.mark.parametrize("status", [Status.VERIFIED, Status.UNCONFIRMED])
def test_non_candidate_status_rejected(status):
    result = validate_findings([make(status=status)], BANK)
    assert result.valid == [] and "may only create candidates" in result.rejected[0].reason

# Test: the original finding is kept with the rejection, for the report
def test_rejection_keeps_original():
    bad = make(contract_name="Nope")
    rejected = validate_findings([bad], BANK).rejected[0]
    assert rejected.finding == bad
    assert rejected.to_dict()["finding"]["contract_name"] == "Nope"


# ---------- Fixing small problems ----------

# Test: a line past the end of the file is cleared to 0 (unknown), with a warning
def test_line_past_end_cleared():
    result = validate_findings([make(line_start=40, line_end=42)], BANK)
    kept = result.valid[0]
    assert (kept.line_start, kept.line_end) == (0, 0)
    assert "past the end of the file" in result.warnings[0]

# Test: a line outside the named function is kept, with a warning
def test_line_outside_function_warned():
    result = validate_findings([make(line_start=5, line_end=5)], BANK)
    assert result.valid[0].line_start == 5
    assert "outside withdraw" in result.warnings[0]

# Test: "withdraw()" is shortened to "withdraw"
def test_function_name_shortened():
    result = validate_findings([make(function_name="withdraw()")], BANK)
    assert result.valid[0].function_name == "withdraw"
    assert "shortened" in result.warnings[0]

# Test: a blank contract name is filled in when the file has one contract
def test_blank_contract_filled_in():
    result = validate_findings([make(contract_name="")], BANK)
    assert result.valid[0].contract_name == "VulnerableBank"

# Test: a blank contract name is rejected when there are several contracts
def test_blank_contract_ambiguous_rejected():
    src = BANK + "contract Other {}\n"
    result = validate_findings([make(contract_name="")], src)
    assert result.valid == [] and result.rejected


# ---------- Duplicates ----------

# Test: the same issue reported twice is kept once
def test_duplicate_rejected():
    result = validate_findings([make(id="llm-1"), make(id="llm-2", severity="medium")], BANK)
    assert [f.id for f in result.valid] == ["llm-1"]
    assert result.rejected[0].reason == "duplicate of llm-1"

# Test: "withdraw" and "withdraw()" count as the same place
def test_duplicate_after_cleanup():
    result = validate_findings([make(id="llm-1"), make(id="llm-2", function_name="withdraw()")], BANK)
    assert len(result.valid) == 1 and len(result.rejected) == 1

# Test: different issues in the same function are both kept
def test_different_categories_not_duplicates():
    result = validate_findings([make(id="llm-1"), make(id="llm-2", category="unchecked_low_level_calls")], BANK)
    assert len(result.valid) == 2
