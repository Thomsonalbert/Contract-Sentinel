# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Test data for the sample contracts.
EXPECTED_FINDINGS is the ground truth: the issues each sample really has.
The Slither reports are real Slither output, trimmed. The Claude replies are
hand-written in Claude's reply format (they are not recorded API replies);
replace them with real recorded replies once you have some.
"""

# Path finds the sample contracts
from pathlib import Path


# Find a sample contract in samples/ or, failing that, next to this file
def sample_path(name: str) -> Path | None:
    here = Path(__file__).parent
    for folder in (here / "samples", here):
        if (folder / name).is_file():
            return folder / name
    return None


# The real issues in each sample. category and contract_name must match;
# function_name, if given, must match too; lines is the range the
# reported line must fall inside.
EXPECTED_FINDINGS = {
    "VulnerableBank.sol": [
        {
            "category": "reentrancy",
            "contract_name": "VulnerableBank",
            "function_name": "withdraw",
            "lines": (11, 19),
        },
    ],
    "samplesol.sol": [
        # Ether can be deposited but there is no way to withdraw it
        {
            "category": "other",
            "contract_name": "BasicsLearner",
            "function_name": None,
            "lines": (5, 111),
        },
    ],
}


# True if a finding (as a dict) matches one expected issue
def matches_expected(finding: dict, expected: dict) -> bool:
    if finding["category"] != expected["category"]:
        return False
    if finding["contract_name"] != expected["contract_name"]:
        return False
    if expected["function_name"] is not None and finding["function_name"] != expected["function_name"]:
        return False
    low, high = expected["lines"]
    # A line of 0 means "unknown", which still counts as a match
    return finding["line_start"] == 0 or low <= finding["line_start"] <= high


# Expected issues that no finding matched (empty list = all found)
def missing_expected(findings: list[dict], sample_name: str) -> list[dict]:
    return [
        exp for exp in EXPECTED_FINDINGS[sample_name]
        if not any(matches_expected(f, exp) for f in findings)
    ]


# Hand-written stand-in for Claude's reply on VulnerableBank.sol. The second
# finding names a function that doesn't exist, so validation should reject it.
CLAUDE_REPLY_VULNERABLEBANK = {
    "findings": [
        {
            "vulnerability_type": "reentrancy",
            "category": "reentrancy",
            "contract_name": "VulnerableBank",
            "function_name": "withdraw",
            "line_number": 14,
            "severity": "high",
            "description": "withdraw sends the caller's balance with a low-level call on line 14 and only zeroes the balance on line 18, so a malicious receiver can re-enter withdraw.",
            "security_property": "The caller's recorded balance should be updated before the external call, so re-entering withdraw cannot transfer more than was deposited.",
            "recommendation": "Zero the balance before the external call, or add a reentrancy guard.",
        },
        {
            "vulnerability_type": "missing access control",
            "category": "access_control",
            "contract_name": "VulnerableBank",
            "function_name": "emergencyWithdraw",
            "line_number": 22,
            "severity": "critical",
            "description": "emergencyWithdraw lets anyone drain the contract.",
            "security_property": "Only the owner should be able to call emergencyWithdraw.",
            "recommendation": "Restrict emergencyWithdraw to the owner.",
        },
    ]
}

# Hand-written stand-in for Claude's reply on samplesol.sol
CLAUDE_REPLY_SAMPLESOL = {
    "findings": [
        {
            "vulnerability_type": "locked ether",
            "category": "other",
            "contract_name": "BasicsLearner",
            "function_name": "deposit()",
            "line_number": 83,
            "severity": "medium",
            "description": "deposit accepts Ether and records it in users[msg.sender].balance, but the contract has no function that sends Ether out, so deposits are locked permanently.",
            "security_property": "Every Ether amount deposited should be withdrawable by its depositor or another authorized party.",
            "recommendation": "Add a withdraw function that pays out the caller's recorded balance.",
        },
    ]
}


# Real Slither 0.11.6 output for VulnerableBank.sol (solc 0.8.20), trimmed to the fields we use
SLITHER_VULNERABLEBANK = {
    "success": True,
    "error": None,
    "results": {"detectors": [
        {"check": "reentrancy-eth", "impact": "High", "confidence": "Medium", "description": "Reentrancy in VulnerableBank.withdraw() (VulnerableBank.sol#11-19):", "elements": [{"type": "function", "name": "withdraw", "source_mapping": {"lines": [11, 19], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "VulnerableBank", "source_mapping": {"lines": [4, 21], "is_dependency": False}}}}, {"type": "node", "name": "(success,None) = msg.sender.call{value: amount}()", "source_mapping": {"lines": [14], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "function", "name": "withdraw", "source_mapping": {"lines": [11, 19], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "VulnerableBank", "source_mapping": {"lines": [4, 21], "is_dependency": False}}}}}}]},
        {"check": "solc-version", "impact": "Informational", "confidence": "High", "description": "Version constraint ^0.8.20 contains known severe issues (https://solidity.readthedocs.io/en/latest/bugs.html)", "elements": [{"type": "pragma", "name": "^0.8.20", "source_mapping": {"lines": [2], "is_dependency": False}}]},
        {"check": "low-level-calls", "impact": "Informational", "confidence": "High", "description": "Low level call in VulnerableBank.withdraw() (VulnerableBank.sol#11-19):", "elements": [{"type": "function", "name": "withdraw", "source_mapping": {"lines": [11, 19], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "VulnerableBank", "source_mapping": {"lines": [4, 21], "is_dependency": False}}}}, {"type": "node", "name": "(success,None) = msg.sender.call{value: amount}()", "source_mapping": {"lines": [14], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "function", "name": "withdraw", "source_mapping": {"lines": [11, 19], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "VulnerableBank", "source_mapping": {"lines": [4, 21], "is_dependency": False}}}}}}]},
    ]},
}

# Real Slither 0.11.6 output for samplesol.sol (solc 0.8.20), trimmed to the fields we use
SLITHER_SAMPLESOL = {
    "success": True,
    "error": None,
    "results": {"detectors": [
        {"check": "locked-ether", "impact": "Medium", "confidence": "High", "description": "Contract locking ether found:", "elements": [{"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}, {"type": "function", "name": "deposit", "source_mapping": {"lines": [79, 87], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}}}]},
        {"check": "solc-version", "impact": "Informational", "confidence": "High", "description": "Version constraint ^0.8.20 contains known severe issues (https://solidity.readthedocs.io/en/latest/bugs.html)", "elements": [{"type": "pragma", "name": "^0.8.20", "source_mapping": {"lines": [2], "is_dependency": False}}]},
        {"check": "naming-convention", "impact": "Informational", "confidence": "High", "description": "Parameter BasicsLearner.setMessage(string)._newMessage (samplesol.sol#90) is not in mixedCase", "elements": [{"type": "variable", "name": "_newMessage", "source_mapping": {"lines": [90], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "function", "name": "setMessage", "source_mapping": {"lines": [90, 95], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}}}}}]},
        {"check": "naming-convention", "impact": "Informational", "confidence": "High", "description": "Parameter BasicsLearner.registerUser(string)._name (samplesol.sol#64) is not in mixedCase", "elements": [{"type": "variable", "name": "_name", "source_mapping": {"lines": [64], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "function", "name": "registerUser", "source_mapping": {"lines": [64, 75], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}}}}}]},
        {"check": "naming-convention", "impact": "Informational", "confidence": "High", "description": "Parameter BasicsLearner.addNumbers(uint256,uint256)._b (samplesol.sol#108) is not in mixedCase", "elements": [{"type": "variable", "name": "_b", "source_mapping": {"lines": [108], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "function", "name": "addNumbers", "source_mapping": {"lines": [108, 110], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}}}}}]},
        {"check": "naming-convention", "impact": "Informational", "confidence": "High", "description": "Parameter BasicsLearner.addNumbers(uint256,uint256)._a (samplesol.sol#108) is not in mixedCase", "elements": [{"type": "variable", "name": "_a", "source_mapping": {"lines": [108], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "function", "name": "addNumbers", "source_mapping": {"lines": [108, 110], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}}}}}]},
        {"check": "naming-convention", "impact": "Informational", "confidence": "High", "description": "Parameter BasicsLearner.getUserBalance(address)._user (samplesol.sol#103) is not in mixedCase", "elements": [{"type": "variable", "name": "_user", "source_mapping": {"lines": [103], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "function", "name": "getUserBalance", "source_mapping": {"lines": [103, 105], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}}}}}]},
        {"check": "immutable-states", "impact": "Optimization", "confidence": "High", "description": "BasicsLearner.owner (samplesol.sol#11) should be immutable ", "elements": [{"type": "variable", "name": "owner", "source_mapping": {"lines": [11], "is_dependency": False}, "type_specific_fields": {"parent": {"type": "contract", "name": "BasicsLearner", "source_mapping": {"lines": [5, 112], "is_dependency": False}}}}]},
    ]},
}
