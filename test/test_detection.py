# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Tests for the detection logic, the structured AI findings report, and main.py."""

# json builds fake Claude replies and reads reports
import json
import pytest
# Modules under test
import claude_client
import detection
import main
from claude_client import ClaudeAPIError
from findings import Category, Finding, findings_from_json
from sample_fixtures import CLAUDE_REPLY_VULNERABLEBANK

# VulnerableBank.sol, inline so these tests don't depend on the samples folder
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


# Replace the real API call with a fake that returns the given reply
def fake_claude(monkeypatch, reply):
    text = reply if isinstance(reply, str) else json.dumps(reply)
    monkeypatch.setattr(claude_client, "_call_claude", lambda s, u: text)

# VulnerableBank.sol written to a temporary folder
@pytest.fixture
def bank_file(tmp_path):
    f = tmp_path / "VulnerableBank.sol"
    f.write_text(BANK)
    return f


# ---------- Detection logic ----------

# Test: valid findings are kept and made-up ones are rejected
def test_detect_splits_valid_and_rejected(monkeypatch, bank_file):
    fake_claude(monkeypatch, CLAUDE_REPLY_VULNERABLEBANK)
    result = detection.detect(bank_file)
    assert [f.id for f in result.findings] == ["llm-1"]
    assert [r.finding.id for r in result.rejected] == ["llm-2"]
    assert result.contract_path == str(bank_file)
    assert result.model == claude_client.CLAUDE_MODEL

# Test: the focus list is passed on to the AI and recorded
def test_detect_passes_focus(monkeypatch):
    seen = {}
    def fake_analyze(source, focus=None):
        seen["focus"] = focus
        return []
    monkeypatch.setattr(detection, "analyze_contract", fake_analyze)
    result = detection.detect_in_source(BANK, focus=[Category.REENTRANCY])
    assert seen["focus"] == [Category.REENTRANCY] and result.focus == [Category.REENTRANCY]

# Test: an AI error is passed up, not hidden
def test_detect_api_error(monkeypatch, bank_file):
    def broken(source, focus=None):
        raise ClaudeAPIError("Rate limit exceeded (HTTP 429).")
    monkeypatch.setattr(detection, "analyze_contract", broken)
    with pytest.raises(ClaudeAPIError, match="Rate limit"):
        detection.detect(bank_file)

# Test: no findings is a normal, empty result
def test_detect_no_findings(monkeypatch, bank_file):
    fake_claude(monkeypatch, {"findings": []})
    result = detection.detect(bank_file)
    assert result.findings == [] and result.rejected == []


# ---------- Structured AI findings report ----------

# Test: the report has the expected layout and a correct summary
def test_report_layout(monkeypatch, bank_file):
    fake_claude(monkeypatch, CLAUDE_REPLY_VULNERABLEBANK)
    report = detection.detect(bank_file).to_report()
    assert set(report) == {"report_version", "contract", "analyzer", "model", "focus",
                           "generated_at", "summary", "findings", "rejected", "warnings"}
    assert report["report_version"] == detection.REPORT_VERSION
    assert report["analyzer"] == "llm" and report["focus"] is None
    assert report["summary"] == {"findings": 1, "rejected": 1,
                                 "by_severity": {"high": 1}, "by_category": {"reentrancy": 1}}
    assert "emergencyWithdraw" in report["rejected"][0]["reason"]
    # The timestamp is an ISO date in UTC
    assert report["generated_at"].endswith("+00:00")

# Test: the report's findings load back into the common format
def test_report_findings_reload(monkeypatch, bank_file):
    fake_claude(monkeypatch, CLAUDE_REPLY_VULNERABLEBANK)
    result = detection.detect(bank_file)
    reloaded = findings_from_json(json.dumps(result.to_report()["findings"]))
    assert reloaded == result.findings and isinstance(reloaded[0], Finding)

# Test: the report is saved as JSON, creating folders as needed
def test_save_report(monkeypatch, bank_file, tmp_path):
    fake_claude(monkeypatch, CLAUDE_REPLY_VULNERABLEBANK)
    result = detection.detect(bank_file)
    path = detection.save_report(result, tmp_path / "reports" / "bank.json")
    assert json.loads(path.read_text()) == result.to_report()


# ---------- Command line ----------

# Test: main prints the report as JSON
def test_main_prints_report(monkeypatch, bank_file, capsys):
    fake_claude(monkeypatch, CLAUDE_REPLY_VULNERABLEBANK)
    assert main.main([str(bank_file)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["findings"][0]["category"] == "reentrancy"
    assert printed["findings"][0]["status"] == "candidate"

# Test: --output saves the report too, without changing what's printed
def test_main_output_option(monkeypatch, bank_file, tmp_path, capsys):
    fake_claude(monkeypatch, CLAUDE_REPLY_VULNERABLEBANK)
    out = tmp_path / "report.json"
    assert main.main([str(bank_file), "--output", str(out)]) == 0
    captured = capsys.readouterr()
    assert json.loads(out.read_text())["summary"] == json.loads(captured.out)["summary"]
    assert "Report saved" in captured.err

# Test: --focus turns category names into a focus list
def test_main_focus_option(monkeypatch, bank_file):
    seen = {}
    def fake_detect(path, focus=None):
        seen["focus"] = focus
        return detection.DetectionResult(str(path), "m", focus, [], [])
    monkeypatch.setattr(main, "detect", fake_detect)
    assert main.main([str(bank_file), "--focus", "reentrancy", "access_control"]) == 0
    assert seen["focus"] == [Category.REENTRANCY, Category.ACCESS_CONTROL]

# Test: an unknown --focus category is rejected with a usage error
def test_main_rejects_unknown_focus(bank_file):
    with pytest.raises(SystemExit):
        main.main([str(bank_file), "--focus", "not_a_category"])

# Test: file and API errors print a message and exit with code 1
def test_main_errors(monkeypatch, bank_file, tmp_path, capsys):
    assert main.main([str(tmp_path / "missing.sol")]) == 1
    assert "File not found" in capsys.readouterr().out
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert main.main([str(bank_file)]) == 1
    assert "Missing API key" in capsys.readouterr().out
