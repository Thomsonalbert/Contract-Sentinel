# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Tests for the Slither wrapper. Slither itself is never run here:
normalization uses real recorded reports, and run_slither uses a fake subprocess.
"""

# json and subprocess build fake Slither runs, copy edits fixtures safely
import copy
import json
import subprocess
from pathlib import Path
import pytest
# Module under test
import slither_runner
from findings import Category, Severity, Source, Status
from sample_fixtures import SLITHER_SAMPLESOL, SLITHER_VULNERABLEBANK
from slither_runner import (
    DETECTOR_CATEGORIES, SlitherError, normalize_result, normalize_slither, run_slither,
)


# ---------- Normalizing real reports ----------

# Test: the reentrancy result becomes a complete finding in the common format
def test_reentrancy_normalized():
    f = normalize_slither(SLITHER_VULNERABLEBANK)[0]
    assert f.id == "slither-1" and f.source is Source.SLITHER
    assert f.detector == "reentrancy-eth" and f.vulnerability_type == "reentrancy-eth"
    assert f.category is Category.REENTRANCY
    assert f.severity is Severity.HIGH and f.confidence == "medium"
    assert (f.contract_name, f.function_name) == ("VulnerableBank", "withdraw")
    # The exact statement (the external call) gives the most precise line
    assert (f.line_start, f.line_end) == (14, 14)
    assert f.status is Status.CANDIDATE and f.description.startswith("Reentrancy in")

# Test: every result in the reports is converted, in order
def test_all_results_converted():
    assert [f.detector for f in normalize_slither(SLITHER_VULNERABLEBANK)] == [
        "reentrancy-eth", "solc-version", "low-level-calls"]
    assert len(normalize_slither(SLITHER_SAMPLESOL)) == 8

# Test: a contract-level result names the contract and the function involved
def test_locked_ether_normalized():
    f = normalize_slither(SLITHER_SAMPLESOL)[0]
    assert f.detector == "locked-ether" and f.category is Category.OTHER
    assert (f.contract_name, f.function_name) == ("BasicsLearner", "deposit")
    assert (f.line_start, f.line_end) == (79, 87)

# Test: a variable's result is placed in the function that declares it
def test_variable_result_uses_parent_function():
    f = normalize_slither(SLITHER_SAMPLESOL)[2]
    assert f.detector == "naming-convention"
    assert (f.contract_name, f.function_name, f.line_start) == ("BasicsLearner", "setMessage", 90)

# Test: a pragma result has no contract or function
def test_pragma_result():
    f = normalize_slither(SLITHER_VULNERABLEBANK)[1]
    assert f.detector == "solc-version"
    assert (f.contract_name, f.function_name, f.line_start) == ("", "", 2)

# Test: Optimization impact becomes informational
def test_optimization_is_informational():
    f = normalize_slither(SLITHER_SAMPLESOL)[-1]
    assert f.detector == "immutable-states" and f.severity is Severity.INFORMATIONAL

# Test: findings round-trip to plain JSON
def test_json_ready():
    json.dumps([f.to_dict() for f in normalize_slither(SLITHER_SAMPLESOL)])


# ---------- Mapping and edge cases ----------

# Test: impact levels map to severities, case-insensitively
@pytest.mark.parametrize("impact,severity", [
    ("High", Severity.HIGH), ("MEDIUM", Severity.MEDIUM), ("low", Severity.LOW),
    ("Informational", Severity.INFORMATIONAL), ("Optimization", Severity.INFORMATIONAL),
])
def test_impact_mapping(impact, severity):
    result = copy.deepcopy(SLITHER_VULNERABLEBANK["results"]["detectors"][0])
    result["impact"] = impact
    assert normalize_result(result, 1).severity is severity

# Test: unmapped detectors fall back to OTHER
def test_unknown_detector_is_other():
    result = copy.deepcopy(SLITHER_VULNERABLEBANK["results"]["detectors"][0])
    result["check"] = "some-new-detector"
    assert normalize_result(result, 1).category is Category.OTHER

# Test: the detector map only uses real categories, and covers the main ones
def test_detector_map():
    assert all(isinstance(c, Category) for c in DETECTOR_CATEGORIES.values())
    assert DETECTOR_CATEGORIES["tx-origin"] is Category.ACCESS_CONTROL
    assert DETECTOR_CATEGORIES["weak-prng"] is Category.BAD_RANDOMNESS
    assert DETECTOR_CATEGORIES["timestamp"] is Category.TIME_MANIPULATION
    assert "low-level-calls" not in DETECTOR_CATEGORIES

# Test: lines past the end of the file are clamped when the length is known
def test_lines_clamped():
    result = copy.deepcopy(SLITHER_SAMPLESOL["results"]["detectors"][0])
    # Point the result at the contract only (lines 5-112 in a 111-line file)
    result["elements"] = result["elements"][:1]
    f = normalize_result(result, 1, line_count=111)
    assert (f.line_start, f.line_end) == (5, 111)

# Test: results only in dependencies, or broken results, are skipped
def test_bad_results_skipped():
    report = copy.deepcopy(SLITHER_VULNERABLEBANK)
    detectors = report["results"]["detectors"]
    for element in detectors[0]["elements"]:
        element["source_mapping"]["is_dependency"] = True
    detectors[1]["impact"] = "Catastrophic"
    detectors.append({"check": "", "elements": []})
    assert [f.detector for f in normalize_slither(report)] == ["low-level-calls"]
    # Ids stay consecutive even when results are skipped
    assert normalize_slither(report)[0].id == "slither-1"

# Test: a report with no results gives no findings
@pytest.mark.parametrize("report", [{}, {"results": {}}, {"results": {"detectors": []}}])
def test_empty_report(report):
    assert normalize_slither(report) == []


# ---------- Running Slither (fake subprocess) ----------

# Replace subprocess.run with a fake that writes the given report
def fake_slither(monkeypatch, report=None, returncode=255, stderr="", raise_exc=None):
    calls = {}
    def fake_run(command, **kwargs):
        calls["command"] = command
        if raise_exc:
            raise raise_exc
        if report is not None:
            out = Path(command[command.index("--json") + 1])
            out.write_text(report if isinstance(report, str) else json.dumps(report))
        return subprocess.CompletedProcess(command, returncode, stdout="", stderr=stderr)
    monkeypatch.setattr(slither_runner.subprocess, "run", fake_run)
    return calls

# A real file to point Slither at
@pytest.fixture
def sol_file(tmp_path):
    f = tmp_path / "Bank.sol"
    f.write_text("pragma solidity ^0.8.20;\ncontract Bank {}\n")
    return f

# Test: exit code 255 (Slither found issues) is not treated as a failure
def test_nonzero_exit_with_report_ok(monkeypatch, sol_file):
    fake_slither(monkeypatch, SLITHER_VULNERABLEBANK, returncode=255)
    assert run_slither(sol_file)["success"] is True

# Test: the solc path is passed through, from the argument or SOLC_PATH
def test_solc_path_passed(monkeypatch, sol_file):
    calls = fake_slither(monkeypatch, SLITHER_VULNERABLEBANK)
    run_slither(sol_file, solc_path="/opt/solc")
    assert calls["command"][-2:] == ["--solc", "/opt/solc"]
    monkeypatch.setenv("SOLC_PATH", "/env/solc")
    run_slither(sol_file)
    assert calls["command"][-2:] == ["--solc", "/env/solc"]

# Test: no --solc option unless one is given
def test_no_solc_by_default(monkeypatch, sol_file):
    monkeypatch.delenv("SOLC_PATH", raising=False)
    calls = fake_slither(monkeypatch, SLITHER_VULNERABLEBANK)
    run_slither(sol_file)
    assert "--solc" not in calls["command"]

# Test: each way Slither can fail gives a clear SlitherError
@pytest.mark.parametrize("kwargs,message", [
    ({"raise_exc": FileNotFoundError()}, "Slither is not installed"),
    ({"raise_exc": subprocess.TimeoutExpired("slither", 300)}, "longer than"),
    ({"report": None, "stderr": "Invalid solc compilation\nError: solc 0.8.20 not found"}, "solc-select"),
    ({"report": "not json"}, "invalid JSON"),
    ({"report": {"success": False, "error": "compilation failed"}}, "compilation failed"),
])
def test_run_errors(monkeypatch, sol_file, kwargs, message):
    fake_slither(monkeypatch, **kwargs)
    with pytest.raises(SlitherError, match=message):
        run_slither(sol_file)

# Test: a missing contract file is reported before Slither is run
def test_missing_file(tmp_path):
    with pytest.raises(SlitherError, match="File not found"):
        run_slither(tmp_path / "nope.sol")

# Test: analyze_with_slither runs Slither and normalizes the result
def test_analyze_with_slither(monkeypatch, sol_file):
    fake_slither(monkeypatch, SLITHER_VULNERABLEBANK)
    findings = slither_runner.analyze_with_slither(sol_file)
    assert findings[0].detector == "reentrancy-eth"
