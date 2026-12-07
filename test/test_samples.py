# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Detection tests against the sample contracts.
The offline tests (always run) use the Slither reports and stand-in Claude
replies in sample_fixtures.py. The live tests call the real Claude API and
the real Slither, so they only run when RUN_LIVE_TESTS=1 is set:
    $env:RUN_LIVE_TESTS = "1"; python -m pytest test_samples.py -v
"""

# json builds fake Claude replies, os reads settings, shutil finds Slither
import json
import os
import shutil
import pytest
# Modules under test
import claude_client
import detection
import slither_runner
from sample_fixtures import (
    CLAUDE_REPLY_SAMPLESOL, CLAUDE_REPLY_VULNERABLEBANK, EXPECTED_FINDINGS,
    SLITHER_SAMPLESOL, SLITHER_VULNERABLEBANK, missing_expected, sample_path,
)

# Each sample with its stand-in Claude reply and its Slither report
SAMPLES = [
    ("VulnerableBank.sol", CLAUDE_REPLY_VULNERABLEBANK, SLITHER_VULNERABLEBANK),
    ("samplesol.sol", CLAUDE_REPLY_SAMPLESOL, SLITHER_SAMPLESOL),
]
SAMPLE_IDS = [name for name, _, _ in SAMPLES]

# Live tests need RUN_LIVE_TESTS=1 (they cost money and need network access)
LIVE = os.environ.get("RUN_LIVE_TESTS") == "1"
needs_claude = pytest.mark.skipif(
    not (LIVE and os.environ.get("ANTHROPIC_API_KEY")),
    reason="set RUN_LIVE_TESTS=1 and ANTHROPIC_API_KEY to call the real Claude API",
)
needs_slither = pytest.mark.skipif(
    not (LIVE and shutil.which("slither")),
    reason="set RUN_LIVE_TESTS=1 and install Slither and solc to run the real Slither",
)


# Path to a sample, or skip the test if the file isn't in the project
def require_sample(name):
    path = sample_path(name)
    if path is None:
        pytest.skip(f"{name} not found in samples/ or next to the tests")
    return path


# ---------- AI detection (offline, stand-in replies) ----------

# Test: AI detection finds every expected issue in each sample
@pytest.mark.parametrize("name,reply,_", SAMPLES, ids=SAMPLE_IDS)
def test_ai_detection_finds_expected(monkeypatch, name, reply, _):
    path = require_sample(name)
    monkeypatch.setattr(claude_client, "_call_claude", lambda s, u: json.dumps(reply))
    result = detection.detect(path)
    found = [f.to_dict() for f in result.findings]
    assert missing_expected(found, name) == []

# Test: a finding about a function that doesn't exist is rejected, not reported
def test_ai_hallucination_rejected(monkeypatch):
    path = require_sample("VulnerableBank.sol")
    monkeypatch.setattr(claude_client, "_call_claude",
                        lambda s, u: json.dumps(CLAUDE_REPLY_VULNERABLEBANK))
    result = detection.detect(path)
    assert [f.function_name for f in result.findings] == ["withdraw"]
    assert len(result.rejected) == 1
    assert "emergencyWithdraw" in result.rejected[0].reason

# Test: "deposit()" from the AI is cleaned up to the real function name
def test_ai_function_name_cleaned(monkeypatch):
    path = require_sample("samplesol.sol")
    monkeypatch.setattr(claude_client, "_call_claude",
                        lambda s, u: json.dumps(CLAUDE_REPLY_SAMPLESOL))
    result = detection.detect(path)
    assert result.findings[0].function_name == "deposit"
    assert any("shortened" in w for w in result.warnings)


# ---------- Slither (offline, real recorded reports) ----------

# Test: normalized Slither results contain every expected issue
@pytest.mark.parametrize("name,_,report", SAMPLES, ids=SAMPLE_IDS)
def test_slither_finds_expected(name, _, report):
    found = [f.to_dict() for f in slither_runner.normalize_slither(report)]
    assert missing_expected(found, name) == []

# Test: Slither and the AI point at the same line for the reentrancy
def test_slither_and_ai_agree_on_reentrancy_line(monkeypatch):
    path = require_sample("VulnerableBank.sol")
    monkeypatch.setattr(claude_client, "_call_claude",
                        lambda s, u: json.dumps(CLAUDE_REPLY_VULNERABLEBANK))
    ai = detection.detect(path).findings[0]
    sl = slither_runner.normalize_slither(SLITHER_VULNERABLEBANK)[0]
    assert (ai.category, ai.contract_name, ai.function_name, ai.line_start) == \
           (sl.category, sl.contract_name, sl.function_name, sl.line_start)

# Test: every sample has ground truth, so no sample is silently untested
def test_every_sample_has_expectations():
    assert set(EXPECTED_FINDINGS) == set(SAMPLE_IDS)


# ---------- Live tests (opt-in) ----------

# Test: the real Claude API finds every expected issue in each sample
@needs_claude
@pytest.mark.parametrize("name", SAMPLE_IDS)
def test_live_ai_detection(name):
    path = require_sample(name)
    result = detection.detect(path)
    found = [f.to_dict() for f in result.findings]
    missing = missing_expected(found, name)
    # Show what Claude did report, to help explain a miss
    assert missing == [], f"missed {missing}; Claude reported {found}; rejected {result.rejected}"

# Test: the real Slither finds every expected issue in each sample
@needs_slither
@pytest.mark.parametrize("name", SAMPLE_IDS)
def test_live_slither(name):
    path = require_sample(name)
    found = [f.to_dict() for f in slither_runner.analyze_with_slither(path)]
    assert missing_expected(found, name) == []
