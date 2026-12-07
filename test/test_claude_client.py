# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel

# json builds fake Claude replies, pytest runs the tests
import json
import pytest
# The SDK's real error classes let us simulate real API failures
import anthropic
# The SDK's HTTP library, needed to build fake HTTP responses for those errors
import httpx2
# Module under test, plus the main workflow
import claude_client
import prompts
from claude_client import ClaudeAPIError, analyze_contract, parse_findings
from findings import Category, Finding, Severity, Source, Status

# One well-formed finding, like Claude should return
GOOD = {
    "vulnerability_type": "reentrancy",
    "category": "reentrancy",
    "contract_name": "VulnerableBank",
    "function_name": "withdraw",
    "line_number": 14,
    "severity": "High",
    "description": "Sends ETH before updating balance.",
    "security_property": "The balance should be updated before the external call.",
    "recommendation": "Update state before the external call.",
}
CODE = "pragma solidity ^0.8.0;\ncontract A {}\n"
# A fake request, needed to build fake SDK errors
REQUEST = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")


# Build a real SDK status error (e.g. RateLimitError) with the given HTTP status
def api_error(cls, status, message="x"):
    body = {"type": "error", "error": {"type": "error", "message": message}}
    response = httpx2.Response(status, request=REQUEST, json=body)
    return cls(message, response=response, body=body)


# Make retries instant so tests don't actually wait
@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(claude_client.time, "sleep", lambda s: None)


# Replace the real API call with a fake that returns the given text
def fake_claude(monkeypatch, text):
    monkeypatch.setattr(claude_client, "_call_claude", lambda system, user: text)


# ---------- Test API responses ----------

# Test: a good response becomes findings in the common format
def test_valid_response(monkeypatch):
    fake_claude(monkeypatch, json.dumps({"findings": [GOOD]}))
    findings = analyze_contract(CODE)
    assert len(findings) == 1
    f = findings[0]
    assert isinstance(f, Finding)
    assert f.severity is Severity.HIGH and f.category is Category.REENTRANCY
    assert f.source is Source.LLM and f.detector == claude_client.CLAUDE_MODEL
    assert f.status is Status.CANDIDATE and f.id == "llm-1"
    assert (f.line_start, f.line_end) == (14, 14)
    assert f.security_property.startswith("The balance")

# Test: each finding gets its own id
def test_ids_are_numbered():
    result = parse_findings(json.dumps({"findings": [GOOD, GOOD]}))
    assert [f.id for f in result] == ["llm-1", "llm-2"]

# Test: a finding that breaks the common format (negative line) is skipped
def test_invalid_common_format_skipped():
    bad_line = {**GOOD, "line_number": -3}
    assert parse_findings(json.dumps({"findings": [bad_line, GOOD]}))[0].id == "llm-1"
    assert len(parse_findings(json.dumps({"findings": [bad_line, GOOD]}))) == 1

# Test: an empty list means "no issues found"
def test_no_findings(monkeypatch):
    fake_claude(monkeypatch, '{"findings": []}')
    assert analyze_contract(CODE) == []

# Test: a bare list (without the wrapper object) is accepted too
def test_bare_list():
    assert len(parse_findings(json.dumps([GOOD]))) == 1

# Test: JSON wrapped in ```json fences still parses
def test_markdown_fences_stripped():
    assert len(parse_findings("```json\n" + json.dumps({"findings": [GOOD]}) + "\n```")) == 1

# Test: malformed items are skipped instead of crashing
def test_malformed_items_skipped():
    bad_severity = {**GOOD, "severity": "catastrophic"}
    missing_field = {k: v for k, v in GOOD.items() if k != "description"}
    result = parse_findings(json.dumps({"findings": [GOOD, bad_severity, missing_field, "junk"]}))
    assert len(result) == 1

# Test: "critical" is accepted, and "informational" is no longer a severity
def test_severity_levels():
    critical = {**GOOD, "severity": "Critical"}
    informational = {**GOOD, "severity": "informational"}
    result = parse_findings(json.dumps({"findings": [critical, informational]}))
    assert [f.severity for f in result] == [Severity.CRITICAL]

# Record the prompts analyze_contract sends, and reply with no findings
def capture_prompts(monkeypatch):
    seen = {}
    def fake(system, user):
        seen["system"], seen["user"] = system, user
        return "[]"
    monkeypatch.setattr(claude_client, "_call_claude", fake)
    return seen

# Test: the numbered contract goes in the user message
def test_prompt_contains_source(monkeypatch):
    seen = capture_prompts(monkeypatch)
    analyze_contract(CODE)
    assert "2 | contract A {}" in seen["user"]

# Test: the system prompt is the base prompt plus the category guide
def test_system_prompt_used(monkeypatch):
    seen = capture_prompts(monkeypatch)
    analyze_contract(CODE)
    assert seen["system"] == prompts.build_system_prompt()

# Test: a focus list is passed into the system prompt
def test_focus_passed_to_prompt(monkeypatch):
    seen = capture_prompts(monkeypatch)
    analyze_contract(CODE, focus=[Category.REENTRANCY])
    assert "# Focus for This Audit" in seen["system"]
    assert "`reentrancy`" in seen["system"].split("# Focus for This Audit")[1]


# ---------- The real call, with a fake client ----------

# Fake pieces of an SDK reply
class TextBlock:
    type = "text"
    def __init__(self, text):
        self.text = text

class Reply:
    def __init__(self, text, stop_reason="end_turn"):
        self.content = [TextBlock(text)] if text is not None else []
        self.stop_reason = stop_reason


# Swap in a fake client that records its arguments and returns the given reply
def fake_client(monkeypatch, reply):
    seen = {}
    class FakeMessages:
        def create(self, **kwargs):
            seen.update(kwargs)
            return reply
    class FakeClient:
        messages = FakeMessages()
    monkeypatch.setattr(claude_client, "_create_client", lambda: FakeClient())
    return seen

# Test: the call sends the model, system prompt, and JSON schema
def test_call_sends_schema(monkeypatch):
    seen = fake_client(monkeypatch, Reply('{"findings": []}'))
    assert claude_client._call_claude("sys", "hi") == '{"findings": []}'
    assert seen["model"] == claude_client.CLAUDE_MODEL
    assert seen["system"] == "sys"
    assert seen["messages"] == [{"role": "user", "content": "hi"}]
    fmt = seen["output_config"]["format"]
    assert fmt["type"] == "json_schema" and fmt["schema"] == claude_client.RESPONSE_SCHEMA

# Test: the schema's category list matches the common findings format
def test_schema_categories_match():
    props = claude_client.FINDING_SCHEMA["properties"]
    assert props["category"]["enum"] == [c.value for c in Category]
    assert "informational" not in props["severity"]["enum"]

# Test: no workspace ID is sent unless ANTHROPIC_WORKSPACE_ID is set
def test_no_workspace_by_default(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_WORKSPACE_ID", raising=False)
    seen = fake_client(monkeypatch, Reply('{"findings": []}'))
    claude_client._call_claude("sys", "hi")
    assert "workspace_id" not in seen

# Test: ANTHROPIC_WORKSPACE_ID is passed through to the request
def test_workspace_id_sent(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_WORKSPACE_ID", " wrkspc_123 ")
    seen = fake_client(monkeypatch, Reply('{"findings": []}'))
    claude_client._call_claude("sys", "hi")
    assert seen["workspace_id"] == "wrkspc_123"

# Test: the "needs a workspace" error explains how to fix it
def test_workspace_error_hint(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_WORKSPACE_ID", raising=False)
    err = api_error(anthropic.BadRequestError, 400, message="This API key is not scoped to a workspace.")
    flaky(monkeypatch, [err])
    with pytest.raises(ClaudeAPIError, match="ANTHROPIC_WORKSPACE_ID"):
        analyze_contract(CODE)

# Test: a refusal gives a clear error and is not retried
def test_refusal(monkeypatch):
    fake_client(monkeypatch, Reply("", stop_reason="refusal"))
    with pytest.raises(ClaudeAPIError, match="declined"):
        analyze_contract(CODE)

# Test: a reply cut off by max_tokens gives a clear error
def test_max_tokens(monkeypatch):
    fake_client(monkeypatch, Reply('{"findings": [', stop_reason="max_tokens"))
    with pytest.raises(ClaudeAPIError, match="cut off"):
        analyze_contract(CODE)

# Test: an empty reply gives a clear error
def test_empty_reply(monkeypatch):
    fake_client(monkeypatch, Reply(None))
    with pytest.raises(ClaudeAPIError, match="empty"):
        analyze_contract(CODE)

# Test: the SDK's own retries are turned off so ours are the only ones
def test_sdk_retries_disabled(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    assert claude_client._create_client().max_retries == 0


# ---------- API error handling ----------

# Test: invalid JSON gives a clear error
def test_invalid_json(monkeypatch):
    fake_claude(monkeypatch, "not json at all")
    with pytest.raises(ClaudeAPIError, match="invalid JSON"):
        analyze_contract(CODE)

# Test: JSON that isn't a list of findings gives a clear error
def test_not_a_list():
    with pytest.raises(ClaudeAPIError, match="list of findings"):
        parse_findings('"hello"')

# Test: a missing API key gives a clear setup message
def test_missing_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ClaudeAPIError, match="Missing API key"):
        analyze_contract(CODE)

# Make a fake _call_claude that raises the given errors, then succeeds
def flaky(monkeypatch, errors):
    calls = {"n": 0}
    def fake(system, user):
        calls["n"] += 1
        if calls["n"] <= len(errors):
            raise errors[calls["n"] - 1]
        return "[]"
    monkeypatch.setattr(claude_client, "_call_claude", fake)
    return calls

# Test: a rate-limit error is retried and then succeeds
def test_retries_rate_limit(monkeypatch):
    calls = flaky(monkeypatch, [api_error(anthropic.RateLimitError, 429)])
    assert analyze_contract(CODE) == [] and calls["n"] == 2

# Test: a server error is retried and then succeeds
def test_retries_server_error(monkeypatch):
    calls = flaky(monkeypatch, [api_error(anthropic.InternalServerError, 500)])
    assert analyze_contract(CODE) == [] and calls["n"] == 2

# Test: an "overloaded" error (529) is retried and then succeeds
def test_retries_overloaded(monkeypatch):
    calls = flaky(monkeypatch, [api_error(anthropic.OverloadedError, 529)])
    assert analyze_contract(CODE) == [] and calls["n"] == 2

# Test: a connection error is retried and then succeeds
def test_retries_connection_error(monkeypatch):
    calls = flaky(monkeypatch, [anthropic.APIConnectionError(request=REQUEST)])
    assert analyze_contract(CODE) == [] and calls["n"] == 2

# Test: a timeout is retried and then succeeds
def test_retries_timeout(monkeypatch):
    calls = flaky(monkeypatch, [anthropic.APITimeoutError(request=REQUEST)])
    assert analyze_contract(CODE) == [] and calls["n"] == 2

# Test: after 3 failed attempts we give up with a clear error
def test_gives_up_after_max_attempts(monkeypatch):
    err = api_error(anthropic.InternalServerError, 500)
    calls = flaky(monkeypatch, [err, err, err, err])
    with pytest.raises(ClaudeAPIError, match="server error"):
        analyze_contract(CODE)
    assert calls["n"] == 3

# Test: a persistent connection error is reported as a network error
def test_connection_error_message(monkeypatch):
    err = anthropic.APIConnectionError(request=REQUEST)
    flaky(monkeypatch, [err, err, err])
    with pytest.raises(ClaudeAPIError, match="Network error"):
        analyze_contract(CODE)

# Test: bad-key errors are NOT retried
@pytest.mark.parametrize("cls,status", [
    (anthropic.AuthenticationError, 401),
    (anthropic.PermissionDeniedError, 403),
])
def test_auth_error_not_retried(monkeypatch, cls, status):
    err = api_error(cls, status)
    calls = flaky(monkeypatch, [err, err])
    with pytest.raises(ClaudeAPIError, match="Authentication failed"):
        analyze_contract(CODE)
    assert calls["n"] == 1

# Test: an invalid request (400) is NOT retried, and shows the API's message
def test_bad_request_not_retried(monkeypatch):
    err = api_error(anthropic.BadRequestError, 400, message="field not allowed")
    calls = flaky(monkeypatch, [err, err])
    with pytest.raises(ClaudeAPIError, match="rejected the request.*field not allowed"):
        analyze_contract(CODE)
    assert calls["n"] == 1

# Test: an unknown error type is labeled "unexpected", not "network"
def test_unknown_error_labeled_unexpected(monkeypatch):
    flaky(monkeypatch, [ValueError("weird")])
    with pytest.raises(ClaudeAPIError, match="Unexpected error"):
        analyze_contract(CODE)
