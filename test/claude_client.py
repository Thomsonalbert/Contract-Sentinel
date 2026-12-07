# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Claude API integration for Contract Sentinel.
Sends Solidity source code to Claude and returns candidate vulnerabilities
in the common findings format (findings.Finding), ready to be compared
against Slither's findings. The prompts themselves live in prompts.py.
"""

# Lets us use the "str | None" type hint syntax cleanly
from __future__ import annotations
# json parses Claude's response, os reads the API key, sys handles CLI args
import json
import os
import sys
# time.sleep is used for the retry backoff
import time
# Official Anthropic SDK
import anthropic
# Our own modules: the common findings format and the detection prompts
from findings import (
    LLM_SEVERITIES, Category, Finding, FindingFormatError, Source, findings_to_json,
)
from prompts import build_system_prompt, build_user_prompt

# Model name lives here so it is easy to change and pin for reproducibility
CLAUDE_MODEL = "claude-sonnet-5-5"
# Environment variable that holds the API key (never hardcode the key)
API_KEY_ENV_VAR = "ANTHROPIC_API_KEY"
# Optional: the workspace to use, needed only for keys not scoped to one workspace
WORKSPACE_ID_ENV_VAR = "ANTHROPIC_WORKSPACE_ID"
# Upper limit on the length of Claude's reply (room for several detailed findings)
MAX_TOKENS = 8192
# How many times to try before giving up on a temporary error
MAX_ATTEMPTS = 3
# Seconds to wait before the first retry (doubles each time)
BASE_BACKOFF_SECONDS = 2.0
# Fields every finding from Claude must contain (Claude's reply format;
# parse_findings converts each one into the common findings.Finding format)
REQUIRED_FIELDS = (
    "vulnerability_type",
    "category",
    "contract_name",
    "function_name",
    "line_number",
    "severity",
    "description",
    "security_property",
    "recommendation",
)

# JSON schema for one finding. The system prompt says the schema controls the
# output, so each field's meaning is spelled out here in its "description".
FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "vulnerability_type": {
            "type": "string",
            "description": 'Short name of the issue, e.g. "reentrancy", "missing access control", "unchecked send".',
        },
        "category": {
            "type": "string",
            "enum": [c.value for c in Category],
            "description": "The vulnerability category, as defined in the Vulnerability Categories section of the instructions.",
        },
        "contract_name": {
            "type": "string",
            "description": "Name of the affected contract, exactly as declared in the source.",
        },
        "function_name": {
            "type": "string",
            "description": 'Name of the affected function, or "" if the issue is not inside one function.',
        },
        "line_number": {
            "type": "integer",
            "description": "Line number from the numbered source where the issue occurs, or 0 if it cannot be determined reliably.",
        },
        "severity": {
            "type": "string",
            "enum": [s.value for s in LLM_SEVERITIES],
            "description": "Potential impact if the candidate is confirmed.",
        },
        "description": {
            "type": "string",
            "description": "Concise technical explanation of the code behavior that could create the security issue.",
        },
        "security_property": {
            "type": "string",
            "description": "The security property or behavior the verification stage should investigate, stated as something to check, not as proven.",
        },
        "recommendation": {
            "type": "string",
            "description": "One sentence on how the issue could be fixed.",
        },
    },
    "required": list(REQUIRED_FIELDS),
    "additionalProperties": False,
}

# Structured outputs need an object at the top level, so the list of
# findings is wrapped as {"findings": [...]} (parse_findings unwraps it)
RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": FINDING_SCHEMA,
            "description": "Candidate vulnerabilities; an empty list if none are found.",
        },
    },
    "required": ["findings"],
    "additionalProperties": False,
}


# Custom error type so the rest of the program only needs one except clause
class ClaudeAPIError(Exception):
    """Raised for any failure when calling Claude or reading its response."""


# Build the Claude client, failing clearly if the key is missing
def _create_client() -> anthropic.Anthropic:
    # Read the key from the environment
    api_key = os.environ.get(API_KEY_ENV_VAR)
    # A missing or blank key is a setup problem, so say so plainly
    if not api_key or not api_key.strip():
        raise ClaudeAPIError(
            f"Missing API key. Set the {API_KEY_ENV_VAR} environment variable."
        )
    # max_retries=0 turns off the SDK's own retries so ours are the only ones
    return anthropic.Anthropic(api_key=api_key, max_retries=0)


# The only function that talks to Claude, kept small so tests can mock it
def _call_claude(system_prompt: str, user_prompt: str) -> str:
    """Send the prompts to Claude and return the raw response text."""
    client = _create_client()
    # No tools are given: the audit should rely only on the code provided
    request = {
        "model": CLAUDE_MODEL,
        "max_tokens": MAX_TOKENS,
        "system": system_prompt,
        "messages": [{"role": "user", "content": user_prompt}],
        # Structured outputs: the reply must match RESPONSE_SCHEMA
        "output_config": {
            "format": {"type": "json_schema", "schema": RESPONSE_SCHEMA},
        },
    }
    # Keys that can use more than one workspace must say which one to use
    workspace_id = (os.environ.get(WORKSPACE_ID_ENV_VAR) or "").strip()
    if workspace_id:
        request["workspace_id"] = workspace_id
    message = client.messages.create(**request)
    # A refusal or a reply cut off by max_tokens can't be trusted as JSON
    if message.stop_reason == "refusal":
        raise ClaudeAPIError("Claude declined to analyze this contract.")
    if message.stop_reason == "max_tokens":
        raise ClaudeAPIError(
            f"Claude's reply was cut off at {MAX_TOKENS} tokens. Raise MAX_TOKENS."
        )
    # The reply is a list of content blocks, so join the text ones
    text = "".join(
        block.text for block in message.content if getattr(block, "type", "") == "text"
    )
    # An empty reply is treated as an error
    if not text.strip():
        raise ClaudeAPIError("Claude returned an empty response.")
    return text


# Get the HTTP status from an SDK error (or None if there isn't one)
def _status_code(exc: Exception) -> int | None:
    value = getattr(exc, "status_code", None)
    return value if isinstance(value, int) else None


# Detect network problems and timeouts, whichever library raised them
def _is_connection_error(exc: Exception) -> bool:
    # Python's own errors, plus the class names the SDK uses
    names = {cls.__name__ for cls in type(exc).__mro__}
    connection_names = {
        "ConnectionError", "TimeoutError", "APIConnectionError",
        "APITimeoutError", "ConnectError", "TimeoutException",
    }
    return bool(names & connection_names)


# Decide whether an error is worth retrying
def _is_retryable(exc: Exception) -> bool:
    status = _status_code(exc)
    # 429 (rate limit) and 5xx (server, including 529 overloaded) are usually temporary
    if status is not None:
        return status == 429 or status >= 500
    # Network problems and timeouts are also usually temporary
    return _is_connection_error(exc)


# Turn an SDK error into a readable ClaudeAPIError message
def _describe_error(exc: Exception) -> str:
    status = _status_code(exc)
    if status is not None:
        # 401/403 almost always means a bad or unauthorized key
        if status in (401, 403):
            return f"Authentication failed (HTTP {status}). Check your API key."
        if status == 429:
            return "Rate limit exceeded (HTTP 429)."
        if status == 529:
            return "Claude is temporarily overloaded (HTTP 529). Try again later."
        if status >= 500:
            return f"Claude server error (HTTP {status})."
        # Any other status is a problem with our request, so show the API's message
        message = getattr(exc, "api_message", None) or str(exc)
        # A key not scoped to a workspace needs ANTHROPIC_WORKSPACE_ID, so say how
        if "workspace" in message.lower() and not os.environ.get(WORKSPACE_ID_ENV_VAR):
            message += (
                f" Set the {WORKSPACE_ID_ENV_VAR} environment variable to your"
                " workspace ID, or use a key created inside a workspace."
            )
        return f"Claude rejected the request (HTTP {status}): {message}"
    if _is_connection_error(exc):
        return f"Network error while contacting Claude: {exc}"
    # Anything else is unexpected, so don't mislabel it as a network problem
    return f"Unexpected error while calling Claude: {type(exc).__name__}: {exc}"


# Call Claude with retries and exponential backoff for temporary errors
def _call_with_retries(system_prompt: str, user_prompt: str) -> str:
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            return _call_claude(system_prompt, user_prompt)
        # Our own errors (missing key, refusal, empty reply) are not retried
        except ClaudeAPIError:
            raise
        except Exception as exc:
            # Give up on permanent errors or when attempts run out
            if not _is_retryable(exc) or attempt == MAX_ATTEMPTS:
                raise ClaudeAPIError(_describe_error(exc)) from exc
            # Wait 2s, then 4s, ... before trying again
            time.sleep(BASE_BACKOFF_SECONDS * 2 ** (attempt - 1))
    # Unreachable, but keeps type checkers happy
    raise ClaudeAPIError("Claude call failed.")


# Convert Claude's text reply into findings in the common format
def parse_findings(response_text: str) -> list[Finding]:
    """Parse the JSON reply and keep only well-formed findings."""
    # Strip ```json fences in case the model added them anyway
    cleaned = response_text.strip().removeprefix("```json").removeprefix("```")
    cleaned = cleaned.removesuffix("```").strip()
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ClaudeAPIError(f"Claude returned invalid JSON: {exc}") from exc
    # The schema wraps the list as {"findings": [...]}, but a bare list is fine too
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        data = data["findings"]
    if not isinstance(data, list):
        raise ClaudeAPIError("Claude response did not contain a list of findings.")

    allowed_severities = {s.value for s in LLM_SEVERITIES}
    findings = []
    for item in data:
        # Skip anything that is not an object with all required fields
        if not isinstance(item, dict) or any(f not in item for f in REQUIRED_FIELDS):
            continue
        # The LLM may not use severities outside its four levels
        if str(item["severity"]).strip().lower() not in allowed_severities:
            continue
        try:
            finding = Finding(
                id=f"llm-{len(findings) + 1}",
                source=Source.LLM,
                detector=CLAUDE_MODEL,
                category=item["category"],
                vulnerability_type=item["vulnerability_type"],
                severity=item["severity"],
                contract_name=item["contract_name"],
                function_name=item["function_name"],
                # Claude gives one line, so the range starts and ends there
                line_start=item["line_number"],
                line_end=item["line_number"],
                description=item["description"],
                security_property=item["security_property"],
                recommendation=item["recommendation"],
            )
        # Anything that doesn't fit the common format is skipped, not fatal
        except FindingFormatError:
            continue
        findings.append(finding)
    return findings


# Main function: Solidity source in, candidate findings out
def analyze_contract(source_code: str, focus: list[Category] | None = None) -> list[Finding]:
    """Ask Claude for candidate vulnerabilities in the given Solidity code.
    Args:
        source_code: Solidity source (from file_input.read_solidity_file).
        focus: optional list of categories to limit the audit to.
    Returns:
        A list of findings in the common format (empty if none were found).
        Every finding has status "candidate".
    Raises:
        ClaudeAPIError: for any API, network, or response-format failure.
    """
    # Build both prompts, then call Claude with retries
    system_prompt = build_system_prompt(focus)
    user_prompt = build_user_prompt(source_code)
    response_text = _call_with_retries(system_prompt, user_prompt)
    return parse_findings(response_text)


# Runs only when executed directly:  python claude_client.py contract.sol
if __name__ == "__main__":
    # Imported here so the module has no hard dependency on file_input
    from file_input import SolidityFileError, read_solidity_file

    if len(sys.argv) != 2:
        sys.exit("Usage: python claude_client.py <path-to-contract.sol>")
    try:
        results = analyze_contract(read_solidity_file(sys.argv[1]))
    except (SolidityFileError, ClaudeAPIError) as err:
        sys.exit(f"Error: {err}")
    print(findings_to_json(results))
