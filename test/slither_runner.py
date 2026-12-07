# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Slither integration for Contract Sentinel.
Runs Slither on a Solidity file and normalizes its JSON results into the
common findings format (findings.Finding), so they can be compared with the
LLM's candidate findings.
"""

# Lets us use the "str | None" type hint syntax cleanly
from __future__ import annotations
# json parses Slither's output, os/tempfile hold it, subprocess runs Slither
import json
import os
import subprocess
import sys
import tempfile
# Path handles file paths on every operating system
from pathlib import Path
# Findings use the common format
from findings import Category, Finding, FindingFormatError, Severity, Source

# Seconds to wait for Slither before giving up (compiling can take a while)
SLITHER_TIMEOUT_SECONDS = 300
# Optional environment variable with the path to a solc binary
SOLC_PATH_ENV_VAR = "SOLC_PATH"

# Slither's impact levels mapped to our severities. Optimization results
# are about gas, not security, so they count as informational
IMPACT_TO_SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFORMATIONAL,
    "optimization": Severity.INFORMATIONAL,
}

# Slither detectors mapped to SmartBugs categories. Any detector not listed
# here is a code-quality or other issue and becomes Category.OTHER.
DETECTOR_CATEGORIES = {
    # Reentrancy
    "reentrancy-eth": Category.REENTRANCY,
    "reentrancy-no-eth": Category.REENTRANCY,
    "reentrancy-balance": Category.REENTRANCY,
    "reentrancy-benign": Category.REENTRANCY,
    "reentrancy-events": Category.REENTRANCY,
    "reentrancy-unlimited-gas": Category.REENTRANCY,
    # Access control
    "arbitrary-send-eth": Category.ACCESS_CONTROL,
    "arbitrary-send-erc20": Category.ACCESS_CONTROL,
    "arbitrary-send-erc20-permit": Category.ACCESS_CONTROL,
    "suicidal": Category.ACCESS_CONTROL,
    "unprotected-upgrade": Category.ACCESS_CONTROL,
    "controlled-delegatecall": Category.ACCESS_CONTROL,
    "delegatecall-loop": Category.ACCESS_CONTROL,
    "protected-vars": Category.ACCESS_CONTROL,
    "tx-origin": Category.ACCESS_CONTROL,
    # Arithmetic
    "divide-before-multiply": Category.ARITHMETIC,
    "incorrect-shift": Category.ARITHMETIC,
    "incorrect-exp": Category.ARITHMETIC,
    # Unchecked low-level calls (low-level-calls itself only notes that one is
    # used, even when its result is checked, so it stays in OTHER)
    "unchecked-lowlevel": Category.UNCHECKED_LOW_LEVEL_CALLS,
    "unchecked-send": Category.UNCHECKED_LOW_LEVEL_CALLS,
    "unchecked-transfer": Category.UNCHECKED_LOW_LEVEL_CALLS,
    "unused-return": Category.UNCHECKED_LOW_LEVEL_CALLS,
    # Denial of service
    "calls-loop": Category.DENIAL_OF_SERVICE,
    "msg-value-loop": Category.DENIAL_OF_SERVICE,
    "costly-loop": Category.DENIAL_OF_SERVICE,
    "return-bomb": Category.DENIAL_OF_SERVICE,
    # Bad randomness
    "weak-prng": Category.BAD_RANDOMNESS,
    "gelato-unprotected-randomness": Category.BAD_RANDOMNESS,
    # Time manipulation
    "timestamp": Category.TIME_MANIPULATION,
}


# Custom error type so the rest of the program only needs one except clause
class SlitherError(Exception):
    """Raised when Slither can't be run or its output can't be read."""


# Run Slither on one file and return its parsed JSON output
def run_slither(file_path: str | Path, solc_path: str | None = None) -> dict:
    """Run Slither and return its JSON report as a dict.
    Args:
        file_path: path to the .sol file.
        solc_path: optional path to a solc binary (defaults to the SOLC_PATH
            environment variable, then to whatever solc Slither finds itself).
    Raises:
        SlitherError: if Slither is missing, times out, or fails to analyze.
    """
    path = Path(file_path).expanduser()
    if not path.is_file():
        raise SlitherError(f"File not found: {path}")
    solc_path = solc_path or os.environ.get(SOLC_PATH_ENV_VAR)

    # Slither writes its JSON report to a file; use a temporary one
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "slither.json"
        command = ["slither", str(path), "--json", str(report_path)]
        if solc_path:
            command += ["--solc", solc_path]
        try:
            completed = subprocess.run(
                command, capture_output=True, text=True, timeout=SLITHER_TIMEOUT_SECONDS
            )
        except FileNotFoundError:
            raise SlitherError(
                "Slither is not installed. Run: pip install slither-analyzer"
            ) from None
        except subprocess.TimeoutExpired:
            raise SlitherError(
                f"Slither took longer than {SLITHER_TIMEOUT_SECONDS} seconds."
            ) from None

        # Slither exits with a non-zero code whenever it finds anything, so
        # the exit code alone doesn't mean failure; the report says if it worked
        if not report_path.exists():
            raise SlitherError(_failure_message(completed))
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise SlitherError(f"Slither wrote invalid JSON: {exc}") from exc

    if not report.get("success"):
        raise SlitherError(f"Slither failed: {report.get('error') or _failure_message(completed)}")
    return report


# Pick the most useful lines of Slither's console output for an error message
def _failure_message(completed: subprocess.CompletedProcess) -> str:
    output = (completed.stderr or "") + (completed.stdout or "")
    lines = [line for line in output.splitlines() if line.strip()]
    # Compiler problems are the usual cause, so point at solc
    hint = ""
    if "solc" in output.lower():
        hint = (" Check that the right solc version is installed"
                " (e.g. solc-select install 0.8.20 && solc-select use 0.8.20).")
    detail = " ".join(lines[-3:]) if lines else f"exit code {completed.returncode}"
    return f"Slither could not analyze the file: {detail}{hint}"


# Find the contract an element belongs to, by walking up its parents
def _contract_of(element: dict) -> str:
    current = element
    # Elements nest: node -> function -> contract
    for _ in range(4):
        if current.get("type") == "contract":
            return current.get("name", "")
        current = current.get("type_specific_fields", {}).get("parent")
        if not isinstance(current, dict):
            return ""
    return ""


# Find the function an element belongs to (or "" if it's not in one)
def _function_of(element: dict) -> str:
    current = element
    for _ in range(4):
        if current.get("type") == "function":
            return current.get("name", "")
        if current.get("type") == "contract":
            return ""
        current = current.get("type_specific_fields", {}).get("parent")
        if not isinstance(current, dict):
            return ""
    return ""


# Lines an element covers, as (first, last), or (0, 0) if unknown
def _lines_of(element: dict) -> tuple[int, int]:
    lines = element.get("source_mapping", {}).get("lines") or []
    return (min(lines), max(lines)) if lines else (0, 0)


# Convert one Slither detector result into a Finding
def normalize_result(result: dict, index: int, line_count: int | None = None) -> Finding:
    """Convert one entry of Slither's results["detectors"] list into a Finding.
    line_count, if given, clamps line numbers to the end of the file (Slither
    sometimes reports a contract as ending one line past the last line).
    """
    check = result.get("check", "")
    elements = [e for e in result.get("elements", [])
                if not e.get("source_mapping", {}).get("is_dependency")]
    if not check or not elements:
        raise FindingFormatError("Slither result has no check name or no elements.")

    # The first function element names the function; otherwise use the first element
    primary = next((e for e in elements if e.get("type") == "function"), elements[0])
    # A "node" element is the exact statement involved, so its lines are the
    # most precise location; otherwise use the primary element's lines
    node = next((e for e in elements if e.get("type") == "node"), None)
    line_start, line_end = _lines_of(node or primary)
    if line_count:
        line_start, line_end = min(line_start, line_count), min(line_end, line_count)

    impact = str(result.get("impact", "")).lower()
    if impact not in IMPACT_TO_SEVERITY:
        raise FindingFormatError(f"Unknown Slither impact {result.get('impact')!r}.")

    return Finding(
        id=f"slither-{index}",
        source=Source.SLITHER,
        detector=check,
        category=DETECTOR_CATEGORIES.get(check, Category.OTHER),
        vulnerability_type=check,
        severity=IMPACT_TO_SEVERITY[impact],
        confidence=str(result.get("confidence", "")).lower(),
        contract_name=_contract_of(primary),
        function_name=_function_of(primary),
        line_start=line_start,
        line_end=line_end,
        description=str(result.get("description", "")).strip(),
    )


# Convert a whole Slither report into Findings
def normalize_slither(report: dict, line_count: int | None = None) -> list[Finding]:
    """Convert Slither's JSON report into findings in the common format.
    Results that can't be converted (e.g. ones only in dependencies) are skipped.
    """
    detectors = (report.get("results") or {}).get("detectors") or []
    findings = []
    for result in detectors:
        try:
            findings.append(normalize_result(result, len(findings) + 1, line_count))
        except FindingFormatError:
            continue
    return findings


# Main function: Solidity file in, normalized Slither findings out
def analyze_with_slither(file_path: str | Path, solc_path: str | None = None) -> list[Finding]:
    """Run Slither on a file and return its findings in the common format."""
    path = Path(file_path).expanduser()
    report = run_slither(path, solc_path)
    # Count lines the same way file_input does, to clamp Slither's line numbers
    line_count = len(path.read_text(encoding="utf-8-sig", errors="replace").splitlines())
    return normalize_slither(report, line_count)


# Runs only when executed directly:  python slither_runner.py contract.sol
if __name__ == "__main__":
    from findings import findings_to_json

    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python slither_runner.py <path-to-contract.sol> [path-to-solc]")
    try:
        results = analyze_with_slither(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else None)
    except SlitherError as err:
        sys.exit(f"Error: {err}")
    print(findings_to_json(results))
