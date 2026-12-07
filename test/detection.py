# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Detection logic for Contract Sentinel.
Runs the LLM on a contract, validates its output against the real source,
and packages the result as a structured AI findings report.
"""

# Lets us use the "list[str] | None" type hint syntax cleanly
from __future__ import annotations
# json writes the report, datetime stamps it
import json
from datetime import datetime, timezone
# dataclass builds the result class
from dataclasses import dataclass, field
# Path handles file paths on every operating system
from pathlib import Path
# Our own modules
import claude_client
from claude_client import analyze_contract
from file_input import read_solidity_file
from findings import Category, Finding
from validation import RejectedFinding, validate_findings

# Version of the report layout, so saved reports can be read back safely later
REPORT_VERSION = 1


# Everything one AI detection run produced
@dataclass
class DetectionResult:
    contract_path: str
    model: str
    focus: list[Category] | None
    findings: list[Finding]                  # passed validation
    rejected: list[RejectedFinding]          # failed validation, with reasons
    warnings: list[str] = field(default_factory=list)
    generated_at: str = ""

    # The structured AI findings report, as a plain dict ready for JSON
    def to_report(self) -> dict:
        return {
            "report_version": REPORT_VERSION,
            "contract": self.contract_path,
            "analyzer": "llm",
            "model": self.model,
            "focus": [c.value for c in self.focus] if self.focus else None,
            "generated_at": self.generated_at,
            "summary": {
                "findings": len(self.findings),
                "rejected": len(self.rejected),
                "by_severity": _count(f.severity.value for f in self.findings),
                "by_category": _count(f.category.value for f in self.findings),
            },
            "findings": [f.to_dict() for f in self.findings],
            "rejected": [r.to_dict() for r in self.rejected],
            "warnings": self.warnings,
        }

    # The report as a JSON string
    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_report(), indent=indent)


# Count how many times each value appears, e.g. {"high": 2, "low": 1}
def _count(values) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts


# Run AI detection on source code that has already been read
def detect_in_source(
    source_code: str, contract_path: str = "", focus: list[Category] | None = None
) -> DetectionResult:
    """Ask the LLM for candidates, then validate them against the source.
    Raises ClaudeAPIError if the LLM call fails.
    """
    # Step 1: structured candidate findings from the LLM
    candidates = analyze_contract(source_code, focus=focus)
    # Step 2: drop or fix anything that doesn't match the real code
    validation = validate_findings(candidates, source_code)
    return DetectionResult(
        contract_path=contract_path,
        model=claude_client.CLAUDE_MODEL,
        focus=focus,
        findings=validation.valid,
        rejected=validation.rejected,
        warnings=validation.warnings,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


# Main function: read a contract file and run AI detection on it
def detect(file_path: str | Path, focus: list[Category] | None = None) -> DetectionResult:
    """Read and validate a .sol file, then run AI detection on it.
    Raises SolidityFileError for file problems and ClaudeAPIError for API problems.
    """
    source_code = read_solidity_file(file_path)
    return detect_in_source(source_code, contract_path=str(file_path), focus=focus)


# Save a report to a JSON file, creating its folder if needed
def save_report(result: DetectionResult, output_path: str | Path) -> Path:
    path = Path(output_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(result.to_json() + "\n", encoding="utf-8")
    return path
