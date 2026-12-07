# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Output validation for AI findings.
The prompt tells the LLM not to invent contracts, functions, or line numbers,
but nothing guarantees it. This module checks every finding against the
actual source code: findings that name a contract or function that doesn't
exist are rejected, impossible line numbers are cleared, and duplicates are
dropped. Rejected findings are kept with a reason so they can be reported.
"""

# Lets us use the "str | None" type hint syntax cleanly
from __future__ import annotations
# re finds declarations in the source code
import re
# dataclass builds the small result classes, replace copies a Finding with changes
from dataclasses import dataclass, field, replace
# Findings use the common format
from findings import Finding, Status

# Matches a contract, interface, or library declaration and captures its name
_CONTRACT_RE = re.compile(r"\b(?:contract|interface|library)\s+([A-Za-z_]\w*)")
# Matches a function, constructor, fallback, receive, or modifier declaration
_FUNCTION_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\("
    r"|\b(constructor|fallback|receive)\s*\("
    r"|\bmodifier\s+([A-Za-z_]\w*)\s*[({]"
)
# Matches comments and string literals, which can't contain real declarations
_COMMENT_OR_STRING_RE = re.compile(
    r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
    re.DOTALL,
)


# One function (or modifier) found in the source, with its line span
@dataclass
class FunctionInfo:
    name: str
    start_line: int
    end_line: int


# One contract, interface, or library found in the source
@dataclass
class ContractInfo:
    name: str
    start_line: int
    end_line: int
    functions: list[FunctionInfo] = field(default_factory=list)

    # Look up a function in this contract by name
    def function(self, name: str) -> FunctionInfo | None:
        return next((f for f in self.functions if f.name == name), None)


# Everything validation needs to know about one source file
@dataclass
class SourceInfo:
    line_count: int
    contracts: list[ContractInfo]

    # Look up a contract by name
    def contract(self, name: str) -> ContractInfo | None:
        return next((c for c in self.contracts if c.name == name), None)


# A finding that failed validation, and why
@dataclass
class RejectedFinding:
    finding: Finding
    reason: str

    def to_dict(self) -> dict:
        return {"reason": self.reason, "finding": self.finding.to_dict()}


# The outcome of validating a list of findings
@dataclass
class ValidationResult:
    valid: list[Finding]
    rejected: list[RejectedFinding]
    # Changes made to findings that were kept, e.g. a cleared line number
    warnings: list[str] = field(default_factory=list)


# Replace comments and strings with spaces, keeping newlines so line numbers still match
def _blank_comments_and_strings(source_code: str) -> str:
    def blank(match: re.Match) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in match.group(0))
    return _COMMENT_OR_STRING_RE.sub(blank, source_code)


# Find the index just past the "}" that closes the "{" at open_index
def _matching_brace(code: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    # Unbalanced braces: treat everything to the end of the file as the body
    return len(code)


# Find where a declaration's body ends: after its {...} block, or at a ";"
def _declaration_end(code: str, start: int) -> int:
    brace = code.find("{", start)
    semicolon = code.find(";", start)
    # A declaration with no body (e.g. in an interface) ends at its ";"
    if semicolon != -1 and (brace == -1 or semicolon < brace):
        return semicolon + 1
    if brace == -1:
        return len(code)
    return _matching_brace(code, brace)


# Read the contracts and functions declared in the source, with line spans
def parse_source(source_code: str) -> SourceInfo:
    """Find every contract and function in the source, ignoring comments and strings."""
    code = _blank_comments_and_strings(source_code)

    # Turn a character position into a 1-based line number
    def line_at(index: int) -> int:
        return code.count("\n", 0, index) + 1

    contracts = []
    for match in _CONTRACT_RE.finditer(code):
        end = _declaration_end(code, match.end())
        contract = ContractInfo(match.group(1), line_at(match.start()), line_at(end - 1))
        # Functions are the declarations inside this contract's body
        for fmatch in _FUNCTION_RE.finditer(code, match.end(), end):
            name = fmatch.group(1) or fmatch.group(2) or fmatch.group(3)
            fend = _declaration_end(code, fmatch.end())
            contract.functions.append(
                FunctionInfo(name, line_at(fmatch.start()), line_at(fend - 1))
            )
        contracts.append(contract)
    return SourceInfo(line_count=len(source_code.splitlines()), contracts=contracts)


# Turn labels like "withdraw()" or "VulnerableBank.withdraw" into "withdraw"
def normalize_function_name(name: str) -> str:
    name = name.strip()
    name = name.split("(", 1)[0]
    return name.rsplit(".", 1)[-1].strip()


# Validate one finding; returns (kept finding or None, reason or None, warnings)
def _check_finding(finding: Finding, info: SourceInfo) -> tuple[Finding | None, str | None, list[str]]:
    label = finding.id or finding.vulnerability_type
    warnings = []

    # Analyzers may only create candidates; verification happens later
    if finding.status is not Status.CANDIDATE:
        return None, f"status is {finding.status.value!r}; analyzers may only create candidates", []

    # The contract must exist. With only one contract, a blank name means that one
    contract_name = finding.contract_name
    if not contract_name and len(info.contracts) == 1:
        contract_name = info.contracts[0].name
        warnings.append(f"{label}: contract_name was blank; set to {contract_name!r}")
    contract = info.contract(contract_name)
    if contract is None:
        known = ", ".join(c.name for c in info.contracts) or "none"
        return None, f"contract {finding.contract_name!r} is not in the source (found: {known})", []

    # The function, if one is named, must exist in that contract
    function_name = normalize_function_name(finding.function_name)
    function = None
    if function_name:
        function = contract.function(function_name)
        if function is None:
            return None, f"function {function_name!r} is not in contract {contract.name!r}", []
        if function_name != finding.function_name:
            warnings.append(f"{label}: function_name {finding.function_name!r} shortened to {function_name!r}")

    # Line numbers must be inside the file; impossible ones become 0 (unknown)
    line_start, line_end = finding.line_start, finding.line_end
    if line_end > info.line_count:
        warnings.append(
            f"{label}: line {line_start}-{line_end} is past the end of the file "
            f"({info.line_count} lines); location cleared"
        )
        line_start = line_end = 0
    # A line outside the named function is kept, since an issue can involve
    # nearby code (e.g. a state variable), but it's worth flagging
    if function and line_start and not (function.start_line <= line_start <= function.end_line):
        warnings.append(
            f"{label}: line {line_start} is outside {function.name} "
            f"(lines {function.start_line}-{function.end_line})"
        )

    kept = replace(
        finding,
        contract_name=contract.name,
        function_name=function_name,
        line_start=line_start,
        line_end=line_end,
    )
    return kept, None, warnings


# Main function: check a list of findings against the source they describe
def validate_findings(findings: list[Finding], source_code: str) -> ValidationResult:
    """Check each finding against the source code.
    Rejected: an unknown contract or function, a status other than candidate,
    or a duplicate of an earlier finding. Kept but changed: blank contract
    names in single-contract files, function names like "withdraw()", and line
    numbers past the end of the file (cleared to 0).
    """
    info = parse_source(source_code)
    result = ValidationResult(valid=[], rejected=[])
    # Remember each kept finding by what it says, to spot duplicates
    seen: dict[tuple, str] = {}

    for finding in findings:
        kept, reason, warnings = _check_finding(finding, info)
        if kept is None:
            result.rejected.append(RejectedFinding(finding, reason))
            continue
        # Same category, place, and line as an earlier finding = duplicate
        key = (kept.category, kept.contract_name, kept.function_name, kept.line_start)
        if key in seen:
            result.rejected.append(RejectedFinding(finding, f"duplicate of {seen[key]}"))
            continue
        seen[key] = kept.id or kept.vulnerability_type
        result.valid.append(kept)
        result.warnings.extend(warnings)
    return result
