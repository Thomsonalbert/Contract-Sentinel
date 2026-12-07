# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Common findings format for Contract Sentinel.
Every analyzer (Claude now, Slither later) converts its results into Finding
objects, so the comparison step and the report generator only ever deal with
one format.
"""

# Lets us use the "str | None" type hint syntax cleanly
from __future__ import annotations
# json writes findings to JSON, re normalizes category names
import json
import re
# dataclass builds the Finding class, field gives list fields a safe default
from dataclasses import asdict, dataclass, field
# Enum gives each fixed set of values a name, and str makes them JSON-friendly
from enum import Enum


# Custom error type so callers only need one except clause for bad findings
class FindingFormatError(ValueError):
    """Raised when data does not fit the common findings format."""


# Vulnerability categories, taken from the SmartBugs (DASP) taxonomy so our
# results can be scored directly against the SmartBugs labels
class Category(str, Enum):
    REENTRANCY = "reentrancy"
    ACCESS_CONTROL = "access_control"
    ARITHMETIC = "arithmetic"
    UNCHECKED_LOW_LEVEL_CALLS = "unchecked_low_level_calls"
    DENIAL_OF_SERVICE = "denial_of_service"
    BAD_RANDOMNESS = "bad_randomness"
    FRONT_RUNNING = "front_running"
    TIME_MANIPULATION = "time_manipulation"
    SHORT_ADDRESSES = "short_addresses"
    OTHER = "other"


# Severity levels. Claude may only use the first four (see LLM_SEVERITIES);
# "informational" exists so Slither's low-impact results can be represented
class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


# Severities the LLM is allowed to assign (its prompt rules out informational)
LLM_SEVERITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)


# How sure the analyzer is. Slither reports this for every result; the LLM
# leaves it empty ("") because its findings are all unverified candidates
CONFIDENCE_LEVELS = ("", "high", "medium", "low")


# Which analyzer produced a finding
class Source(str, Enum):
    LLM = "llm"
    SLITHER = "slither"


# Where a finding stands. Analyzers only ever create candidates; the
# comparison step is the only place that sets verified or unconfirmed
class Status(str, Enum):
    CANDIDATE = "candidate"
    VERIFIED = "verified"
    UNCONFIRMED = "unconfirmed"


# Common spellings mapped to a category, for free-text labels
# (checked in order, so more specific patterns come first)
_CATEGORY_PATTERNS = [
    (r"re-?entran", Category.REENTRANCY),
    (r"unchecked[- _]?(low[- _]?level|call|send|return)|low[- _]?level|return value", Category.UNCHECKED_LOW_LEVEL_CALLS),
    (r"overflow|underflow|arithmetic|integer|precision|division|divide", Category.ARITHMETIC),
    (r"access[- _]?control|authori[sz]|permission|owner|tx\.?origin|privilege|unprotected|selfdestruct|suicid|delegatecall", Category.ACCESS_CONTROL),
    (r"denial|\bdos\b|gas[- _]?limit|unbounded|griefing", Category.DENIAL_OF_SERVICE),
    (r"random|prng|blockhash", Category.BAD_RANDOMNESS),
    (r"front[- _]?run|transaction[- _]?order|race[- _]?condition|mev|sandwich", Category.FRONT_RUNNING),
    (r"timestamp|time[- _]?manipulation|block\.?time|block\.number", Category.TIME_MANIPULATION),
    (r"short[- _]?address", Category.SHORT_ADDRESSES),
]


# Turn any category label (exact value or free text) into a Category
def normalize_category(label: str) -> Category:
    """Map a label like "Re-entrancy" or "unchecked send" to a Category.
    Anything that matches no known category becomes Category.OTHER.
    """
    text = str(label).strip().lower()
    # An exact value, e.g. "reentrancy" or "access control" / "access-control"
    exact = re.sub(r"[\s-]+", "_", text)
    for category in Category:
        if exact == category.value:
            return category
    # Otherwise look for a known spelling anywhere in the label
    for pattern, category in _CATEGORY_PATTERNS:
        if re.search(pattern, text):
            return category
    return Category.OTHER


# Convert a value to an Enum member, with a readable error if it doesn't fit
def _to_enum(enum_cls, value, field_name: str):
    # Already the right type, so nothing to convert
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(str(value).strip().lower())
    except ValueError:
        allowed = ", ".join(m.value for m in enum_cls)
        raise FindingFormatError(
            f"Invalid {field_name} {value!r}; expected one of: {allowed}."
        ) from None


# Check that a value is a whole number that is 0 or more
def _to_line(value, field_name: str) -> int:
    # bool is a kind of int in Python, so rule it out explicitly
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise FindingFormatError(f"{field_name} must be a whole number >= 0, got {value!r}.")
    return value


# One finding, from any analyzer
@dataclass
class Finding:
    """A single finding in the common format.
    Line numbers are 1-based; 0 means the location is unknown.
    """
    source: Source                 # which analyzer produced it
    detector: str                  # model name, or the Slither detector name
    category: Category             # SmartBugs category, used for matching
    vulnerability_type: str        # the analyzer's own short label
    severity: Severity
    contract_name: str
    function_name: str             # "" if not inside a single function
    line_start: int
    line_end: int
    description: str
    security_property: str = ""    # what the verification step should check
    recommendation: str = ""
    status: Status = Status.CANDIDATE
    confidence: str = ""           # Slither's confidence: high, medium, low ("" = not given)
    id: str = ""                   # e.g. "llm-1", unique within one audit
    evidence: list[str] = field(default_factory=list)  # filled in by verification

    # Runs after the fields are set: convert strings to enums and validate
    def __post_init__(self) -> None:
        self.source = _to_enum(Source, self.source, "source")
        self.severity = _to_enum(Severity, self.severity, "severity")
        self.status = _to_enum(Status, self.status, "status")
        # Categories also accept free-text labels like "Re-entrancy"
        self.category = normalize_category(
            self.category.value if isinstance(self.category, Category) else self.category
        )
        self.line_start = _to_line(self.line_start, "line_start")
        self.line_end = _to_line(self.line_end, "line_end")
        # A known start with an unknown end means a single line
        if self.line_end == 0:
            self.line_end = self.line_start
        if self.line_end < self.line_start:
            raise FindingFormatError(
                f"line_end ({self.line_end}) is before line_start ({self.line_start})."
            )
        # Text fields must be strings; a few of them can't be blank
        for name in ("detector", "vulnerability_type", "contract_name", "function_name",
                     "description", "security_property", "recommendation", "confidence", "id"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise FindingFormatError(f"{name} must be a string, got {type(value).__name__}.")
            setattr(self, name, value.strip())
        for name in ("detector", "vulnerability_type", "description"):
            if not getattr(self, name):
                raise FindingFormatError(f"{name} must not be empty.")
        self.confidence = self.confidence.lower()
        if self.confidence not in CONFIDENCE_LEVELS:
            raise FindingFormatError(
                f"Invalid confidence {self.confidence!r}; expected high, medium, low, or empty."
            )
        if not isinstance(self.evidence, list) or not all(isinstance(e, str) for e in self.evidence):
            raise FindingFormatError("evidence must be a list of strings.")

    # Plain dict with enum values as strings, ready for json.dumps
    def to_dict(self) -> dict:
        data = asdict(self)
        for key in ("source", "category", "severity", "status"):
            data[key] = data[key].value
        return data

    # Build a Finding from a dict (e.g. one loaded from a saved JSON report)
    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        if not isinstance(data, dict):
            raise FindingFormatError("A finding must be a JSON object.")
        names = set(cls.__dataclass_fields__)
        unknown = set(data) - names
        if unknown:
            raise FindingFormatError(f"Unknown field(s): {', '.join(sorted(unknown))}.")
        try:
            return cls(**data)
        except TypeError as exc:
            # Raised when a required field is missing
            raise FindingFormatError(f"Missing field: {exc}") from None


# Write a list of findings as a JSON string
def findings_to_json(findings: list[Finding], indent: int = 2) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=indent)


# Read a list of findings back from a JSON string
def findings_from_json(text: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FindingFormatError(f"Invalid JSON: {exc}") from exc
    if not isinstance(data, list):
        raise FindingFormatError("Expected a JSON list of findings.")
    return [Finding.from_dict(item) for item in data]
