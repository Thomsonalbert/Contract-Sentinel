# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel
"""Main workflow: read a Solidity file, run AI detection, validate the
results, and print (or save) the structured AI findings report.
Slither comparison will be added after this step.
"""

# Lets us use the "list[str] | None" type hint syntax cleanly
from __future__ import annotations
# argparse reads the command-line options, sys handles exit codes
import argparse
import sys
# Our own modules for each step of the pipeline
from file_input import SolidityFileError
from claude_client import ClaudeAPIError
from detection import DetectionResult, detect, save_report
from findings import Category


# Run the pipeline for one contract and return the detection result
def run_audit(file_path: str, focus: list[Category] | None = None) -> DetectionResult:
    return detect(file_path, focus=focus)


# Command-line entry point:  python main.py contract.sol [--focus ...] [--output FILE]
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Find candidate vulnerabilities in a Solidity contract."
    )
    parser.add_argument("contract", help="path to the .sol file")
    parser.add_argument(
        "--focus",
        nargs="+",
        choices=[c.value for c in Category],
        metavar="CATEGORY",
        help="only look for these categories: " + ", ".join(c.value for c in Category),
    )
    parser.add_argument("--output", metavar="FILE", help="also save the report to this JSON file")
    args = parser.parse_args(argv)
    focus = [Category(name) for name in args.focus] if args.focus else None
    try:
        result = run_audit(args.contract, focus=focus)
    # Either module's failure ends up here as a readable message
    except (SolidityFileError, ClaudeAPIError) as err:
        print(f"Error: {err}")
        return 1
    print(result.to_json())
    if args.output:
        path = save_report(result, args.output)
        # stderr keeps this note out of the JSON when output is redirected
        print(f"Report saved to {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
