# Contract Sentinel

**Hybrid AI-Assisted Security Auditor for Smart Contracts**
VCU College of Engineering capstone (CS 27-326), Fall 2026 to Spring 2027.

Contract Sentinel finds security problems in Solidity smart contracts by combining an LLM (Anthropic's Claude) with a traditional static analyzer (Slither). The LLM reads a contract and proposes *candidate* vulnerabilities, Slither analyzes the same contract independently, and the results are compared. A candidate backed by Slither evidence is **Verified**; one without support is **Unconfirmed**.

**Team:** Albert Thomson, Justin Khuu, Jonathan Greene, Dylan Burton
**Advisor:** Hong-Sheng Zhou

## Project status

| Component | Status |
|---|---|
| Solidity file input and validation (`file_input.py`) | Done |
| Claude API integration and error handling (`claude_client.py`) | Done |
| Vulnerability-detection prompts (`prompts.py`) | Done |
| Common findings format (`findings.py`) | Done |
| AI detection logic and output validation (`detection.py`, `validation.py`) | Done |
| Structured AI findings report (`main.py --output`) | Done |
| Slither integration and normalization (`slither_runner.py`) | Done |
| Detection tests against the sample contracts (`test_samples.py`) | Done |
| Comparison and verification of findings (Verified / Unconfirmed) | Planned |
| Evidence-based report generator | Planned |
| Evaluation on SmartBugs (Slither-only vs LLM-only vs hybrid) | Planned |

## Project structure

```
contractsentinal-dev/
  file_input.py          Reads and validates a .sol file
  prompts.py             Vulnerability-detection prompts sent to Claude
  findings.py            Common findings format shared by every analyzer
  claude_client.py       Sends the contract to Claude, returns candidate findings
  validation.py          Checks AI findings against the real source code
  detection.py           AI detection pipeline and the structured findings report
  slither_runner.py      Runs Slither and normalizes its results
  main.py                Command-line entry point that runs the pipeline
  sample_fixtures.py     Ground truth and recorded outputs for the sample contracts
  test_file_input.py     Tests for file input and validation
  test_prompts.py        Tests for the prompts
  test_findings.py       Tests for the common findings format
  test_claude_client.py  Tests for the Claude client (no real API calls)
  test_validation.py     Output validation tests
  test_detection.py      Tests for detection, the report, and main.py
  test_slither_runner.py Tests for Slither normalization (no real Slither run)
  test_samples.py        Detection tests against the sample contracts
  samples/               Example contracts used by the tests
    VulnerableBank.sol   Intentionally vulnerable (reentrancy), for testing only
    samplesol.sol
  requirements.txt       Python dependencies
  .gitignore
```

All the `.py` files import each other, so keep them in the same folder.

## Requirements

- Python 3.11 or later
- An Anthropic API key from the [Claude Console](https://console.anthropic.com/)
- Internet access (for the Claude call)
- For Slither: the Solidity compiler version your contract needs. `pip install -r requirements.txt` installs `solc-select`; then run `solc-select install 0.8.20` and `solc-select use 0.8.20` (match the version in the contract's `pragma`)

## Setup

1. Clone the repo and open the folder:
   ```bash
   git clone https://github.com/Thomsonalbert/contractsentinal-dev.git
   cd contractsentinal-dev
   ```
2. (Optional) Create a virtual environment:
   ```bash
   python -m venv venv
   venv\Scripts\activate          # Windows
   source venv/bin/activate       # macOS / Linux
   ```
3. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Set your API key as an environment variable. The key is read from `ANTHROPIC_API_KEY` and is **never** stored in the code.
   ```powershell
   # Windows PowerShell (lasts for this terminal window only)
   $env:ANTHROPIC_API_KEY = "your-key-here"
   ```
   ```bash
   # macOS / Linux
   export ANTHROPIC_API_KEY="your-key-here"
   ```

   If your key isn't tied to a single workspace, the API also needs the ID of the workspace to use (it starts with `wrkspc_`). Set it the same way:
   ```powershell
   $env:ANTHROPIC_WORKSPACE_ID = "wrkspc_..."      # Windows PowerShell
   ```
   ```bash
   export ANTHROPIC_WORKSPACE_ID="wrkspc_..."       # macOS / Linux
   ```

Each team member should use their own key.

## Usage

Run the pipeline on a Solidity file:

```bash
python main.py samples/VulnerableBank.sol
```

To also save the report to a file, add `--output`:

```bash
python main.py samples/VulnerableBank.sol --output reports/VulnerableBank.json
```

To look only for certain categories (see [Categories](#categories)), add `--focus`:

```bash
python main.py samples/VulnerableBank.sol --focus reentrancy access_control
```

You can also run each stage on its own:

```bash
python file_input.py samples/VulnerableBank.sol      # read and validate only
python claude_client.py samples/VulnerableBank.sol   # file -> Claude findings (no validation)
python slither_runner.py samples/VulnerableBank.sol   # file -> normalized Slither findings
```

A run takes roughly 5 to 20 seconds, almost all of it waiting for Claude.

### Structured AI findings report

`main.py` prints a report like this (shortened):

```json
{
  "report_version": 1,
  "contract": "samples/VulnerableBank.sol",
  "analyzer": "llm",
  "model": "claude-sonnet-5-5",
  "focus": null,
  "generated_at": "2026-11-30T15:04:05+00:00",
  "summary": {
    "findings": 1,
    "rejected": 0,
    "by_severity": {"high": 1},
    "by_category": {"reentrancy": 1}
  },
  "findings": [
    {
      "source": "llm",
      "detector": "claude-sonnet-5-5",
      "category": "reentrancy",
      "vulnerability_type": "reentrancy",
      "severity": "high",
      "contract_name": "VulnerableBank",
      "function_name": "withdraw",
      "line_start": 14,
      "line_end": 14,
      "description": "withdraw sends the caller's full balance with a low-level call on line 14 and only sets the balance to zero on line 18, ...",
      "security_property": "The caller's recorded balance should be updated before any external call that transfers Ether, ...",
      "recommendation": "Set the balance to zero before the external call, or protect withdraw with a reentrancy guard.",
      "status": "candidate",
      "confidence": "",
      "id": "llm-1",
      "evidence": []
    }
  ],
  "rejected": [],
  "warnings": []
}
```

- `findings` are the AI's candidates that passed output validation, in the common format.
- `rejected` lists findings that failed validation, each with a `reason` (for example, a function that doesn't exist).
- `warnings` lists small fixes made to kept findings (for example, `withdraw()` shortened to `withdraw`).

An empty `findings` list means Claude found no issues.

### Common findings format

Every analyzer converts its results into the same `Finding` format, defined in `findings.py`. Claude uses it now; the Slither wrapper will use it too, so the comparison step and report generator only deal with one format. Creating a `Finding` validates every field and raises `FindingFormatError` if something doesn't fit.

| Field | Meaning |
|---|---|
| `source` | Which analyzer produced it: `llm` or `slither` |
| `detector` | The model name, or the Slither detector name |
| `category` | One of the [categories](#categories) below, used to match findings across analyzers |
| `vulnerability_type` | The analyzer's own short label, e.g. `reentrancy`, `unchecked send` |
| `severity` | `critical`, `high`, `medium`, `low`, or `informational` (Claude never uses `informational`; it exists for Slither) |
| `contract_name` | Affected contract |
| `function_name` | Affected function (`""` if the issue isn't inside one function) |
| `line_start`, `line_end` | Lines in the source file (`0` means unknown; Claude reports one line, so both are the same) |
| `description` | The code behavior that could create the issue |
| `security_property` | What the verification stage should check (LLM findings) |
| `recommendation` | How to fix it |
| `status` | `candidate` when created; only the comparison step sets `verified` or `unconfirmed` |
| `confidence` | Slither's confidence (`high`, `medium`, `low`); empty for LLM findings |
| `id` | Unique within one audit, e.g. `llm-1` |
| `evidence` | Filled in by the verification step |

`findings_to_json()` and `findings_from_json()` save and load lists of findings, and `normalize_category()` maps free-text labels such as `Re-entrancy` or `unchecked send` to a category.

### Categories

Categories follow the SmartBugs (DASP) taxonomy, so results can be scored directly against the SmartBugs labels.

| Category | Covers |
|---|---|
| `reentrancy` | External calls that can call back in before state is updated |
| `access_control` | Privileged actions reachable by the wrong callers, `tx.origin` checks, unprotected `selfdestruct` or `delegatecall` |
| `arithmetic` | Overflow and underflow (before 0.8.0 or in `unchecked` blocks), unsafe casts, precision loss |
| `unchecked_low_level_calls` | Ignored return values from `call`, `send`, and similar |
| `denial_of_service` | Unbounded loops, payments that one recipient can block |
| `bad_randomness` | Randomness from predictable on-chain values |
| `front_running` | Outcomes that depend on transaction order |
| `time_manipulation` | Logic that depends precisely on `block.timestamp` or `block.number` |
| `short_addresses` | Misread short call data (rarely visible from source) |
| `other` | Real issues that fit nowhere else, such as Ether that can never be withdrawn |

## Prompts

`prompts.py` builds what is sent to Claude:

- **System prompt:** our candidate-generation prompt (`BASE_SYSTEM_PROMPT`, unchanged), followed by a category guide describing what each category covers, so Claude classifies findings into the same categories as the common format. With `--focus`, a section is added that limits the audit to the chosen categories. The focus goes in the system prompt rather than the user message because the base prompt treats user-supplied text as untrusted.
- **User message:** the contract, with every line numbered (`14 | ...`), so the line numbers Claude reports match the real file.

To change what Claude looks for, edit `CATEGORY_DESCRIPTIONS` in `prompts.py`. Adding a category means adding it to `Category` in `findings.py` too; a test checks that the two stay in sync.

## Running the tests

```bash
pytest
```

The normal test run needs no API key, network access, or Slither: Claude replies are faked, and Slither results come from real Slither reports saved in `sample_fixtures.py`. If the sample contracts are missing (from both `samples/` and the project folder), the tests that read them are skipped.

`test_samples.py` also has live tests that call the real Claude API and the real Slither on each sample and check that every issue in `EXPECTED_FINDINGS` is found. They cost API credits, so they only run when you ask:

```powershell
$env:RUN_LIVE_TESTS = "1"
python -m pytest test_samples.py -v
```

Claude's answers can vary between runs, so a live AI test can occasionally miss an issue; the failure message shows what Claude reported instead.

To add a sample contract, put it in `samples/`, add its real issues to `EXPECTED_FINDINGS` in `sample_fixtures.py`, and add a Slither report and Claude reply for it there too.

## How it works

1. **File input** (`file_input.py`): `read_solidity_file(path)` checks the path, then returns the source as a string. It rejects non-`.sol` files, missing files, directories, files over 1 MB, non-UTF-8 files, empty files, and files with no `contract`, `interface`, or `library` declaration. All failures raise `SolidityFileError`.
2. **Claude analysis** (`claude_client.py`): `analyze_contract(source, focus=None)` builds the prompts (`prompts.py`), sends them to Claude with a JSON schema (structured outputs), and converts each finding into the common format (`findings.py`). The system prompt tells Claude to treat everything in the contract, including comments, as untrusted data, so instructions hidden in a contract can't change its behavior. Malformed findings are skipped instead of crashing. All failures raise `ClaudeAPIError`.
3. **Output validation** (`validation.py`): `validate_findings(findings, source)` checks each AI finding against the actual code. It rejects findings that name a contract or function that doesn't exist, findings not marked `candidate`, and duplicates. It keeps but fixes blank contract names (in single-contract files), function names like `withdraw()`, and line numbers past the end of the file (cleared to `0`).
4. **Detection** (`detection.py`): `detect(path, focus)` runs steps 1 to 3 and returns a `DetectionResult`, which turns into the structured report shown above.
5. **Main workflow** (`main.py`): runs detection, prints the report, and saves it with `--output`.
6. **Slither** (`slither_runner.py`): `analyze_with_slither(path)` runs Slither and normalizes every result into the common format. Each Slither detector is mapped to a category (`DETECTOR_CATEGORIES`; unmapped detectors become `other`), impact becomes severity (`Optimization` counts as `informational`), and the exact statement Slither points at gives the line numbers. Slither exits with a non-zero code whenever it finds something, so the wrapper checks Slither's report instead of its exit code. Set `SOLC_PATH` to use a specific `solc` binary.

### Error handling

Temporary errors (rate limit 429, server errors 5xx including 529 overloaded, timeouts, network problems) are retried up to 3 times, waiting 2 seconds then 4 seconds. The SDK's own built-in retries are turned off so the two don't stack. Permanent errors are not retried and give a clear message.

| Situation | Message |
|---|---|
| `ANTHROPIC_API_KEY` not set | `Missing API key. Set the ANTHROPIC_API_KEY environment variable.` |
| Bad or unauthorized key (401/403) | `Authentication failed...` |
| Rate limit (429) | `Rate limit exceeded...` |
| API overloaded (529) | `Claude is temporarily overloaded...` |
| Server error (5xx) | `Claude server error...` |
| Invalid request (400) | `Claude rejected the request...` plus the API's message |
| Claude refuses | `Claude declined to analyze this contract.` |
| Reply cut off | `Claude's reply was cut off...` |
| Empty reply | `Claude returned an empty response.` |
| Reply is not valid JSON | `Claude returned invalid JSON...` |

### Configuration

Settings are constants at the top of `claude_client.py`:

| Constant | Default | Purpose |
|---|---|---|
| `CLAUDE_MODEL` | `claude-sonnet-5-5` | Model name (pin it for reproducible results) |
| `MAX_TOKENS` | `8192` | Longest reply allowed |
| `MAX_ATTEMPTS` | `3` | Tries before giving up on a temporary error |
| `BASE_BACKOFF_SECONDS` | `2.0` | First retry wait (doubles each time) |

## Troubleshooting

- **`ModuleNotFoundError: No module named 'file_input'`**: Python can't find the file. Make sure `file_input.py`, `claude_client.py`, and `main.py` are in the same folder and named exactly that (downloads sometimes become `file_input (1).py`). Run the command from inside that folder.
- **`Missing API key`**: set `ANTHROPIC_API_KEY` in the same terminal window you run the command from.
- **`Authentication failed`**: the key is wrong or was deleted. Create a new one in the Claude Console.
- **`This API key is not scoped to a workspace`**: set `ANTHROPIC_WORKSPACE_ID` to your workspace ID (see Setup step 4), or create a new key inside a workspace in the Claude Console.
- **Claude rejected the request (400)**: copy the full message. It usually names the setting to change.

## Security

- Never commit an API key. Keep keys in the environment variable only, and never put them in code, a `.env` file that gets committed, or chat messages.
- If a key is ever exposed, delete it in the Claude Console and create a new one.
- `samples/VulnerableBank.sol` is intentionally vulnerable. Use it for testing only and never deploy it.

## Scope

Contract Sentinel does security analysis only. It does not execute transactions, exploit deployed contracts, or apply automatic patches. It targets Solidity contracts for the Ethereum Virtual Machine, and it uses existing LLMs through their API without training a custom model. It cannot guarantee that every vulnerability is found or that all false positives are removed.

## Roadmap

1. Comparison module that marks LLM findings as Verified or Unconfirmed
2. Evidence-based report generator
3. Evaluation on the SmartBugs benchmark (Slither-only, LLM-only, hybrid)
