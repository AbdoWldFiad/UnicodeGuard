# UnicodeGuard

**A Unicode security scanner and sanitizer for AI agents, source code, and developer workspaces.**

UnicodeGuard detects suspicious Unicode characters that can be used to conceal text, manipulate text presentation, or obscure instructions processed by AI systems.

UnicodeGuard is the enhanced successor to my original [Unicode cleaning script.](https://github.com/AbdoWldFiad/Unicode_Cleaner/), it expands that approach into a more comprehensive security tool with configurable character classification, multiple operating modes, detailed reporting, and safer file handling.

Its goal is to help developers identify suspicious Unicode content before it reaches applications, automated workflows, or AI agents.

## Features

- **Unicode Detection:** Detect invisible and suspicious Unicode characters.
- **Bidirectional Text Detection:** Identify characters that can manipulate the visual ordering of text.
- **Severity Classification:** Categorize findings into CRITICAL, HIGH, REVIEW, and NORMAL.
- **Precise Locations:** Display the exact line and column of suspicious characters.
- **Multiple Operating Modes:** SCAN, SANITIZE, and STRICT.
- **Recursive Scanning:** Inspect individual files or entire directories.
- **Git Protection:** Avoid traversing `.git` and other version-control metadata.
- **Binary Protection:** Skip binary files and unsupported encodings.
- **International Text Support:** Preserve legitimate non-ASCII text.
- **BOM Preservation:** Preserve existing UTF-8 byte-order marks.
- **Newline Preservation:** Retain original line endings, including LF, CRLF, and CR.
- **Atomic File Replacement:** Use temporary files before replacing modified files.
- **Permission Preservation:** Preserve original file permission bits.
- **Dry Run:** Preview sanitization without modifying files.
- **JSON Reporting:** Export findings for automation and security monitoring.
- **AI-Agent Integration:** Use UnicodeGuard as a validation step in automated pipelines.
- **No External Dependencies:** Built using Python's standard library.

## Security Classification

UnicodeGuard uses four classification levels to distinguish suspicious Unicode characters from legitimate text.

|Level|Description|Examples|
|---|---|---|
|CRITICAL|Potentially deceptive text-direction controls|Bidi overrides and embeddings|
|HIGH|Invisible characters frequently associated with obfuscation|Zero Width Space, Word Joiner|
|REVIEW|Characters that may be legitimate or suspicious|Zero Width Joiner, Soft Hyphen|
|NORMAL|Ordinary Unicode content|Arabic, Chinese, Japanese, emoji|

### Important

UnicodeGuard does not consider all non-ASCII characters dangerous.

Legitimate international text is preserved.

Some invisible characters have valid linguistic or rendering purposes. For that reason, REVIEW characters are not automatically removed by default.

Classification is based on configured detection rules, not a guarantee that a particular character is malicious.

## Installation

### Requirements

- Python 3.9 or newer.
- No external Python dependencies.

### Clone the Repository


```bash
git clone https://github.com/AbdoWldFiad/UnicodeGuard.git

cd UnicodeGuard
```

### Run UnicodeGuard


```bash
python unicode_guard.py ./project
```

SCAN is the default operating mode.

## Usage

UnicodeGuard provides three operating modes.

### 1. SCAN Mode

<badge color="info">Read-only</badge>

The default mode.

Detects suspicious Unicode characters without modifying files.


```bash
python unicode_guard.py ./project
```

Scan an entire directory:


```bash
python unicode_guard.py ./project -d --mode SCAN
```

SCAN reports:

- File paths.
- Unicode code points.
- Character names.
- Severity classifications.
- Line and column locations.
- Total suspicious characters.

### 2. SANITIZE Mode

<badge color="success">File modification</badge>

Removes configured CRITICAL and HIGH severity characters.

REVIEW characters are preserved by default.


```bash
python unicode_guard.py ./project -d --mode SANITIZE
```

#### Dry Run

Preview changes without modifying files:



```bash
python unicode_guard.py ./project -d --mode SANITIZE --dry-run
```

#### Remove REVIEW Characters

To also remove REVIEW characters:



```bash
python unicode_guard.py ./project -d --mode SANITIZE --remove-review
```

Use this option carefully. Some characters in this category are necessary for legitimate text and rendering.

Always keep backups before bulk sanitization.

### 3. STRICT Mode

<badge color="warning">Validation</badge>

Checks for configured suspicious Unicode characters and returns a non-zero exit code when findings are detected.


```bash
python unicode_guard.py ./project -d --mode STRICT
```

STRICT mode does not modify files.

#### Exit Codes

|Exit code|Meaning|
|---|---|
|0|No configured suspicious characters detected|
|1|Suspicious Unicode detected|
|2|Invalid input or reporting error|

STRICT mode can be used as a validation gate in automated development and AI-agent workflows.

## JSON Reporting

UnicodeGuard can export scan findings to a JSON report for further analysis or automated processing.


``` bash
python unicode_guard.py ./project -d --mode SCAN --json report.json
```

### Example JSON Output


``` json
{
  "file": "example.py",
  "findings": [
    {
      "character": "'\\u202e'",
      "codepoint": "U+202E",
      "name": "RIGHT-TO-LEFT OVERRIDE",
      "severity": "CRITICAL",
      "reason": "Bidirectional formatting control",
      "line": 12,
      "column": 8
    }
  ]
}
```

JSON reporting makes it easier to integrate UnicodeGuard with other security tools, dashboards, and automated pipelines.

## Protected Directories

UnicodeGuard avoids traversing important directories to prevent accidental modification of project metadata and dependencies.

Protected directories include:

- `.git`
- `.svn`
- `.hg`
- `.bzr`
- `node_modules`
- `__pycache__`
- `.venv`
- `venv`

It also skips symbolic links and common binary file extensions.

Only supported regular UTF-8 text files are processed.

The default maximum file size is 10 MB.

## File Safety

File integrity is an important part of UnicodeGuard.

When sanitizing a file, the tool:

1. Reads the original file.
2. Detects configured suspicious Unicode characters.
3. Creates a temporary file in the same directory.
4. Preserves the original UTF-8 BOM when present.
5. Preserves original newline characters.
6. Writes the sanitized content.
7. Preserves the original file permission bits.
8. Replaces the original file only after successful writing.

Files that cannot be safely processed are skipped rather than deliberately converted into another encoding.

## AI-Agent Integration

UnicodeGuard can be used as a validation step before an AI agent processes files from untrusted sources.

This is particularly useful when agents automatically read repositories, documents, or external content.

### Example Python Integration



```python
import subprocess
import sys


def validate_workspace(path):

    result = subprocess.run(
        [
            sys.executable,
            "unicode_guard.py",
            path,
            "-d",
            "--mode",
            "STRICT"
        ],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            "UnicodeGuard rejected the workspace."
        )

    return True


validate_workspace("./agent_workspace")

print("Workspace validation passed.")
```

### Potential Integration Areas

- AI coding agents.
- Retrieval-Augmented Generation (RAG) pipelines.
- Document ingestion systems.
- Automated code review.
- CI/CD security pipelines.
- Repository inspection tools.
- Automated text-processing systems.

UnicodeGuard can provide an additional validation layer before untrusted content reaches an AI model.

It should not replace input validation, sandboxing, or agent permission restrictions.

## Security Recommendations

For safer usage:

1. Run SCAN before processing untrusted files.
2. Use STRICT as a validation gate where appropriate.
3. Review findings before sanitizing.
4. Keep backups before bulk modifications.
5. Avoid automatically deleting REVIEW characters.
6. Never treat a successful scan as proof that content is trustworthy.
7. Restrict AI-agent access to sensitive files and system resources.
8. Combine Unicode inspection with other prompt-injection defenses.

## Limitations

UnicodeGuard is a targeted Unicode security scanner, not a complete prompt-injection defense system.

It does not guarantee detection of:

- Every Unicode Default Ignorable character.
- All Unicode homoglyph and confusable-character attacks.
- Malicious instructions written in ordinary visible text.
- Semantic prompt injection.
- Malicious content hidden inside images or binary documents.
- Encoded or transformed instructions.
- Every possible method of manipulating AI input.

A clean scan does not guarantee that a document or repository is safe for an AI model.

For high-security applications, combine UnicodeGuard with input validation, trusted-source policies, sandboxing, and strict agent permission controls.

## Contributing

Contributions, suggestions, and security-related feedback are welcome.

Areas where contributions would be particularly useful:

- Additional Unicode detection rules.
- Unicode confusable-character detection.
- Improved severity classification.
- False-positive reduction.
- Additional automated tests.
- Performance improvements.
- AI-agent integration examples.
- Documentation improvements.

Please submit issues or pull requests with clear descriptions of proposed changes.

## Disclaimer

UnicodeGuard is provided as a defensive security tool.

It is intended to help developers identify suspicious Unicode content before processing it with software or AI systems.

It is provided without guarantees that all malicious content will be detected.

Use UnicodeGuard as one component of a broader security strategy, not as a standalone guarantee of safety.

## Acknowledgment

This project was developed as a learning exercise in Rust systems programming.  
AI assistance (ChatGPT) was used to explore architectural improvements, optimization strategies, and design refinements. All implementation decisions and final structure were reviewed and integrated manually.
