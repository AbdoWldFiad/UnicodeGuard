
#!/usr/bin/env python3
"""
UnicodeGuard
AI input Unicode security scanner and sanitizer.

Python 3.9+
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
import unicodedata

from collections import Counter
from pathlib import Path


VERSION = "2.0.0"
MAX_FILE_SIZE = 10 * 1024 * 1024

# Directories that must never be traversed.
EXCLUDED_DIRS = {
    ".git", ".svn", ".hg", ".bzr",
    "__pycache__", "node_modules",
    ".venv", "venv",
}

EXCLUDED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".ico", ".pdf", ".zip", ".gz", ".tar",
    ".7z", ".rar", ".exe", ".dll", ".so",
    ".pyc", ".class", ".db", ".sqlite",
    ".mp3", ".mp4", ".wav", ".avi",
    ".docx", ".xlsx", ".pptx",
}

# Unicode bidirectional formatting controls.
CRITICAL_CHARS = {
    "\u202a", "\u202b", "\u202c",
    "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

# Characters frequently associated with invisible injection.
HIGH_CHARS = {
    "\u200b",  # Zero Width Space
    "\u2060",  # Word Joiner
    "\u034f",  # Combining Grapheme Joiner
    "\u061c",  # Arabic Letter Mark
}

# Potentially legitimate formatting characters.
REVIEW_CHARS = {
    "\u200c",  # Zero Width Non-Joiner
    "\u200d",  # Zero Width Joiner
    "\u00ad",  # Soft Hyphen
}

# Unicode variation selectors: legitimate in many scripts and emoji.
VARIATION_SELECTOR_RANGES = (
    (0xFE00, 0xFE0F),
    (0xE0100, 0xE01EF),
)

# Unicode tag characters.
TAG_RANGE = (0xE0020, 0xE007F)

# Hangul filler characters.
HANGUL_FILLERS = {
    "\u115f", "\u1160", "\u3164",
}


# ============================================================
# CLASSIFICATION ENGINE
# ============================================================

def classify_character(char):
    """
    Return severity and reason for a suspicious character.

    None means the character is not flagged.
    """

    code = ord(char)

    if char in CRITICAL_CHARS:
        return "CRITICAL", "Bidirectional formatting control"

    if char in HIGH_CHARS:
        return "HIGH", "Invisible or text-obfuscation character"

    if char in REVIEW_CHARS:
        return "REVIEW", "Potentially legitimate formatting character"

    if char in HANGUL_FILLERS:
        return "REVIEW", "Invisible Hangul filler"

    if any(start <= code <= end
           for start, end in VARIATION_SELECTOR_RANGES):
        return "REVIEW", "Unicode variation selector"

    if TAG_RANGE[0] <= code <= TAG_RANGE[1]:
        return "REVIEW", "Unicode tag character"

    # Other Unicode format characters.
    if unicodedata.category(char) == "Cf":
        return "REVIEW", "Unicode format character"

    # Preserve ordinary whitespace and line structure.
    if char in ("\n", "\r", "\t"):
        return None

    # Flag unusual control characters, but don't automatically
    # remove them unless explicitly configured.
    if unicodedata.category(char) == "Cc":
        return "REVIEW", "Control character"

    return None


# ============================================================
# SCANNER
# ============================================================

def scan_content(content):
    """
    Inspect text and return structured findings.

    Line and column positions are one-based.
    Columns count Unicode code points.
    """

    findings = []

    line = 1
    column = 1

    for char in content:

        classification = classify_character(char)

        if classification:
            severity, reason = classification

            findings.append({
                "character": repr(char),
                "codepoint": f"U+{ord(char):04X}",
                "name": unicodedata.name(
                    char, "UNKNOWN CHARACTER"
                ),
                "severity": severity,
                "reason": reason,
                "line": line,
                "column": column,
            })

        if char == "\n":
            line += 1
            column = 1
        else:
            column += 1

    return findings


# ============================================================
# FILE READING
# ============================================================

def read_text_file(path):
    """
    Read UTF-8 text without losing a leading UTF-8 BOM.

    Returns (content, has_bom), or (None, None).
    """

    try:

        if path.is_symlink():
            return None, None

        info = path.stat()

        if not stat.S_ISREG(info.st_mode):
            return None, None

        if info.st_size > MAX_FILE_SIZE:
            print(f"[SKIP] File exceeds size limit: {path}")
            return None, None

        raw = path.read_bytes()

        # NUL bytes are a useful binary-file indicator.
        if b"\0" in raw:
            print(f"[SKIP] Binary file: {path}")
            return None, None

        has_bom = raw.startswith(b"\xef\xbb\xbf")

        if has_bom:
            raw = raw[3:]

        content = raw.decode("utf-8")

        return content, has_bom

    except (OSError, UnicodeDecodeError) as error:
        print(f"[SKIP] Cannot read {path}: {error}")
        return None, None


# ============================================================
# SANITIZATION
# ============================================================

def sanitize_content(content, remove_review=False):
    """
    Remove CRITICAL and HIGH characters.

    REVIEW characters are preserved unless remove_review=True.

    Returns cleaned content and removal count.
    """

    cleaned = []
    removed = Counter()

    for char in content:

        classification = classify_character(char)

        if classification:
            severity, _ = classification

            should_remove = (
                severity in ("CRITICAL", "HIGH")
                or (
                    severity == "REVIEW"
                    and remove_review
                )
            )

            if should_remove:
                removed[severity] += 1
                continue

        cleaned.append(char)

    return "".join(cleaned), removed


def atomic_write(path, content, has_bom):
    """
    Replace a file atomically.

    Preserve file permissions and UTF-8 BOM.
    """

    temp_path = None

    try:

        original_stat = path.stat()

        fd, temp_path = tempfile.mkstemp(
            prefix=".unicodeguard_",
            dir=path.parent,
        )

        with os.fdopen(fd, "wb") as file:

            if has_bom:
                file.write(b"\xef\xbb\xbf")

            file.write(content.encode("utf-8"))
            file.flush()
            os.fsync(file.fileno())

        os.chmod(
            temp_path,
            stat.S_IMODE(original_stat.st_mode)
        )

        # Check the target has not become a symlink.
        if path.is_symlink():
            raise OSError("Target became a symbolic link")

        os.replace(temp_path, path)
        temp_path = None

    finally:

        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


# ============================================================
# REPORTING
# ============================================================

def print_findings(path, findings):

    if not findings:
        return

    print(f"\n[WARNING] {path}")

    for item in findings:

        print(
            f"  [{item['severity']}] "
            f"Line {item['line']}, "
            f"Column {item['column']}: "
            f"{item['codepoint']} "
            f"{item['name']}"
        )

    print(f"  Findings: {len(findings)}")


def print_summary(stats):

    print("\n" + "=" * 45)
    print("UNICODEGUARD SECURITY REPORT")
    print("=" * 45)

    print(f"Files examined: {stats['files']}")
    print(f"Files skipped:  {stats['skipped']}")
    print(f"Findings:       {stats['findings']}")

    for severity in ("CRITICAL", "HIGH", "REVIEW"):
        print(
            f"{severity:12}: "
            f"{stats[severity.lower()]}"
        )

    print("=" * 45)


# ============================================================
# FILE PROCESSING
# ============================================================

def process_file(path, mode, stats, dry_run=False,
                 remove_review=False, json_results=None):

    if path.is_symlink():
        stats["skipped"] += 1
        return

    if path.suffix.lower() in EXCLUDED_EXTENSIONS:
        stats["skipped"] += 1
        return

    content, has_bom = read_text_file(path)

    if content is None:
        stats["skipped"] += 1
        return

    stats["files"] += 1

    findings = scan_content(content)

    if not findings:
        if mode == "SCAN":
            print(f"[OK] {path}")
        return

    stats["findings"] += len(findings)

    for finding in findings:
        stats[finding["severity"].lower()] += 1

    print_findings(path, findings)

    if json_results is not None:
        json_results.append({
            "file": str(path),
            "findings": findings,
        })

    if mode != "SANITIZE":
        return

    cleaned, removed = sanitize_content(
        content,
        remove_review=remove_review,
    )

    removed_total = sum(removed.values())

    if removed_total == 0:
        print(f"[PRESERVED] Review-only findings: {path}")
        return

    if dry_run:
        print(
            f"[DRY RUN] Would remove {removed_total} "
            f"characters: {path}"
        )
        return

    try:

        atomic_write(path, cleaned, has_bom)

        print(
            f"[SANITIZED] Removed {removed_total} "
            f"characters: {path}"
        )

    except OSError as error:
        print(f"[ERROR] Could not write {path}: {error}")
        stats["skipped"] += 1


# ============================================================
# DIRECTORY PROCESSING
# ============================================================

def scan_directory(directory, mode, stats,
                   dry_run=False, remove_review=False,
                   json_results=None):

    for root, dirs, files in os.walk(
        directory,
        topdown=True,
        followlinks=False,
    ):

        # Exclude protected directories.
        dirs[:] = [
            name for name in dirs
            if name not in EXCLUDED_DIRS
            and not (Path(root) / name).is_symlink()
        ]

        for filename in files:

            path = Path(root) / filename

            process_file(
                path,
                mode,
                stats,
                dry_run,
                remove_review,
                json_results,
            )


# ============================================================
# COMMAND LINE
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "UnicodeGuard - Unicode security scanner "
            "for AI agents and software projects."
        )
    )

    parser.add_argument(
        "path",
        help="File or directory to inspect",
    )

    parser.add_argument(
        "--mode",
        choices=["SCAN", "SANITIZE", "STRICT"],
        default="SCAN",
        help="Security operation mode",
    )

    parser.add_argument(
        "-d", "--directory",
        action="store_true",
        help="Recursively inspect a directory",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview sanitization without modifying files",
    )

    parser.add_argument(
        "--remove-review",
        action="store_true",
        help="Also remove REVIEW characters during sanitization",
    )

    parser.add_argument(
        "--json",
        dest="json_path",
        help="Save findings as a JSON report",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"UnicodeGuard {VERSION}",
    )

    args = parser.parse_args()

    if args.dry_run and args.mode != "SANITIZE":
        parser.error("--dry-run requires SANITIZE mode")

    if args.remove_review and args.mode != "SANITIZE":
        parser.error("--remove-review requires SANITIZE mode")

    target = Path(args.path)

    if target.is_symlink():
        parser.error("Symbolic links are not supported as targets")

    if args.directory:
        if not target.is_dir():
            parser.error("Target is not a directory")
    elif not target.is_file():
        parser.error("Target is not a regular file")

    stats = {
        "files": 0,
        "skipped": 0,
        "findings": 0,
        "critical": 0,
        "high": 0,
        "review": 0,
    }

    json_results = [] if args.json_path else None

    print(f"\nUnicodeGuard v{VERSION}")
    print(f"Mode: {args.mode}")
    print(f"Target: {target}")
    print("-" * 45)

    if args.directory:

        scan_directory(
            target,
            args.mode,
            stats,
            args.dry_run,
            args.remove_review,
            json_results,
        )

    else:

        process_file(
            target,
            args.mode,
            stats,
            args.dry_run,
            args.remove_review,
            json_results,
        )

    print_summary(stats)

    if json_results is not None:

        try:
            report_path = Path(args.json_path)

            report_path.write_text(
                json.dumps(
                    {
                        "version": VERSION,
                        "mode": args.mode,
                        "summary": stats,
                        "results": json_results,
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            print(f"[REPORT] Saved: {report_path}")

        except OSError as error:
            print(f"[ERROR] Cannot save JSON report: {error}")
            return 2

    if args.mode == "STRICT" and stats["findings"]:
        print("[BLOCKED] Unicode security findings detected.")
        return 1

    print("[COMPLETE] Inspection finished.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
