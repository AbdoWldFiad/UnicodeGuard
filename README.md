
# UnicodeGuard

**An enhanced Unicode security scanner and sanitizer for AI agents, source code, and developer workspaces.**

UnicodeGuard is the enhanced successor to my original [Unicode cleaning script.](https://github.com/AbdoWldFiad/Unicode_Cleaner/)

The original project was created to detect and remove invisible Unicode characters that could potentially be abused to conceal text or manipulate how content is interpreted by AI systems.

During development, I identified several limitations in the original implementation, including unnecessary file modifications, insufficient protection for important directories, and the lack of a proper detection and classification system.

UnicodeGuard was developed to address these limitations and provide a more structured approach to Unicode security.

## What's New?

UnicodeGuard builds upon the original cleaner with several improvements:

- **Unicode classification:** Suspicious characters are categorized according to their potential security implications.
- **Severity levels:** Findings are classified as CRITICAL, HIGH, and REVIEW.
- **SCAN mode:** Inspect files without modifying them.
- **SANITIZE mode:** Remove selected suspicious Unicode characters while preserving legitimate content.
- **STRICT mode:** Validate files and return a non-zero exit code when configured suspicious characters are detected.
- **Git protection:** Avoid modifying version-control metadata and other protected directories.
- **Binary protection:** Skip binary files and unsupported encodings.
- **File integrity:** Use atomic file replacement and preserve file permissions.
- **Detailed reporting:** Display Unicode code points, character names, severity, and file locations.
- **JSON reports:** Export findings for automation and security monitoring.
- **AI-agent integration:** Use UnicodeGuard as a validation step before processing untrusted files.

## Relationship With the Original Project

UnicodeGuard is an enhanced successor to my original Unicode cleaning script.

The original project focused primarily on removing a predefined list of invisible Unicode characters.

UnicodeGuard expands that approach into a more comprehensive inspection and sanitization tool, introducing character classification, multiple operating modes, safer file handling, and integration capabilities.

The original project remains available separately for anyone interested in the simpler implementation.

## Project Goals

The primary goal of UnicodeGuard is to help developers identify suspicious Unicode content before it reaches AI systems.

Modern AI applications process content from many sources, including:

- User-submitted documents.
- External repositories.
- Downloaded files.
- Retrieved web content.
- Third-party code.
- AI-agent workspaces.

Some Unicode formatting characters can make text difficult to inspect or can manipulate its visual presentation.

UnicodeGuard aims to make these characters visible to developers and provide tools to inspect and handle them safely.

## Security Philosophy

UnicodeGuard follows three principles:

1. **Detection before modification:** Inspect suspicious content before attempting to clean it.
2. **Preserve legitimate content:** Non-ASCII characters are not inherently malicious. International languages and legitimate Unicode formatting should be preserved.
3. **Defense in depth:** Unicode inspection is one security layer, not a replacement for prompt-injection defenses, sandboxing, or access controls.

## Disclaimer

UnicodeGuard is a defensive security tool intended to help developers identify suspicious Unicode characters.

It does not guarantee protection against all prompt-injection attacks, malicious instructions, Unicode confusables, or other forms of content manipulation.

A successful scan should not be interpreted as proof that a file or document is safe.


## Acknowledgments

UnicodeGuard originated from a smaller Unicode cleaning utility and evolved into a more comprehensive security-focused project through continued development and improvements.

Contributions, suggestions, and security-related feedback are welcome.

## Acknowledgment

This project was developed as a learning exercise in Rust systems programming.  
AI assistance (ChatGPT) was used to explore architectural improvements, optimization strategies, and design refinements. All implementation decisions and final structure were reviewed and integrated manually.
