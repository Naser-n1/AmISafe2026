# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 1.x (current) | Yes |

## Responsible Use

**AmISafe 2026 is a defensive security research tool.**

- Use only on systems you **own** or have **explicit written permission** to test
- Unauthorized scanning of systems you do not own is **illegal** in most jurisdictions

The tool does not exploit vulnerabilities. It identifies potential exposure based on detected service banners and version strings.

## Reporting a Vulnerability in This Tool

If you find a security vulnerability in AmISafe 2026 itself (e.g. command injection in input handling, path traversal, insecure defaults), please disclose it responsibly:

1. **Do not open a public GitHub issue** for security vulnerabilities
2. Open a [private security advisory](https://github.com/Naser-n1/AmISafe2026/security/advisories/new) on GitHub
3. Include: description, steps to reproduce, potential impact, suggested fix

## False Positive Reports

False positive CVE matches are bugs, not security vulnerabilities.  
Please open a regular [GitHub Issue](https://github.com/Naser-n1/AmISafe2026/issues) with:

- The service banner that produced the false positive
- The CVE ID that shouldn't have matched
- What the CVE is actually about (link to NVD entry)
- Expected behavior (should return 0 results, or a different CVE)

## Legal Disclaimer

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.  
THE AUTHORS ARE NOT RESPONSIBLE FOR ANY MISUSE, ILLEGAL ACTIVITY, OR DAMAGE  
CAUSED BY THE USE OF THIS TOOL.

**Always obtain authorization before scanning any system.**
