# Security

## Reporting a vulnerability in AmISafe itself

If you find a bug in this tool that could hurt someone using it (for example, it leaks a cookie you passed in, writes a report somewhere it shouldn't, or can be tricked by a hostile target into running something), please don't open a public issue.

Use GitHub's private reporting instead:
https://github.com/Naser-n1/AmISafe2026/security/advisories/new

I'm one person building this, so expect a reply in a few days, not hours. I'll credit you in the changelog unless you'd rather I didn't.

## Reporting a bug in the scan results

False positives, missed vulnerabilities and wrong CVE matches are normal bugs. Open a regular issue and include the target type (not the real URL if it's private), the flags you used, and what you expected.

## Using the tool responsibly

AmISafe sends real attack payloads. Only run it against sites you own or have written permission to test. The CLI asks you to confirm this before it scans anything other than localhost.

`vuln_testbed.py` is a deliberately vulnerable app, including real command injection. It binds to 127.0.0.1 by default. Don't put it on a network.
