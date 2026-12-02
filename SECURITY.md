# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a Vulnerability

Do not open a public issue for security vulnerabilities.

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the repository on GitHub (`https://github.com/alpinsh/wargline`).
2. Go to the **Security** tab.
3. Select **Advisories** and click **Report a vulnerability**.

Include the following details when reporting:

- Affected `wargline` version (`wargline --version`).
- Operating system, init system, and Python version.
- Steps to reproduce or a minimal proof of concept.
- Security impact (for example, privilege escalation, lockout guard bypass, or symlink traversal).
- Any suggested fix or workaround, if known.

Do not include credentials, real hostnames, or private network data in reports; use placeholder values where possible.

## Response and Disclosure

- **First response:** Expect an acknowledgment within 7 days.
- **Triage and remediation:** Confirmed issues are tracked privately in the advisory until a fix and release are ready.
- **Coordinated disclosure:** We coordinate public disclosure with the reporter after a patched release is available.
