# Rules and risk

[Back to the README](../README.md)

Jump to: [How risk is rated](#how-risk-is-rated) · [What it checks](#what-it-checks) · [Exceptions](#exceptions) · [NIST SP 800-53](#mapping-to-nist-sp-800-53)

## How risk is rated

Each permission is in one of these states:

- **ALLOWED**: the agent does it without asking.
- **REVIEWED**: an automatic reviewer decides, such as the auto mode classifier.
- **ASKS**: it asks for confirmation.
- **BLOCKED**: it cannot do it.

Exfiltration (`EXF-001`) combines three pieces:

1. Sensitive data the agent can reach.
2. An open way out: shell, web, MCP, hooks or GitHub.
3. Third-party content that can give the agent orders.

With all three pieces and a destination the attacker can choose, the risk is critical.

![Secrets, content from third parties and an open way out: with all three, a stranger can take your data](images/risk.svg)

## What it checks

| Rules | What they detect |
|---|---|
| `EXF-*` | Complete exfiltration paths, hooks and plugins that send data, redirected model traffic, sessions published automatically, disabled TLS |
| `EXE-*` | Automatic commands that download code and run it |
| `PER-*` | Overly broad shell, web and edit rules, modes without confirmation, exposed home folders, agents with extra permissions, repositories that turn off your hooks or plugins |
| `SBX-*` | A sandbox the agent can leave |
| `DAT-*`, `SEC-*` | Unprotected files with secrets and credentials hardcoded in the configuration |
| `MCP-*` | Servers that are remote, unencrypted, unpinned or approved in bulk |
| `PLG-*` | opencode plugins and Copilot extensions that the project loads, and plugins without a pinned version |
| `INS-*` | Invisible text, orders to send secrets and injection phrases in `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, skills and similar files, in [eleven languages](malicious-instructions.md); instructions loaded from a website |
| `CI-*` | Workflows that run Claude, opencode, Copilot, Codex, Cursor, Gemini or Antigravity: who can trigger them, token permissions, secrets, fork code, injection |

## Exceptions

`--ignore RULE` or `--ignore RULE:FILE` skips a finding, and `--exclude PATH` skips a folder. You set them when you call the scanner. There is no exceptions file in the analyzed repository, because whoever opens a pull request could change it to hide a risk.

## Mapping to NIST SP 800-53

Each finding lists the related controls of NIST SP 800-53 Rev. 5 (release 5.2.0). They appear in every report format, and as tags in SARIF.

| Control | Name | Rules |
|---|---|---|
| AC-3 | Access Enforcement | `DAT-001`, `CI-001`, `CI-002`, `CI-003` |
| AC-4 | Information Flow Enforcement | `EXF-001`, `EXF-002`, `EXF-003`, `PER-003`, `MCP-001` |
| AC-6 | Least Privilege | `PER-001`, `PER-004`, `PER-005`, `PER-006`, `PER-007`, `PER-008`, `SBX-001`, `DAT-001`, `CI-001`, `CI-002`, `CI-004`, `CI-005`, `CI-006` |
| AC-21 | Information Sharing | `EXF-005` |
| AC-22 | Publicly Accessible Content | `EXF-005`, `CI-008` |
| CA-3 | Information Exchange | `MCP-003` |
| CM-3 | Configuration Change Control | `PLG-001` |
| CM-6 | Configuration Settings | `PER-005`, `PER-009` |
| CM-7 | Least Functionality | `PER-001`, `MCP-005` |
| CM-7(5) | Least Functionality: Authorized Software, Allow-by-exception | `PER-002`, `MCP-006`, `PLG-001` |
| CM-11 | User-installed Software | `MCP-006` |
| IA-5 | Authenticator Management | `CI-006` |
| IA-5(7) | Authenticator Management: No Embedded Unencrypted Static Authenticators | `SEC-001` |
| SA-9 | External System Services | `EXF-003`, `MCP-001`, `MCP-003`, `INS-005` |
| SC-7 | Boundary Protection | `EXF-002` |
| SC-7(5) | Boundary Protection: Deny by Default, Allow by Exception | `PER-002`, `PER-003` |
| SC-7(10) | Boundary Protection: Prevent Exfiltration | `EXF-001`, `INS-002`, `INS-003` |
| SC-8 | Transmission Confidentiality and Integrity | `EXF-004`, `MCP-002` |
| SC-18 | Mobile Code | `EXE-001`, `CI-004` |
| SC-39 | Process Isolation | `SBX-001` |
| SI-7 | Software, Firmware, and Information Integrity | `PER-009`, `EXE-001`, `MCP-004`, `PLG-002`, `INS-005`, `CI-007` |
| SI-10 | Information Input Validation | `INS-001`, `INS-003`, `INS-004`, `CI-009` |
| SR-3 | Supply Chain Controls and Processes | `MCP-004`, `PLG-002`, `CI-007` |

This mapping is our own interpretation, meant to help you relate findings to your controls. NIST has not reviewed or endorsed it. A finding does not prove that a control fails, and a clean report does not prove compliance. The rules themselves are not derived from NIST.
