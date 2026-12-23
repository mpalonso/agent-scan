# Development

[Back to the README](../README.md)

## Tests

```bash
python3 -m unittest discover -s tests
```

The tests that hide secrets are skipped where the sandbox does not work, and also inside a session that agent-guard already protects. With `REQUIRE_SANDBOX=1` they fail instead, which is how the workflow runs them.

Two other tests fail inside a protected session, because they need `examples/vulnerable/.env`: run them in your own terminal.

## Where the rules come from

All of it as of December 2026.

| Agent | Documentation | Also based on |
|---|---|---|
| Claude Code | [Permissions](https://code.claude.com/docs/en/permissions), [settings](https://code.claude.com/docs/en/settings-reference), [sandboxing](https://code.claude.com/docs/en/sandboxing) | The [claude-code-action security guide](https://github.com/anthropics/claude-code-action/blob/main/docs/security.md) |
| opencode | [Permissions](https://opencode.ai/docs/permissions) | |
| Copilot | [Tool permissions](https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/allowing-tools), [hooks](https://docs.github.com/en/copilot/reference/hooks-reference), [custom agents](https://docs.github.com/en/copilot/reference/custom-agents-configuration), the [cloud agent firewall](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-cloud-agent/customize-the-agent-firewall), [approvals in VS Code](https://code.visualstudio.com/docs/agents/run/approvals) | The built-in help and the behavior of Copilot CLI 1.0.129 |
| Codex | [Configuration](https://learn.chatgpt.com/docs/config-file/config-reference), [permissions](https://learn.chatgpt.com/docs/permissions), [rules](https://learn.chatgpt.com/docs/agent-configuration/rules), [hooks](https://learn.chatgpt.com/docs/hooks) | The source code and the behavior of [Codex](https://github.com/openai/codex) 0.179.0, and the source code of [codex-action](https://github.com/openai/codex-action) |
| Cursor (Grok Build) | [permissions.json](https://docs.grok.com/build/agents-window/reference/permissions), [sandbox.json](https://docs.grok.com/build/agents-window/reference/sandbox), [run modes](https://docs.grok.com/build/agents-window/agent/security/run-modes), [hooks](https://docs.grok.com/build/agents-window/hooks), [worktrees](https://docs.grok.com/build/agents-window/configuration/worktrees), [cloud agents](https://docs.grok.com/build/agents-window/cloud-agent/setup) | The code of `cursor-agent` 2026.12.15, because the documentation no longer describes its permissions |
| Gemini CLI | [Settings](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md), [policy engine](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md) | The source code and the behavior of version 0.74.1, and the source code of [run-gemini-cli](https://github.com/google-github-actions/run-gemini-cli) |
| Antigravity | [Permissions](https://antigravity.google/docs/permissions), [hooks](https://antigravity.google/docs/hooks), [MCP](https://antigravity.google/docs/mcp), [customization discovery](https://antigravity.google/docs/customization-discovery), [workspace trust](https://antigravity.google/docs/workspace-trust), [remote agents](https://antigravity.google/docs/remote-agents) | The behavior of `agy` 1.6.2 |

How far each one was checked:

- **Copilot CLI, Codex, Gemini CLI and `agy`** ran on Linux with a simulated model. `agy` ran only in headless mode and with an API key, so its auto mode, its sandbox and its question about trust come from the documentation.
- **`cursor-agent`**: the parts of the program that load and apply the permissions were run on their own, without an account, so no complete session was tested.
- **Only from documentation and source code**: VS Code, the cloud agents, codex-action, run-gemini-cli, the remote agents of Gemini CLI, and the Cursor and Antigravity applications.
- **agent-guard**: Claude Code 2.1.352 and opencode 2.6.7 ran with a simulated model on Linux without network, on macOS 15 and 26, and on Windows. The question of the guard was answered in an interactive session of Claude Code.

## Regenerate the images

`docs/images/scan.gif` shows the real output of the scanner on the two examples, shortened. If that output changes, make it again. It needs Pillow and the DejaVu fonts:

```bash
python3 docs/images/make_scan_gif.py
```

The other images are SVG files written by hand.

## Release a version

1. Change `VERSION` in `agent_scan.py`, add its section to `CHANGELOG.md` and update the version in the examples of `README.md`, `docs/github-actions.md` and this file. The tests check that they all match.
2. When the commit is in `main` and its workflow has passed, tag it and push only that tag:

```bash
git tag -a v0.12.1 -m "agent-scan 0.12.1" main
git push origin v0.12.1
```

Never move or reuse a published tag: if something is wrong, release another version.
