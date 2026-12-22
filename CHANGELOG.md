# Changelog

## 0.9.0

- **agent-guard, experimental.** `agent_guard.py` is a new, optional program that stops Claude Code and opencode while they work, before they read or leak a secret. On Linux with bubblewrap it also hides the secrets from the commands. On macOS it only reads the text of each action, and it has not been tried on a Mac. Read [what it does not stop](README.md#what-it-does-not-stop) before you rely on it. The scanner and the action do not use it.
- The `INS-*` rules know usual wordings of malicious instructions in eleven languages instead of two, and read text that is disguised or encoded. Many still get through: the README has the figures.
- New rule `PER-009`, of medium severity: a repository that turns off your personal hooks in Claude Code, replaces the program that runs its commands, or removes your plugins in opencode.
- An empty `.opencode` folder, such as the one that agent-guard creates, no longer counts as an opencode project without rules.

This version can report findings that 0.8.0 did not, in instruction files and in the configuration of Claude Code and opencode.

## 0.8.0

Support for three more agents, each with its MCP servers, hooks, instructions and workflows:

- Cursor, called Grok Build since November 2026: the application, `cursor-agent` and the cloud agent.
- Gemini CLI: `gemini`, its policies and its GitHub Action.
- Antigravity, the successor of Gemini CLI for personal accounts: the application, `agy` and the remote agents.

If your repository has files of these agents, this version can report findings that 0.7.0 did not.

## 0.7.0

First version with a tag.

- `--new-since COMMIT` and the `new-only` input of the action report, and fail on, only what a pull request adds to its base.
- The scripts that a hook runs are also checked when the hook command already has a finding.
- Every piece of third-party text in the same workflow step is reported, not only the first one.
