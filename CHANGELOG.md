# Changelog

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
