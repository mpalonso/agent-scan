# Limits of the scanner

[Back to the README](../README.md)

- It analyzes permissions only for the agents marked in [Supported agents](../README.md#supported-agents).
- It cannot see settings managed by your organization, installed Claude Code plugins, claude.ai connectors, approvals saved by opencode, `OPENCODE_*` variables on your machine or the options you use when you launch an agent by hand.
- For Copilot, it cannot see the approvals you saved, the settings on GitHub.com (firewall, MCP servers and secrets of the cloud agent) or the policies of your organization. It reports GitHub Agentic Workflows (`*.lock.yml`) that use Copilot as not analyzed.
- For Codex, it cannot see Codex cloud, apps and connectors, `requirements.toml` and other settings managed by your organization, files loaded with `--profile`, or a `CODEX_HOME` outside `~/.codex`.
- For Cursor, it cannot see the settings of the application (run mode, network mode and approvals), the dashboard (network and secrets of the cloud agent, rules of your team), installed plugins, or the permissions that a workflow writes while it runs, which it reports as not analyzed.
- For Gemini CLI, it cannot see the settings of your organization, installed extensions, the approvals you saved or the folders you trust. Regular expressions in a policy that are not simple, policies outside the project and settings that a workflow writes while it runs are reported as not analyzed. It does not check whether a workflow trusts the folder, without which current versions do not start.
- For Antigravity, it cannot see the settings of the application, those of your organization, plugins you installed, the approvals you saved or the folders you trust. It does not analyze the Python scripts of its workflows, and it reports as not analyzed the lists in `inherits`, regular expressions that are not simple, and settings that a job writes in any other way. In a workflow it assumes that auto mode is not available, as happens with an API key.
- It analyzes configuration; it does not watch the agent while it works. For that, see [agent-guard](agent-guard.md). Destinations hidden inside a program or an MCP server are not visible.
- The `INS-*` rules look for known patterns, not for meaning: see what they miss in [Malicious instructions](malicious-instructions.md).
- A file can be written to stall the scanner. Each workflow, instruction file or agent folder gets 20 seconds, and the whole analysis 5 minutes. What does not fit is reported as not analyzed, never as clean, and `--fail-on` exits with code 3 if there is nothing worse. Windows cannot interrupt a check halfway, so there only the 5 minutes apply, between one file and the next.
- "No findings" does not mean the agent is safe.
