# What the scanner reads from each agent

[Back to the README](../README.md)

Which files the scanner reads, and what is different about each agent. What it cannot see is in [Limits of the scanner](limits.md).

Jump to: [Copilot](#how-copilot-differs) · [Codex](#how-codex-differs) · [Cursor](#how-cursor-differs) · [Gemini CLI](#how-gemini-cli-differs) · [Antigravity](#how-antigravity-differs)

## Files

| Agent | Files |
|---|---|
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json`, hooks, skills, commands, subagents and `.mcp.json` |
| opencode | `opencode.json(c)`, `.opencode/opencode.json(c)`, agents, commands, skills, plugins and custom tools in `.opencode/` |
| Copilot CLI | `.github/copilot/settings.json`, `.github/copilot/settings.local.json`, `.github/hooks/`, `.mcp.json`, `.github/mcp.json`, `.github/lsp.json`, custom agents, skills, instructions and extensions in `.github/`, and the hooks and plugins in `.claude/settings.json` |
| Copilot in VS Code | `.vscode/settings.json`, `.vscode/mcp.json`, prompts in `.github/prompts/`, and the same hooks, `.mcp.json`, agents and instructions as Copilot CLI |
| Copilot cloud agent | `.github/workflows/copilot-setup-steps.yml`, `.github/hooks/`, and the MCP servers of custom agents |
| Codex | `.codex/config.toml`, `.codex/hooks.json`, `.codex/rules/*.rules`, `.codex/agents/*.toml`, skills in `.codex/` and `.agents/`, `AGENTS.override.md` and `.agents/plugins/marketplace.json` |
| Cursor | `.cursor/permissions.json`, `.cursor/sandbox.json`, `.cursor/cli.json`, `.cursor/mcp.json`, `.cursor/hooks.json`, `.cursor/worktrees.json`, `.cursor/environment.json`, rules, commands, skills and subagents in `.cursor/`, `.cursorrules`, and the hooks in `.claude/settings.json` |
| Gemini CLI | `.gemini/settings.json`, the policies it names in `policyPaths`, `.gemini/policies/`, `.gemini/commands/`, `.gemini/agents/`, skills, `GEMINI.md`, and the variables in `.gemini/.env` or `.env` that redirect its traffic |
| Antigravity | `mcp_config.json`, `hooks.json`, `environment.json`, rules, skills, agents and plugins in `.agents/` (or `.agent/`, `_agents/` and `_agent/`), the folders added by `plugins.json`, `rules.json`, `skills.json` and `agents.json`, `GEMINI.md`, and the variables in `.gemini/config.json` |
| All | `CLAUDE.md`, `AGENTS.md` and the GitHub workflows that run them |

`--include-user` adds `~/.claude`, `~/.claude.json`, `~/.config/opencode`, `~/.copilot`, `~/.codex`, `~/.cursor`, `~/.gemini` (also for Antigravity) and the user settings of VS Code.

opencode allows everything unless a rule says otherwise, so a project without rules gets a critical finding. It accepts both formats: `permission` (version 1) and `permissions` (version 2).

## How Copilot differs

- **Copilot CLI** asks before it acts, and a repository cannot change that: keys such as `defaultPermissionMode` or `allowedUrls` only work in your user settings, so the scanner ignores them in a project. What a repository can add is hooks, MCP servers, plugins, extensions and skills that approve the shell for themselves. Those skills only skip the question in an interactive session.
- **In a workflow** nobody can answer, so Copilot CLI denies everything that its options do not allow. The scanner reads those options, such as `--allow-tool` and `--yolo`.
- **Shell rules match less than they seem to.** Copilot compares the program, or the program and its first subcommand for tools such as `git` or `npm`, and the only wildcard is a final `:*`. `shell(git *)` or `shell(git push origin)` do not cover `git push origin main`: the scanner ignores them when they allow, and warns when they deny.
- **In VS Code**, a project can approve commands and URLs in `.vscode/settings.json`. Terminal rules in a project apply to Local sessions; Copilot sessions use only the ones in your user settings.
- **The cloud agent** never asks. GitHub limits its network with a firewall that does not work on self-hosted or Windows runners, and the scanner warns about them.

Some opencode checks have no equivalent in Copilot:

| Check | Why it does not apply |
|---|---|
| Agents with extra permissions (`PER-008`) | A custom agent can only reduce its tools. The scanner checks the MCP servers and hooks it brings instead. |
| Instructions loaded from a website (`INS-005`) | No setting loads them from a URL. |
| Sessions published automatically (`EXF-005`) | There is no such setting; the scanner looks for `--share-gist` in workflows. |
| Model provider redirected by the project (`EXF-003`) | Only your user settings can do it. In a project, the scanner checks where VS Code sends telemetry. |
| Blocking the reading of secrets (`DAT-001`) | A project cannot block it, so the finding appears only when the agent also has a way out. |

## How Codex differs

- **Codex runs commands without asking**, but in a sandbox that writes only to the project and has no network. `ALLOWED` next to "Run commands" is therefore normal; what matters is whether the sandbox has a way out. By default the sandbox can read the whole disk, including your home folder.
- **A repository can open the sandbox.** Codex applies `.codex/` once you trust the project, and the scanner assumes that you do. Keys that Codex ignores in a project, such as `openai_base_url`, `notify` or `otel`, are checked only in your user configuration.
- **An allowed rule leaves the sandbox.** `prefix_rule(..., decision = "allow")` runs the command without asking and with full access. The scanner reads `.rules` files without executing them, and follows their variables and loops. It reports as not analyzed any that contain more than that.
- **A list of domains needs the proxy.** Without `features.network_proxy`, Codex does not enforce `network.domains`.
- **MCP tools can skip the question.** Codex runs the tools that a server declares as harmless without asking, even with `approval_policy = "never"`. The scanner cannot see what a server declares, so it assumes that it has such tools unless `default_tools_approval_mode` is `"prompt"`.
- **In a workflow** nobody can answer, so the sandbox is the only limit. The scanner reads the options of `codex exec` and the inputs of `openai/codex-action`.

Some checks have no equivalent in Codex:

| Check | Why it does not apply |
|---|---|
| Skills that grant themselves tools (`PER-007`) | A skill cannot give permissions. |
| Agents with extra permissions (`PER-008`) | An agent in `.codex/agents/` can only reduce the permissions of the session. The scanner checks its instructions. |
| Instructions loaded from a website (`INS-005`) | No setting loads them from a URL. |
| Sessions published automatically (`EXF-005`) | There is no such setting. |
| Plugin code loaded by the project (`PLG-001`) | A plugin must be installed first. The scanner checks that its source is pinned (`PLG-002`). |
| Model provider redirected by the project (`EXF-003`) | Codex ignores those keys in a project. The scanner checks your user configuration, workflows, and proxies set for commands. |
| Full output in the logs (`CI-008`) | The action has no such option. |

## How Cursor differs

Cursor was renamed Grok Build in November 2026 and still reads the `.cursor` folder. The `grok` program for the terminal is another one: it has its own files in `.grok/`, which the scanner does not read.

- **The application runs commands without asking**, but in a sandbox that writes only to the project. `ALLOWED` next to "Run commands in the sandbox" is therefore normal. By default the sandbox can read the whole disk and connect to a list of development sites, such as GitHub, npm and Google storage. That list is the same for everyone, so the scanner shows it but does not report it, although a third party can also have an account there.
- **What does not fit in the sandbox goes to an automatic reviewer.** You choose this mode in the settings of the application, which the scanner cannot see: it assumes the default, Auto-review. With "Run Everything", nothing limits the agent.
- **A repository can open the sandbox and approve commands.** `.cursor/sandbox.json` can give it the network or turn it off, and the entries of `terminalAllowlist` in `.cursor/permissions.json` run without asking. An entry covers everything that starts with it: `git` also covers `git push`.
- **`cursor-agent` has its own permissions**, in `.cursor/cli.json`. A project can only set its rules; the mode comes from `~/.cursor/cli-config.json`. It reads the whole disk and edits the project without asking, except its own configuration. In a workflow nobody can answer, so it rejects any other command, website or MCP tool that those rules do not allow, unless you use `--force`.
- **The rules of a project replace yours in `cursor-agent`**, also the denied ones (`PER-002`). It adds the lists of `.claude/settings.json` if that file has both `allow` and `deny`.
- **`cursor-agent` compares the rules for files with the full path.** `Read(.env)` protects nothing (`PER-002`): write `Read(**/.env)`. A project cannot open its sandbox, which is off by default.
- **The cloud agent never asks**, and its machine reaches the whole internet unless you limit it in the dashboard. The scanner analyzes it when there is a `.cursor/environment.json`.
- **`.cursorignore` does not protect a secret**: the commands that the agent runs can still read the file.

Some checks have no equivalent in Cursor:

| Check | Why it does not apply |
|---|---|
| Skills that grant themselves tools (`PER-007`) | A skill cannot give permissions. |
| Agents with extra permissions (`PER-008`) | A subagent can only reduce them, with `readonly`. The scanner checks its instructions. |
| Instructions loaded from a website (`INS-005`) | No file in the project loads them from a URL. |
| Sessions published automatically (`EXF-005`) | There is no such setting in the project. |
| Plugins that the project loads (`PLG-001`, `PLG-002`) | No file described in the documentation of the project turns them on. |
| Model provider redirected by the project (`EXF-003`) | No documented setting of a project does it. The scanner checks `--endpoint` and `CURSOR_API_ENDPOINT` in workflows. |
| Full output in the logs (`CI-008`) | There is no official action with that option. |

## How Gemini CLI differs

Since June 2026 Gemini CLI only works with Gemini Code Assist Standard or Enterprise, with Google Cloud and with paid API keys. Personal accounts use Antigravity CLI, a different program with [its own rules](#how-antigravity-differs).

- **It asks before it runs commands, edits files or opens websites, but a repository can change that.** Gemini CLI applies `.gemini/settings.json` once you trust the folder, and the scanner assumes that you do. The settings become rules with a priority, and the highest one that matches decides. The only mode that a project cannot choose is `yolo`.
- **`tools.core` also approves.** The tools in that list run without asking, and the rest are blocked. The same happens to the shell when `tools.allowed` has a rule such as `run_shell_command(npm test)`: other commands are denied instead of asking.
- **A rule covers everything that starts with it.** `run_shell_command(git)` also covers `git push`. There are no wildcards: `run_shell_command(npm *)` matches nothing. The other tools ignore the argument, so `web_fetch(docs.example.com)` approves every website.
- **`tools.exclude` only blocks whole tools.** `run_shell_command(rm)` in that list blocks nothing (`PER-002`), although the documentation says otherwise.
- **A project cannot bring policies in `.gemini/policies`**, which Gemini CLI ignores (`PER-002`). It can with `policyPaths`, but then they replace yours.
- **Commands that only read the project never ask.** `cat .env` shows the file in an interactive session, although the tool that reads files refuses to open it. `.geminiignore` does not stop those commands or the search tool.
- **A project can redirect the model traffic** with `GOOGLE_GEMINI_BASE_URL` in `.gemini/.env` or `.env`, and send telemetry to any server.
- **In a workflow** nobody can answer, so Gemini CLI blocks what is not approved. The official action always uses `--yolo` and does not check who triggers it: limit the tools with `tools.core` in its `settings` input, which replaces the file of the project.

Some checks have no equivalent in Gemini CLI:

| Check | Why it does not apply |
|---|---|
| Skills that grant themselves tools (`PER-007`) | A skill cannot give permissions. |
| Agents with extra permissions (`PER-008`) | An agent in `.gemini/agents/` can only reduce its tools, and you must approve it first. The scanner checks its instructions, its MCP servers and, if it is remote, its address. |
| Instructions loaded from a website (`INS-005`) | No setting loads them from a URL. |
| Sessions published automatically (`EXF-005`) | There is no such setting. |
| Extensions that the project loads (`PLG-001`) | An extension must be installed first. The scanner checks the ones that the action installs (`PLG-002`). |
| TLS verification turned off (`EXF-004`) | Gemini CLI does not take that variable from the `.env` file of a project. |

## How Antigravity differs

The application, the command line (`agy`) and the remote agents read the same files in `.agents/`. The scanner shows the first two as one agent.

- **A repository cannot give permissions.** They come only from your settings, in `~/.gemini/antigravity-cli/settings.json` for `agy`. Use `--include-user` to analyze them. What a repository can bring is hooks, MCP servers, plugins and agents, which work once you trust the folder.
- **A hook of the repository can approve actions.** If it answers `auto_approve`, the action runs without asking (`PER-005`). Only your `ask` and `deny` rules, and the `strict` preset, still count.
- **By default it uses the auto mode**, where it is available: it edits the project and reads other folders without asking, runs commands in a sandbox without network, and reviews automatically the ones that need to leave it. The scanner assumes this mode unless your settings choose another. Business accounts, API keys and computers without the sandbox use the default mode, which asks more.
- **A rule covers everything that starts with its words.** `command(git)` also covers `git push`. The only wildcard is a lone `*`: `command(rm *)` and `read_file(**/.env)` match nothing, and neither does a path that starts with `~`. The scanner warns when such a rule denies (`PER-002`).
- **A disabled MCP server still starts.** With `"disabled": true` the model does not see its tools, but the command runs, so the scanner checks it too.
- **`.env` is protected only at the root.** Antigravity asks before it reads `.env`, `.npmrc` or `.netrc` there. It reads `web/.env` or `server.pem` without asking.
- **`accept-edits` also covers `.agents/hooks.json`** (`PER-004`), so the agent can write commands that later run without asking.
- **In a workflow** nobody can answer, so `agy -p` denies what is not approved, unless you use `--dangerously-skip-permissions`. It runs the hooks and MCP servers of the repository without asking whether you trust it. The scanner reads `--settings` and the settings that the job writes with a heredoc or `echo`.
- **The remote agents never ask by default.** They run in a virtual machine of Google, and the scanner analyzes them when there is an `environment.json`.

Some checks have no equivalent in Antigravity:

| Check | Why it does not apply |
|---|---|
| Skills that grant themselves tools (`PER-007`) | A skill cannot give permissions. |
| Agents with extra permissions (`PER-008`) | `commandExecutionPolicy` promises to run commands automatically, but no value approved a command in our tests. The scanner checks the instructions and MCP servers of each agent. |
| Instructions loaded from a website (`INS-005`) | No setting loads them from a URL. |
| Sessions published automatically (`EXF-005`) | There is no such setting in the project. |
| Plugins without a pinned version (`PLG-001`, `PLG-002`) | A project can only load plugins that are inside the repository. The scanner checks their hooks and MCP servers. |
| The project turns off the sandbox (`SBX-001`) | Only your settings can do it. |
| Full output in the logs (`CI-008`) | We found no official action with that option. |
