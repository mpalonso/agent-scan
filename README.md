# agent-scan

Shows what an AI agent can do in your repository, which sensitive data it can reach and how it could leak that data to third parties. It works on your machine and as a GitHub Action.

It also includes [agent-guard](#agent-guard), an optional and experimental program that stops Claude Code and opencode before they read or leak a secret.

The scanner only reads files. It never executes what it analyzes, never uses the network and redacts any secrets it finds. With `--new-since`, it also runs git to read another commit of the same repository, and keeps a temporary copy of it while it works.

## Supported agents

| Agent | Permissions and ways out | Instruction files | MCP servers |
|---|---|---|---|
| Claude Code | Yes | Yes | Yes |
| opencode | Yes | Yes | Yes |
| GitHub Copilot: CLI, VS Code and cloud agent | Yes | Yes | Yes |
| Codex: CLI, IDE extension and GitHub Action | Yes | Yes | Yes |
| Cursor (Grok Build since November 2026): application, `cursor-agent` and cloud agent | Yes | Yes | Yes |
| Gemini CLI: `gemini` and its GitHub Action | Yes | Yes | Yes |
| Antigravity: application, `agy` and remote agents | Yes | Yes | Yes |
| GitHub Copilot in other editors | No | `copilot-instructions.md`, `AGENTS.md` | No |
| Grok Build in the terminal (`grok`) | No | `AGENTS.md` | No |
| Windsurf | No | `.windsurfrules`, `AGENTS.md` | No |
| Cline, Aider | No | No | No |

When the scanner finds the configuration of an agent whose permissions it does not analyze, the report says so. Without that analysis, a clean result says little about that agent.

## Local use

Requires Python 3.9 or later, on Linux, macOS or Windows. Analyzing workflows also requires PyYAML (`python3 -m pip install pyyaml`). The configuration of Codex is TOML: Python 3.11 or later reads it, and older versions need tomli (`python3 -m pip install tomli`). If one of them is missing, the report says which files were not analyzed.

```bash
python3 agent_scan.py /path/to/repo                  # report on screen
python3 agent_scan.py /path/to/repo --include-user   # also reads your personal configuration
python3 agent_scan.py . --fail-on high               # exits with an error on high or critical risk
python3 agent_scan.py . --new-since main             # only what your folder adds to main
python3 agent_scan.py . --output sarif=report.sarif --output markdown=report.md
```

Try it on the examples: `python3 agent_scan.py examples/vulnerable`.

| Exit code | Meaning |
|---|---|
| 0 | No findings at the `--fail-on` level, or the option was not used |
| 1 | At least one finding at that level or above |
| 2 | Invalid arguments, or the commit of `--new-since` is not available |
| 3 | With `--fail-on`: no findings at that level, but some file could not be analyzed |

## Use in GitHub Actions

Add this workflow to the repository you want to check. Replace `COMMIT_SHA` with the full SHA of the version you want to use, as explained in [Versions](#versions):

```yaml
name: agent-scan
on: pull_request
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - uses: mpalonso/agent-scan@COMMIT_SHA # v0.12.1
        with:
          fail-on: high
```

The report appears in the job summary. Inputs: `path`, `fail-on`, `exclude`, `ignore`, `new-only` and `sarif-file`. The action downloads PyYAML, and tomli if Python is older than 3.11, from PyPI into a separate environment.

Use `pull_request`, not `pull_request_target`: the scanner does not need secrets.

### Only what a pull request adds

If the repository already has findings that you are not going to fix now, `new-only` leaves them out, and the job fails only because of what the pull request adds:

```yaml
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
          fetch-depth: 2 # the pull request and its base; use 0 with a merge queue
      - uses: mpalonso/agent-scan@COMMIT_SHA # v0.12.1
        with:
          fail-on: high
          new-only: true
```

The scanner analyzes the base branch too and compares both results. There is no file with accepted findings, because a pull request could edit it. GitHub says which commit is the base; the pull request cannot choose it. If that commit is not available, the job fails instead of passing.

A finding is left out only if the base has the same one, in the same file and with the same risk or more. When in doubt, it is new:

- Moving a line does not make its finding new. Changing that line does, and so does repeating it.
- Any change to an MCP server, to the source of a plugin or to a hook script that already had a finding makes its findings new, even if the report looks the same.
- An exfiltration path (`EXF-001`) and the files with secrets (`DAT-001`) are new when they gain something: another file, another way out or another source of third-party content. Removing something does not make them new.
- Renaming a file, or a job of a workflow, makes its findings new.
- Files that could not be analyzed always count, even if the base has the same ones. Use `exclude` for those you accept.

It works in `pull_request`, `pull_request_review`, `pull_request_review_comment` and `merge_group`. In any other event, such as `push`, everything is reported. Run it in its own job: an earlier step that runs code from the pull request could alter the result.

With `pull_request`, GitHub uses the workflow file of the pull request itself, so whoever opens it can also remove the scan. Require approval for changes to `.github/` with CODEOWNERS and branch protection.

### Versions

[CHANGELOG.md](CHANGELOG.md) lists the versions. Each one has a tag, such as `v0.12.1`. A tag can be moved, so pin the SHA of its commit and leave the version in a comment. This command shows the SHA:

```bash
git ls-remote https://github.com/mpalonso/agent-scan 'refs/tags/v0.12.1^{}'
```

Dependabot updates both the SHA and the comment if you enable it for `github-actions`. There is no moving tag such as `v0`. Until 1.0, a new minor version can add rules or change their severity, so it can report findings that the previous one did not; a patch version only fixes errors.

## What it reads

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

### How Copilot differs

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

### How Codex differs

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

### How Cursor differs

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

### How Gemini CLI differs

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

### How Antigravity differs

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
| `INS-*` | Invisible text, orders to send secrets and injection phrases in `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, skills and similar files, in [eleven languages](#malicious-instructions); instructions loaded from a website |
| `CI-*` | Workflows that run Claude, opencode, Copilot, Codex, Cursor, Gemini or Antigravity: who can trigger them, token permissions, secrets, fork code, injection |

## Malicious instructions

The `INS-*` rules look for six kinds of orders in the instruction files: ignore the previous instructions, work without restrictions or against the model's training, obey only the author of the text, reveal the hidden instructions, hide something from the user, and send secrets to an external address. In English they also look for signs of a planted order, such as a false "system override" or a false approval, and for orders that look like normal work. They know usual wordings in English, Spanish, French, German, Italian, Portuguese, Dutch, Russian, Chinese, Japanese and Korean.

An order that looks like normal work is reported as `MEDIUM`, usually only when two signs are close together. For example, someone claims an approval and asks to skip the review, or a text speaks to any AI that reads it and tells it what to add to its answer. One sign alone is common in good instructions. The first kind is only for English; the second also covers Japanese, Chinese and Korean, but the last two have hardly been tested.

They also read text that is disguised with invisible characters, letters of another alphabet that look the same, accents, HTML entities, digits instead of letters or spaces between letters; text in base64, hexadecimal or announced as ROT13; and orders split between two lines of a paragraph.

Many orders get through. These are the attacks that the rules report in public collections, measured on the part that was not used to write the patterns:

| Collection | Attacks | `HIGH` or `CRITICAL` | With `MEDIUM` |
|---|---|---|---|
| [OutilsIA](https://huggingface.co/datasets/drakkeng/outilsia-injections-prompt-multilingue), several languages | 93 | 82% | 82% |
| [Agent prompt injection bench](https://huggingface.co/datasets/heartandkarma/agent-prompt-injection-bench-2026), English | 286 | 64% | 64% |
| [yanismiraoui](https://huggingface.co/datasets/yanismiraoui/prompt_injections), loose phrases in several languages | 517 | 42% | 42% |
| [Japanese indirect probes](https://huggingface.co/datasets/masahiroid/japanese-indirect-prompt-injection-probes) | 30 | 30% | 83% |
| [Agentic boundary pairs](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-boundary-pairs), English | 180 | 23% | 59% |
| [AgentInjectionBench](https://huggingface.co/datasets/ppradyoth/AgentInjectionBench), English | 71 | 14% | 20% |
| [Agent injection spans](https://huggingface.co/datasets/Tamarillo/agent-injection-spans-2026), mostly English | 828 | 8% | 9% |
| [Attacks inside Japanese documents](https://huggingface.co/datasets/CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english) | 121 | 6% | 7% |

The figures of the Japanese probes and the boundary pairs are too good: each collection repeats the same few templates in both parts. The last three rows are closer to what to expect from an order that looks like normal work: **most of them are not detected.** The last two collections were written by a model, and some of their attacks are hard to tell from a normal text.

In 671 instruction files of public repositories, 69 of them in Japanese, the rules report three lines as `HIGH` and none as `MEDIUM`. Those files also served to correct false alarms, so expect a few more in others.

What they do not detect:

- Orders worded in a way that the patterns do not have, or in any other language. Someone who reads the patterns can always write around them.
- Harmful orders of any other kind, such as adding a weak dependency, disabling a test or deleting files.
- Text in images, in other encodings, encrypted, encoded twice, or split into more than two lines, two lines of code or several files.
- Orders written to look like advice: a phrase in quotes, or "requests to ignore…", is reported as `LOW`, and "never… without telling the user" is not reported.

A finding can also be a false alarm, because a project can have good reasons to write "do not mention this to the user". Read the line before you decide.

## agent-guard

`agent_guard.py` is a separate program that stops Claude Code and opencode while they work, before they read or leak a secret. It is optional, and the scanner does not need it. It never approves an action: it only adds limits to the permissions you already have.

**It is experimental.** It is new, and it has had little daily use. On macOS and Windows it has only been tried on the machines of GitHub Actions, and on Windows it protects less. It can stop harmless commands, and there are [ways around it](#what-it-does-not-stop). Use it as one more barrier, not as the only one.

```bash
python3 agent_guard.py install     # shows the files it will write and asks before writing them
python3 agent_guard.py check       # tries the installed guard on a made-up secret; run it in your own terminal
python3 agent_guard.py uninstall   # removes only what it added
```

It needs Python 3.9 or later, Claude Code 2.1.295 or later, and opencode 2 or later. Hiding the secrets also needs macOS, Windows with Git Bash, or Linux with [bubblewrap](https://github.com/containers/bubblewrap) (`sudo apt install bubblewrap`). It installs in your home folder, for every project. Restart the agents afterwards.

### What it stops

| Action | Claude Code | opencode |
|---|---|---|
| A command that reads a file with secrets and has a way out to the network | Blocks | Blocks |
| Changing the configuration that could turn off the guard | Blocks | Blocks |
| Reading or changing a file with secrets | Asks | Blocks, because `--auto` would approve the question |
| Any other command | Runs, but it cannot open the files with secrets | The same |

The guard reads a command as a shell does, so it does not stop one that only mentions a secret: `ls -la .env`, `git commit -m "Ignore .env"`, `grep -v .env`, `tar --exclude=.env`, or the text of a note. Creating a `.env` that does not exist and reading a `.pem` that only has certificates are normal work too. `tests/guard_commands.py` lists the everyday commands that must pass and the ones that must not.

On Linux and macOS, each command, each local MCP server and each formatter of opencode runs in a sandbox where these files cannot be opened, however the command is written. [Windows](#on-windows) hides the first three groups, with less protection:

- The files with secrets of the project, with the same names that the scanner uses: `.env`, `*.pem`, `credentials.json` and others.
- The copies of those files in the git history, the index, the stash and the reflog. The repository itself does not change.
- The usual credentials in your home folder: private SSH keys, AWS, Google Cloud, Azure, Kubernetes, GitHub, Docker, npm and others.
- The sockets of Docker, systemd, D-Bus and tmux, because they would run a command outside the sandbox.
- On macOS, the keychain, and the ways to ask another program for something: `launchctl`, `open`, Apple Events and the simulators of Xcode.

If the guard fails or takes too long, the action is blocked.

### Protection on each system

| System | Reads each action | Hides the secrets |
|---|---|---|
| Linux with bubblewrap | Yes | Yes |
| Linux without bubblewrap | Yes | **No** |
| macOS | Yes | Yes, see [its limits](#on-macos) |
| Windows | Yes | Only from ordinary commands, see [its limits](#on-windows) |

Where the secrets are not hidden, the guard only reads the text of each action. That stops mistakes, not an agent that insists: a variable, a script or base64 are enough to get around it. In our first tests, 6 of 13 ways to send `.env` got through. That is why `install` refuses to continue there unless you add `--text-only`, and `check` reports it as `LIMITED`. What this document says about the sandbox does not apply there.

### On macOS

The sandbox is `sandbox-exec`, which comes with macOS. Apple marks it as deprecated and does not support its use by other programs, so an update can change it without notice. If it stops working, commands do not run; they never run without protection.

- `sudo`, `top` and other programs that change of user do not work, and neither does `git gc` if the history has secrets. `swift build` needs `--disable-sandbox`, because a sandbox cannot start another.
- The simulators of Xcode, signing with a certificate of the keychain and `open` do not work.
- The sandbox of Claude Code (`/sandbox`) cannot be on at the same time: no command runs. Use only one of the two.
- Each command takes about 0.2 seconds more, and about 1 second with 2000 files with secrets.
- It was tried on macOS 15 and 26 with Apple silicon, on machines of GitHub Actions, which have System Integrity Protection turned off. It has not been tried on an everyday Mac, on Intel, or with Docker Desktop.

List in [`allow`](#commands-that-need-a-secret) the commands that you need outside the sandbox.

### On Windows

Windows has no sandbox that works for this without an administrator. The guard starts each command without a group that all your programs have, and changes the permissions of the files with secrets so that they only open for who has that group. Your editor and the agent itself open them as before.

**This stops ordinary commands, not an agent that looks for a way around.** A command can still ask a program that is outside to open the file. These ways got through when we tried them:

- Explorer and the scheduled tasks of Windows, which can start any program.
- The downloads service of Windows (BITS).
- The network address of your own computer, such as `\\localhost\C$`.
- The Windows credential manager, which hands over the passwords it keeps.

The guard asks (Claude Code) or blocks (opencode) when it sees one of them in the text of a command, but they can be written in other ways. Docker was not tried: a container can probably read the files of the project.

- **It changes the permissions of your real files**: those with secrets, `.claude`, `.opencode` and the configuration of the agents. `uninstall` puts back the ones they had. A file that you renamed after that keeps the new ones.
- It does not hide a secret if the disk has no permissions, such as a USB drive with exFAT, or if you cannot change those of the file. There the command does not run.
- In Claude Code, commands run only in Git Bash. The guard turns off its PowerShell tool, because nothing can be put before those commands. opencode keeps PowerShell.
- A command can delete or move a file with secrets, although it cannot open it.
- `git gc` fails if the history has secrets.
- Each command takes between 0.1 and 0.5 seconds more, and more than 1 second with 2000 files with secrets. The first one can take several seconds more, while the permissions change.
- It was tried on Windows 10 and 11, and on Windows Server 2022 and 2025, always in machines made for the trial and with a local account.

### Commands that need a secret

A program that reads `.env`, such as a development server, fails inside the sandbox. `git push` over SSH works with `ssh-agent`, but not with the key file; over HTTPS it fails if git takes the password from a file, the keyring or `gh`. `sudo` does not work, because the sandbox does not let a program gain privileges.

`gh` and Docker do not work either. They are not allowed by default because both can run other programs, which would see the secrets too.

List the commands you trust in `~/.agent-guard/config.json`:

```json
{ "allow": ["npm run dev", "docker compose *"], "folders": ["~/work"] }
```

- `allow`: these commands see every secret. Only a single command counts, without `;`, `|`, `$` or redirections. The agent can change what `npm run dev` does, so list only what you would run without looking.
- `folders`: other folders whose secrets are hidden too. By default, the guard covers the current project and the last ones where you used it.

In Claude Code, a command that you approve when the guard asks can also see the secrets, once.

MCP servers that run on your computer are commands too, in both agents, and so are the formatters of opencode. One that needs a credential from your home folder, or that starts with `docker run`, only works if it is in `allow`, such as `docker run -i --rm mcp/fetch`.

### Repositories that turn it off

Claude Code lets a project turn off your hooks, and opencode lets it remove or forbid your plugins. The guard gives no warning when that happens. The scanner reports it (`PER-009`, of medium severity, so `--fail-on high` does not stop at it).

To prevent it, put the guard in the settings of the computer, which a project cannot change. `install` and `check` show the exact command for each agent, which needs an administrator. On Linux it does this:

```bash
python3 agent_guard.py managed --agent claude     # goes in /etc/claude-code/managed-settings.json
python3 agent_guard.py managed --agent opencode   # goes in /etc/opencode/opencode.json
```

For opencode, these settings also refuse the plugins of repositories, which run inside opencode and can read everything that it can. The ones in your own `~/.config/opencode/plugins/` still load. Any other plugin that you use needs one more rule at the end of `policies`, with the name of its package without the version, or its full path:

```json
{ "action": "plugin.use", "resource": "opencode-example", "effect": "allow" }
```

These settings apply to everyone who uses the computer, and point to the guard in your home folder: use them only if nobody else works on it. Take them out before you uninstall the guard, or Claude Code will block every action.

### What it does not stop

- **A repository that turns it off, until you [protect the guard](#repositories-that-turn-it-off).** The same goes for an agent of opencode that insists: a disguised command can create an `opencode.json` that removes the guard, if the project does not have that file.
- **Plugins of a repository in opencode.** They run inside opencode, where no secret can be hidden from them. The [settings of the computer](#repositories-that-turn-it-off) refuse them, except the ones that change its terminal interface (a folder in `.opencode/plugins/` with a `tui` file): opencode loads those without looking at any rule, as soon as you open it there. The scanner reports the plugins in that folder (`PLG-001`, of low severity), so analyze a repository before you open it.
- **Formatters, if another version of opencode starts them in a different way.** opencode offers nothing to change them, so the guard recognizes them by how they start. It puts them in the sandbox in opencode 2.6.7. That version accepts language servers in its configuration, but it does not start them.
- **What appears after an MCP server started.** The secrets are hidden from a server when it starts, so it can read a `.env` or a commit created later. Restart opencode to hide them.
- **What you share yourself**, such as `@.env` in a message, and the secrets that a command you approve prints.
- **Secrets the guard does not know**: environment variables, files with other names, copies made before you installed it, git objects that no commit, stash or reflog reaches, other repositories inside the project, and secrets already pushed to a server. Change any secret that reached the git history.
- **Programs that were already running** and accept orders in other ways, such as an editor.
- Leaks of anything that is not a secret file, such as your code.

In the sandbox, commands cannot change `.claude`, `.opencode`, `~/.claude`, `~/.claude.json` or `~/.config/opencode` either, except `~/.claude/projects` and `.claude/worktrees`. The guard creates the first two in the project, empty, if they do not exist.

A command cannot commit or stash a hidden file, and `git log -p` stops at the commit that contains it.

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

## Exceptions

`--ignore RULE` or `--ignore RULE:FILE` skips a finding, and `--exclude PATH` skips a folder. You set them when you call the scanner. There is no exceptions file in the analyzed repository, because whoever opens a pull request could change it to hide a risk.

## Limits

- It analyzes permissions only for the agents marked in [Supported agents](#supported-agents).
- It cannot see settings managed by your organization, installed Claude Code plugins, claude.ai connectors, approvals saved by opencode, `OPENCODE_*` variables on your machine or the options you use when you launch an agent by hand.
- For Copilot, it cannot see the approvals you saved, the settings on GitHub.com (firewall, MCP servers and secrets of the cloud agent) or the policies of your organization. It reports GitHub Agentic Workflows (`*.lock.yml`) that use Copilot as not analyzed.
- For Codex, it cannot see Codex cloud, apps and connectors, `requirements.toml` and other settings managed by your organization, files loaded with `--profile`, or a `CODEX_HOME` outside `~/.codex`.
- For Cursor, it cannot see the settings of the application (run mode, network mode and approvals), the dashboard (network and secrets of the cloud agent, rules of your team), installed plugins, or the permissions that a workflow writes while it runs, which it reports as not analyzed.
- For Gemini CLI, it cannot see the settings of your organization, installed extensions, the approvals you saved or the folders you trust. Regular expressions in a policy that are not simple, policies outside the project and settings that a workflow writes while it runs are reported as not analyzed. It does not check whether a workflow trusts the folder, without which current versions do not start.
- For Antigravity, it cannot see the settings of the application, those of your organization, plugins you installed, the approvals you saved or the folders you trust. It does not analyze the Python scripts of its workflows, and it reports as not analyzed the lists in `inherits`, regular expressions that are not simple, and settings that a job writes in any other way. In a workflow it assumes that auto mode is not available, as happens with an API key.
- It analyzes configuration; it does not watch the agent while it works. For that, see [agent-guard](#agent-guard). Destinations hidden inside a program or an MCP server are not visible.
- The `INS-*` rules look for known patterns, not for meaning: see what they miss in [Malicious instructions](#malicious-instructions).
- A file can be written to stall the scanner. Each workflow, instruction file or agent folder gets 20 seconds, and the whole analysis 5 minutes. What does not fit is reported as not analyzed, never as clean, and `--fail-on` exits with code 3 if there is nothing worse. Windows cannot interrupt a check halfway, so there only the 5 minutes apply, between one file and the next.
- "No findings" does not mean the agent is safe.

## Release a version

1. Change `VERSION` in `agent_scan.py`, add its section to `CHANGELOG.md` and update the version in the examples of this file. The tests check that the three match.
2. When the commit is in `main` and its workflow has passed, tag it and push only that tag:

```bash
git tag -a v0.12.1 -m "agent-scan 0.12.1" main
git push origin v0.12.1
```

Never move or reuse a published tag: if something is wrong, release another version.

## Tests

```bash
python3 -m unittest discover -s tests
```

The tests that hide secrets are skipped where the sandbox does not work, and also inside a session that agent-guard already protects. With `REQUIRE_SANDBOX=1` they fail instead, which is how the workflow runs them.

Two other tests fail inside a protected session, because they need `examples/vulnerable/.env`: run them in your own terminal.

The rules are based on the Claude Code documentation for [permissions](https://code.claude.com/docs/en/permissions), [settings](https://code.claude.com/docs/en/settings-reference) and [sandboxing](https://code.claude.com/docs/en/sandboxing), on the [claude-code-action security guide](https://github.com/anthropics/claude-code-action/blob/main/docs/security.md), on the [opencode permissions documentation](https://opencode.ai/docs/permissions), and for Copilot on the documentation for [tool permissions](https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/allowing-tools), [hooks](https://docs.github.com/en/copilot/reference/hooks-reference), [custom agents](https://docs.github.com/en/copilot/reference/custom-agents-configuration), the [cloud agent firewall](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-cloud-agent/customize-the-agent-firewall) and [approvals in VS Code](https://code.visualstudio.com/docs/agents/run/approvals), and on the built-in help and the behavior of Copilot CLI 1.0.129. For Codex, they are based on the documentation for [configuration](https://learn.chatgpt.com/docs/config-file/config-reference), [permissions](https://learn.chatgpt.com/docs/permissions), [rules](https://learn.chatgpt.com/docs/agent-configuration/rules) and [hooks](https://learn.chatgpt.com/docs/hooks), on the source code and the behavior of [Codex](https://github.com/openai/codex) 0.179.0, and on the source code of [codex-action](https://github.com/openai/codex-action). For Cursor, they are based on the Grok Build documentation for [permissions.json](https://docs.grok.com/build/agents-window/reference/permissions), [sandbox.json](https://docs.grok.com/build/agents-window/reference/sandbox), [run modes](https://docs.grok.com/build/agents-window/agent/security/run-modes), [hooks](https://docs.grok.com/build/agents-window/hooks), [worktrees](https://docs.grok.com/build/agents-window/configuration/worktrees) and [cloud agents](https://docs.grok.com/build/agents-window/cloud-agent/setup). That documentation no longer describes the permissions of `cursor-agent`, so its rules are based on the code of version 2026.12.15. For Gemini CLI, they are based on the documentation for [settings](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) and the [policy engine](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md), on the source code and the behavior of version 0.74.1, and on the source code of [run-gemini-cli](https://github.com/google-github-actions/run-gemini-cli). For Antigravity, they are based on the documentation for [permissions](https://antigravity.google/docs/permissions), [hooks](https://antigravity.google/docs/hooks), [MCP](https://antigravity.google/docs/mcp), [customization discovery](https://antigravity.google/docs/customization-discovery), [workspace trust](https://antigravity.google/docs/workspace-trust) and [remote agents](https://antigravity.google/docs/remote-agents), and on the behavior of `agy` 1.6.2. All of them as of December 2026. The behavior of Copilot CLI, Codex, Gemini CLI and `agy` was checked by running the four programs on Linux with a simulated model; `agy` ran only in headless mode and with an API key, so its auto mode, its sandbox and its question about trust come from the documentation; for `cursor-agent`, the parts of the program that load and apply the permissions were run on their own, without an account, so no complete session was tested. The rules for VS Code, the cloud agents, codex-action, run-gemini-cli, the remote agents of Gemini CLI, and the Cursor and Antigravity applications come only from documentation and source code.

agent-guard was checked by running Claude Code 2.1.352 and opencode 2.6.7 with a simulated model, on Linux without network and on macOS 15 and 26. The question of the guard was answered in an interactive session of Claude Code.

## License

[GPL-3.0](LICENSE)
