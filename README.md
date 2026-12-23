# agent-scan

**See what an AI agent can do in your repository, which secrets it can reach, and how they could leak.**

Coding agents such as Claude Code, Copilot or Cursor read your files, run commands and open websites. A few lines of configuration decide whether a stranger can use that to take your data. agent-scan reads that configuration and tells you.

![Secrets, content from third parties and an open way out: with all three, a stranger can take your data](docs/images/risk.svg)

There are two programs here, and each one works without the other:

| | What it does | When |
|---|---|---|
| **agent-scan** | Analyzes the repository and reports the risks, with a fix for each one | Before you open a project, and in each pull request |
| **[agent-guard](#agent-guard)** (experimental) | Stops Claude Code and opencode before they read or leak a secret | While the agent works |

## Try it

You need Python 3.9 or later, on Linux, macOS or Windows. Before Python 3.11, install `tomli` too if you use Codex.

```bash
git clone https://github.com/mpalonso/agent-scan
cd agent-scan
python3 -m pip install pyyaml              # to analyze workflows
python3 agent_scan.py examples/vulnerable  # an example with everything wrong
python3 agent_scan.py /path/to/your/repo
```

![The scanner finds 23 critical risks in the vulnerable example and none in the secure one](docs/images/scan.gif)

The scanner only reads files. It never executes what it analyzes, never uses the network and redacts the secrets it finds.

## Read the report

First, what each agent can do:

| State | Meaning |
|---|---|
| **ALLOWED** | The agent does it without asking |
| **REVIEWED** | An automatic reviewer decides |
| **ASKS** | It asks you first |
| **BLOCKED** | It cannot do it |

Then, each risk with its file, its line and how to fix it. [Rules and risk](docs/rules.md) explains what the rules look for and which NIST SP 800-53 controls they relate to.

Useful options:

```bash
python3 agent_scan.py . --include-user      # also reads your personal configuration
python3 agent_scan.py . --new-since main    # only what your folder adds to main; this one runs git
python3 agent_scan.py . --fail-on high      # exits with an error on high or critical risk
python3 agent_scan.py . --output sarif=report.sarif --output markdown=report.md
```

<details>
<summary>Exit codes</summary>

| Code | Meaning |
|---|---|
| 0 | No findings at the `--fail-on` level, or the option was not used |
| 1 | At least one finding at that level or above |
| 2 | Invalid arguments, or the commit of `--new-since` is not available |
| 3 | With `--fail-on`: no findings at that level, but some file could not be analyzed |

</details>

## Check each pull request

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

Replace `COMMIT_SHA` with the [SHA of the version](docs/github-actions.md#versions). The report appears in the job summary. If the repository already has findings, [`new-only`](docs/github-actions.md#only-what-a-pull-request-adds) reports only what the pull request adds.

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

If the scanner finds an agent whose permissions it does not analyze, the report says so, and then a clean result says little about that agent. [What it reads from each agent](docs/agents.md) has the files and the particularities of each one.

## agent-guard

An optional program that checks each action of Claude Code and opencode before it happens. It never approves anything: it only adds limits to the permissions you already have.

![What the guard does with four commands: it blocks the one that sends .env, asks about the one that reads it, and runs the other two in a sandbox](docs/images/guard.svg)

```bash
python3 agent_guard.py install     # shows what it will write and asks first
python3 agent_guard.py check       # tries it on a made-up secret; run it in your own terminal
python3 agent_guard.py uninstall
```

> [!WARNING]
> **It is experimental: use it as one more barrier, not as the only one.** It has had little daily use, and it can stop harmless commands: `gh`, Docker and programs that read `.env` need [your permission](docs/agent-guard.md#commands-that-need-a-secret).

| System | Hides the secrets from commands |
|---|---|
| Linux | Yes, with [bubblewrap](https://github.com/containers/bubblewrap). Without it, the guard only reads the text of each action, which is easy to get around |
| macOS | Yes, with [limits](docs/agent-guard.md#on-macos). Tried only on machines of GitHub Actions |
| Windows | Only from ordinary commands: **7 of the 41 ways to read a secret that we tried on Windows 10 and 11 got through**. It also [changes the permissions of your files with secrets](docs/agent-guard.md#on-windows) |

A repository can also turn the guard off until you [protect it](docs/agent-guard.md#repositories-that-turn-it-off). Read [what it does not stop](docs/agent-guard.md#what-it-does-not-stop) before you rely on it.

## Before you trust a clean report

"No findings" does not mean that the agent is safe:

- The scanner reads configuration. It cannot see what a program or an MCP server does inside, or the settings of your organization.
- **It does not detect most malicious instructions that look like normal work.** It looks for known wordings, and [the figures](docs/malicious-instructions.md#how-many-it-detects) show how many get through.
- What it could not analyze is in the report as not analyzed, never as clean.

[Limits of the scanner](docs/limits.md) has the full list, agent by agent.

## Documentation

| Page | What it has |
|---|---|
| [Rules and risk](docs/rules.md) | How risk is rated, what is checked, exceptions and the NIST SP 800-53 mapping |
| [What it reads from each agent](docs/agents.md) | Files, and how Copilot, Codex, Cursor, Gemini CLI and Antigravity differ |
| [GitHub Actions](docs/github-actions.md) | Options, only what a pull request adds, and how to pin a version |
| [Malicious instructions](docs/malicious-instructions.md) | What the `INS-*` rules detect, measured, and what they miss |
| [agent-guard](docs/agent-guard.md) | Requirements, each system, commands that need a secret, and what it does not stop |
| [Limits of the scanner](docs/limits.md) | What it cannot see |
| [Development](docs/development.md) | Tests, where the rules come from, and how to release a version |
| [Roadmap](docs/roadmap.md) | Where the project is going |
| [Changelog](CHANGELOG.md) | What changed in each version |

## License

[GPL-3.0](LICENSE)
