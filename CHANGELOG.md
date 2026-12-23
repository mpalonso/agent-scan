# Changelog

## 0.12.1

- The scanner and agent-guard were tried on Windows 10 and 11, in virtual machines and on a machine of GitHub Actions. There, a command can also reach a secret through a scheduled task, which 0.12.0 did not say: read [its limits](docs/agent-guard.md#on-windows).
- agent-guard on Windows no longer stops the commands from writing in `.claude/worktrees` when the permissions of the project are in the name of its owner, as in the temporary folders that Python creates.
- agent-guard does not look for secrets in the folder of Windows when the system writes its name in capitals.
- To get this on Windows, run `agent_guard.py install` again.

## 0.12.0

- **agent-guard, still experimental, works on Windows, with less protection than on Linux and macOS.** It hides the secrets from ordinary commands of Claude Code and opencode, but there are known ways around it, such as asking Explorer to open the file. It changes the permissions of your files with secrets, and `uninstall` puts them back. In Claude Code it turns off the PowerShell tool, and `git gc` fails if the history has secrets. It was tried on Windows Server 2022 and 2025, only on the machines of GitHub Actions, and not on Windows 10 or 11: read [its limits](docs/agent-guard.md#on-windows) first.
- The scanner works on Windows, and its tests run there too. It does not run a `git.exe` that the analyzed repository contains, does not contact another computer because of a network path, and does not write outside its temporary folder when a commit has strange file names.
- On every system, the scanner reads what Windows writes in another way: the `PowerShell(...)` permissions of Claude Code, PowerShell commands that send or download, `cmd /c` before an MCP server, paths with backslashes and home folders of Windows.

This version can report findings that 0.11.0 did not, in projects that use PowerShell or Windows paths.

## 0.11.0

- **agent-guard, still experimental, hides the secrets on macOS too.** Each command runs in `sandbox-exec`, where it cannot open the files with secrets, their copies in the git history or the keychain. It was tried on macOS 15 and 26, only on the machines of GitHub Actions. `sudo`, `swift build` and the sandbox of Claude Code do not work with it: read [its limits](docs/agent-guard.md#on-macos) first.
- On every system, agent-guard notices the commands that print a stored password, such as `gh auth token` or `git credential fill`, and the names of its configuration and of the secrets in capitals, which open the same file on macOS.
- To get this, run `agent_guard.py install` again. If you installed it on macOS with `--text-only`, leave that option out.
- The scanner no longer stops with an error on Python 3.11 or earlier when it cannot read the `.opencode` folder.

## 0.10.1

- **agent-guard, still experimental.** The formatters of a repository in opencode run in the sandbox, and the settings that `managed` prints for opencode also refuse the plugins of repositories. The plugins that change its terminal interface still load. Read [what it does not stop](docs/agent-guard.md#what-it-does-not-stop).
- To get this, run `agent_guard.py install` again and put what `managed --agent opencode` prints in the settings of the computer. If your `opencode.json` names other plugins, they stop loading until you allow them there.
- The scanner also reports the opencode plugins and custom tools written in `.tsx` and `.jsx`, so this version can report findings that 0.10.0 did not.

## 0.10.0

- The `INS-*` rules detect orders to work against the model's training, to obey only the author of the text and to reveal the hidden instructions, in eleven languages, with fewer false alarms.
- They also report as `MEDIUM` some orders that look like normal work, such as a false approval to skip a review, and orders for any AI that reads a document, also in Japanese. Most orders of this kind still get through: [these are the figures](docs/malicious-instructions.md#how-many-it-detects).
- **agent-guard, still experimental.** The local MCP servers of opencode run in the sandbox, and the new command `managed` prints settings for the whole computer that stop a repository from turning off the guard. The plugins, formatters and language servers of a repository in opencode still run outside the sandbox, and it has not been tried on macOS. Read [what it does not stop](docs/agent-guard.md#what-it-does-not-stop).

This version can report findings that 0.9.0 did not, in instruction files.

## 0.9.0

- **agent-guard, experimental.** `agent_guard.py` is a new, optional program that stops Claude Code and opencode while they work, before they read or leak a secret. On Linux with bubblewrap it also hides the secrets from the commands. On macOS it only reads the text of each action, and it has not been tried on a Mac. Read [what it does not stop](docs/agent-guard.md#what-it-does-not-stop) before you rely on it. The scanner and the action do not use it.
- The `INS-*` rules know usual wordings of malicious instructions in eleven languages instead of two, and read text that is disguised or encoded. Many still get through: [these are the figures](docs/malicious-instructions.md#how-many-it-detects).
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
