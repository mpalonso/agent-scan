# agent-guard

[Back to the README](../README.md)

`agent_guard.py` is a separate program that stops Claude Code and opencode while they work, before they read or leak a secret. It is optional, and the scanner does not need it. It never approves an action: it only adds limits to the permissions you already have.

**It is experimental.** It is new, and it has had little daily use. On macOS and Windows it has only been tried on the machines of GitHub Actions, and on Windows it protects less. It can stop harmless commands, and there are [ways around it](#what-it-does-not-stop). Use it as one more barrier, not as the only one.

Jump to: [What it stops](#what-it-stops) · [Each system](#protection-on-each-system) · [macOS](#on-macos) · [Windows](#on-windows) · [Commands that need a secret](#commands-that-need-a-secret) · [What it does not stop](#what-it-does-not-stop)

## Install

```bash
python3 agent_guard.py install     # shows the files it will write and asks before writing them
python3 agent_guard.py check       # tries the installed guard on a made-up secret; run it in your own terminal
python3 agent_guard.py uninstall   # removes only what it added
```

It needs Python 3.9 or later, Claude Code 2.1.295 or later, and opencode 2 or later. Hiding the secrets also needs macOS, Windows with Git Bash, or Linux with [bubblewrap](https://github.com/containers/bubblewrap) (`sudo apt install bubblewrap`). It installs in your home folder, for every project. Restart the agents afterwards.

## What it stops

![What the guard does with four commands: it blocks the one that sends .env, asks about the one that reads it, and runs the other two in a sandbox](images/guard.svg)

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

## Protection on each system

| System | Reads each action | Hides the secrets |
|---|---|---|
| Linux with bubblewrap | Yes | Yes |
| Linux without bubblewrap | Yes | **No** |
| macOS | Yes | Yes, see [its limits](#on-macos) |
| Windows | Yes | Only from ordinary commands, see [its limits](#on-windows) |

Where the secrets are not hidden, the guard only reads the text of each action. That stops mistakes, not an agent that insists: a variable, a script or base64 are enough to get around it. In our first tests, 6 of 13 ways to send `.env` got through. That is why `install` refuses to continue there unless you add `--text-only`, and `check` reports it as `LIMITED`. What this document says about the sandbox does not apply there.

## On macOS

The sandbox is `sandbox-exec`, which comes with macOS. Apple marks it as deprecated and does not support its use by other programs, so an update can change it without notice. If it stops working, commands do not run; they never run without protection.

- `sudo`, `top` and other programs that change of user do not work, and neither does `git gc` if the history has secrets. `swift build` needs `--disable-sandbox`, because a sandbox cannot start another.
- The simulators of Xcode, signing with a certificate of the keychain and `open` do not work.
- The sandbox of Claude Code (`/sandbox`) cannot be on at the same time: no command runs. Use only one of the two.
- Each command takes about 0.2 seconds more, and about 1 second with 2000 files with secrets.
- It was tried on macOS 15 and 26 with Apple silicon, on machines of GitHub Actions, which have System Integrity Protection turned off. It has not been tried on an everyday Mac, on Intel, or with Docker Desktop.

List in [`allow`](#commands-that-need-a-secret) the commands that you need outside the sandbox.

## On Windows

Windows has no sandbox that works for this without an administrator. The guard starts each command without a group that all your programs have, and changes the permissions of the files with secrets so that they only open for who has that group. Your editor and the agent itself open them as before.

**This stops ordinary commands, not an agent that looks for a way around.** A command can still ask a program that is outside to open the file. On Windows 10 and 11, 7 of the 41 ways to read a secret that we tried got through. They use:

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

## Commands that need a secret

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

## Repositories that turn it off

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

## What it does not stop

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
