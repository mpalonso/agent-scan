# Roadmap

[Back to the README](../README.md)

Where agent-scan is going. This is a direction, not a promise: there are no dates, and the order can change. What each version really brought is in the [changelog](../CHANGELOG.md).

## Where it is today

- **The scanner** analyzes the permissions of seven agents, on Linux, macOS and Windows, and in GitHub Actions.
- **agent-guard** protects Claude Code and opencode. It is experimental, and on Windows it protects less.

## Next: a guard you can rely on

The goal is to stop calling agent-guard experimental. Before that:

- Use it every day in real projects, and correct the harmless commands that it stops.
- Try it on an everyday Mac, with System Integrity Protection on, on Intel and with Docker Desktop.
- Try it on Windows with a Microsoft account and with Docker.
- Close as many as possible of the [ways around it on Windows](agent-guard.md#on-windows). Some may have no solution without an administrator; those will stay documented.

## Later: detect more malicious instructions

- Detect more orders that look like normal work. [Most of them get through today](malicious-instructions.md#how-many-it-detects).
- Keep measuring with public collections that were not used to write the rules, and publish the figures also when they are bad.
- Do it without more false alarms: a report full of them is not read.

## Always: keep up with the agents

Agents change their permissions and their files often. A rule that was right can stop being right, so each agent has to be checked again with its new versions. [Where the rules come from](development.md#where-the-rules-come-from) says which version each one was checked with.

## Towards 1.0

Until 1.0, a new minor version can add rules or change their severity. Version 1.0 would mean that:

- The names of the rules, the options and the report formats are stable.
- agent-guard is no longer experimental, or is clearly kept apart from what is stable.

## What depends on others

- opencode loads the plugins that change its terminal interface [without looking at any rule](agent-guard.md#what-it-does-not-stop). The guard cannot stop them unless opencode changes that.
- Apple marks `sandbox-exec`, which the guard uses on macOS, as deprecated. If it disappears, the guard will need another way to hide the secrets there.

## What will not change

- The scanner only reads: it does not execute what it analyzes and does not use the network.
- The guard never approves an action.
- What is not detected or not tested is written down.
