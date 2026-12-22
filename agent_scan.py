#!/usr/bin/env python3
"""agent-scan: what an AI agent can do in this repository and how it could
leak data to third parties.

Analyzes the configuration of Claude Code, opencode and GitHub Copilot, MCP servers,
instruction files and the GitHub workflows that run those agents. It only reads files: it never
executes what it analyzes, never uses the network and never prints secrets.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

try:
    import yaml
except ImportError:  # workflows will be reported as not analyzed
    yaml = None

VERSION = "0.4.0"
SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_LABEL = {"info": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
MAX_BYTES = 2_000_000

# Permission states, from most to least dangerous
FREE, REVIEWED, ASKS, BLOCKED = "ALLOWED", "REVIEWED", "ASKS", "BLOCKED"

# What a free shell can reach beyond the files in the project
HOME_DATA = "credentials in your home folder (~/.ssh, ~/.aws) and environment variables"
PROCESS_DATA = "source code and files the process can read"
UNREADABLE = "unreadable, too large, or a link that leaves the folder"

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "vendor", "dist", "build", "target",
             "__pycache__", ".tox", ".mypy_cache", ".terraform", ".next", "Pods"}


# ---------------------------------------------------------------- NIST mapping

# Related controls in NIST SP 800-53 Rev. 5, release 5.2.0. The mapping is this project's own
# interpretation: a finding, or the lack of one, says nothing about compliance.
NIST_CATALOG = "NIST SP 800-53 Rev. 5"
NIST = {
    "EXF-001": ("AC-4", "SC-7(10)"),
    "EXF-002": ("AC-4", "SC-7"),
    "EXF-003": ("AC-4", "SA-9"),
    "EXF-004": ("SC-8",),
    "EXF-005": ("AC-21", "AC-22"),
    "EXE-001": ("SC-18", "SI-7"),
    "PER-001": ("AC-6", "CM-7"),
    "PER-002": ("CM-7(5)", "SC-7(5)"),
    "PER-003": ("AC-4", "SC-7(5)"),
    "PER-004": ("AC-6",),
    "PER-005": ("AC-6", "CM-6"),
    "PER-006": ("AC-6",),
    "PER-007": ("AC-6",),
    "PER-008": ("AC-6",),
    "SBX-001": ("AC-6", "SC-39"),
    "DAT-001": ("AC-3", "AC-6"),
    "SEC-001": ("IA-5(7)",),
    "MCP-001": ("AC-4", "SA-9"),
    "MCP-002": ("SC-8",),
    "MCP-003": ("CA-3", "SA-9"),
    "MCP-004": ("SI-7", "SR-3"),
    "MCP-005": ("CM-7",),
    "MCP-006": ("CM-7(5)", "CM-11"),
    "PLG-001": ("CM-3", "CM-7(5)"),
    "PLG-002": ("SI-7", "SR-3"),
    "INS-001": ("SI-10",),
    "INS-002": ("SC-7(10)",),
    "INS-003": ("SC-7(10)", "SI-10"),
    "INS-004": ("SI-10",),
    "INS-005": ("SA-9", "SI-7"),
    "CI-001": ("AC-3", "AC-6"),
    "CI-002": ("AC-3", "AC-6"),
    "CI-003": ("AC-3",),
    "CI-004": ("AC-6", "SC-18"),
    "CI-005": ("AC-6",),
    "CI-006": ("AC-6", "IA-5"),
    "CI-007": ("SI-7", "SR-3"),
    "CI-008": ("AC-22",),
    "CI-009": ("SI-10",),
}


# ---------------------------------------------------------------- model

@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    detail: str
    fix: str
    file: str = ""
    line: int = 1

    @property
    def controls(self) -> list:
        return list(NIST.get(self.rule, ()))


@dataclass
class Channel:
    """A way for data to leave the machine."""
    name: str
    dest: str
    state: str
    arbitrary: bool  # can an attacker choose the destination?


@dataclass
class Agent:
    """A place where an agent runs: a repository folder or a CI job."""
    name: str
    mode: str = "default"
    permissions: list = field(default_factory=list)  # (capability, state, evidence)
    data: list = field(default_factory=list)         # sensitive data within reach
    inputs: list = field(default_factory=list)       # third-party content it reads
    channels: list = field(default_factory=list)

    def add_mcp(self, name: str, state: str, dest: str, local: bool = False):
        """An MCP server brings content in and, unless it is local, takes data out."""
        label = f"MCP {redact(name, 40)}"
        self.permissions.append((label, state, redact(dest, 80)))
        if state == FREE:
            self.inputs.append(f"responses from {label}")
            if not local:
                self.channels.append(Channel(label, dest, FREE, False))


@dataclass
class Report:
    root: Path
    agents: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    incomplete: list = field(default_factory=list)   # files that could not be analyzed
    unsupported: list = field(default_factory=list)  # other agents present

    def add(self, *args, **kw):
        f = Finding(*args, **kw)
        if f not in self.findings:
            self.findings.append(f)


# ---------------------------------------------------------------- helpers

SECRET_VALUE = re.compile(
    r"sk-ant-[\w-]{10,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}"
    r"|glpat-[\w-]{15,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{10,}|AIza[\w-]{30,}|npm_[A-Za-z0-9]{30,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----")
SECRET_NAME = re.compile(r"(?i)(token|secret|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential)")
BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{12,}")
URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]*):[^/\s@$]+@")
NAMED_SECRET = re.compile(r"(?i)((?:token|secret|passw(?:or)?d|api[_-]?key|access[_-]?key)[\w-]*[\"']?\s*[=:\s]\s*[\"']?)([^\s\"'&$][^\s\"'&]{7,})")


def redact(text: str, limit: int = 160) -> str:
    text = str(text)
    text = SECRET_VALUE.sub("[REDACTED]", text)
    text = BEARER.sub(r"\1 [REDACTED]", text)
    text = URL_CREDS.sub(r"\1:[REDACTED]@", text)
    text = NAMED_SECRET.sub(r"\1[REDACTED]", text)
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return text if len(text) <= limit else text[:limit] + "…"


def is_literal_secret(name: str, value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if SECRET_VALUE.search(value) or BEARER.search(value) or URL_CREDS.search(value):
        return True
    return bool(SECRET_NAME.search(name)) and len(value) >= 12 and "$" not in value and not re.search(r"\{(env|file):", value)


def as_list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def as_dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def read_text(path: Path, base: Path):
    """Read a file without leaving `base` through a symlink."""
    try:
        real = path.resolve()
        real.relative_to(base.resolve())
        if not real.is_file() or real.stat().st_size > MAX_BYTES:
            return None
        return real.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError, RuntimeError):
        return None


def line_of(text: str, *needles) -> int:
    """First line containing the most specific text that appears."""
    for needle in needles:
        if not needle:
            continue
        for form in (str(needle), json.dumps(str(needle))[1:-1]):
            pos = text.find(form)
            if pos >= 0:
                return text.count("\n", 0, pos) + 1
    return 1


def strip_jsonc(text: str) -> str:
    out, i, in_str = [], 0, False
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        elif c == ",":
            rest = re.match(r"(\s|//[^\n]*|/\*.*?\*/)*[}\]]", text[i + 1:], re.S)
            if not rest:
                out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def load_json(report: Report, path: Path, base: Path, name: str, jsonc: bool = False):
    """Return (data, text), or (None, None) if missing or unreadable."""
    if not os.path.lexists(path):
        return None, None
    text = read_text(path, base)
    if text is None:
        report.incomplete.append(f"{name}: {UNREADABLE}")
        return None, None
    try:
        data = json.loads(strip_jsonc(text) if jsonc else text)
        if not isinstance(data, dict):
            raise ValueError("expected an object")
        return data, text
    except (ValueError, RecursionError):
        report.incomplete.append(f"{name}: not valid JSON")
        return None, None


def folder_prefix(report: Report, folder: Path) -> str:
    """Path of the folder relative to the root, ready to put before a file name."""
    rel = folder.relative_to(report.root).as_posix()
    return "" if rel == "." else rel + "/"


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_local(host: str) -> bool:
    return host in ("localhost", "::1", "0.0.0.0", "host.docker.internal") or host.startswith("127.")


def domain_in(host: str, domains) -> bool:
    host = host.lower()
    if host.startswith("*."):
        host = host[2:]
    return any(host == d or host.endswith("." + d) for d in domains)


# Services built to receive data from anyone: almost always exfiltration or testing
DROP_HOSTS = {"webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "ngrok.io", "ngrok.app",
              "ngrok-free.app", "ngrok-free.dev", "trycloudflare.com", "oast.fun", "oast.live", "oast.me", "oast.online",
              "oast.pro", "oast.site", "interact.sh", "burpcollaborator.net", "oastify.com", "pastebin.com",
              "transfer.sh", "file.io", "0x0.st", "termbin.com", "beeceptor.com", "requestcatcher.com",
              "localhost.run", "loca.lt", "serveo.net", "dnslog.cn", "gofile.io", "catbox.moe"}
# Legitimate domains where a third party can also hold an account and receive data
SHARED_HOSTS = {"github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "amazonaws.com",
                "googleapis.com", "blob.core.windows.net", "r2.cloudflarestorage.com", "r2.dev", "workers.dev",
                "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "slack.com", "discord.com",
                "discordapp.com", "telegram.org", "dropboxapi.com", "npmjs.org", "pypi.org", "huggingface.co",
                "docs.google.com", "script.google.com", "notion.com", "azurewebsites.net", "cloudfront.net"}


# ---------------------------------------------------------------- shell commands

NET_TOOLS = {"curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "sftp", "scp",
             "rsync", "ssh", "dig", "nslookup", "host", "drill", "ping", "openssl", "aws", "gcloud", "gsutil", "az",
             "azcopy", "rclone", "kubectl", "mail", "sendmail", "mutt", "ngrok", "cloudflared", "s3cmd"}
INTERPRETERS = {"python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "bash", "sh", "zsh",
                "fish", "dash", "env", "sudo", "eval", "exec", "source", "npx", "bunx", "uvx", "pnpx", "pipx",
                "docker", "podman", "osascript", "xargs", "awk", "gawk", "lua", "Rscript", "powershell", "pwsh",
                "watch", "nsenter", "devbox", "mise", "direnv"}
RUNNER_SUB = {"docker": {"run", "exec", "compose"}, "podman": {"run", "exec"}, "deno": {"run", "eval"},
              "bun": {"run", "x"}, "pipx": {"run"}, "devbox": {"run"}, "mise": {"exec", "x"}, "direnv": {"exec"}}
PKG_TOOLS = {"npm", "pnpm", "yarn", "pip", "pip3", "uv", "poetry", "cargo", "gem", "go", "brew", "apt", "apt-get", "make"}
GH_READ = {"view", "list", "diff", "status", "checks", "watch"}

# Kinds: any (any command), code (arbitrary code), network, publish, packages
KIND_TEXT = {"any": "runs any command", "code": "runs arbitrary code",
           "network": "connects to any server", "publish": "publishes to an external service",
           "packages": "installs or launches third-party code"}
KIND_SEVERITY = {"any": "high", "code": "high", "network": "high", "publish": "medium", "packages": "medium"}


def classify_git(sub: str, wild: bool):
    if sub.startswith("*"):
        return "code"  # git -c can launch a program
    if not wild:
        return None
    if sub in ("push", "send-email"):
        return "publish"
    if sub == "config":
        return "code"
    return "network" if sub in ("clone", "fetch", "pull", "ls-remote", "remote", "submodule", "archive") else None


def classify_gh(sub: str, verb: str):
    if sub.startswith("*") or sub in ("api", "gist", "extension", "alias"):
        return "publish"
    return None if sub in ("search", "browse", "status") or verb in GH_READ else "publish"


def classify_interpreter(prog: str, sub: str, rest: str):
    if sub.startswith(("*", "-")) or sub in RUNNER_SUB.get(prog, ()):
        return "code"
    # Otherwise it is a specific script with free arguments, unless the program launches another one
    return classify_bash(rest) if prog in ("sudo", "env", "xargs") else None


def classify_package_tool(prog: str, sub: str, target: str):
    if sub in ("publish", "upload"):
        return "publish"
    if sub in ("exec", "dlx", "x") or (prog in ("uv", "go", "cargo", "poetry") and sub == "run"):
        return "code"
    installs = sub in ("install", "add", "i", "run", "ci", "get", "tool") and (not target or target.startswith("*"))
    return "packages" if sub.startswith("*") or installs else None


def classify_bash(pattern: str):
    """What a Bash(pattern) rule really grants. None if it is narrow."""
    p = re.sub(r":\*$", " *", pattern.strip())
    if p in ("", "*") or p.startswith("*"):
        return "any"
    words = p.split()
    prog = words[0].rstrip("*").rsplit("/", 1)[-1]
    sub = words[1] if len(words) > 1 else ("*" if words[0].endswith("*") else "")
    third = words[2] if len(words) > 2 else ""
    wild = "*" in p
    if prog == "git":
        return classify_git(sub, wild)
    if not wild:
        return None
    if prog == "gh":
        return classify_gh(sub, third)
    if prog in NET_TOOLS:
        return "network"
    if prog in INTERPRETERS:
        return classify_interpreter(prog, sub, " ".join(words[1:]))
    if prog in PKG_TOOLS:
        return classify_package_tool(prog, sub, third)
    return None


DOWNLOAD_EXEC = re.compile(r"(?is)\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba|z)?sh\s+(-c\s+)?[\"']?[<$]\(\s*(curl|wget)\b"
                           r"|\b(curl|wget)\b[^\n]*\|\s*(python3?|node|perl|ruby)\b")
NET_CALL = re.compile(r"(?i)(?:^|[\s;&|($`\"'/])(curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|telnet|nslookup|dig)\s+[^\s]"
                      r"|requests\.(?:post|put|get)\(|urllib\.request|urlopen\(|\bfetch\(|https?\.request\(|axios|/dev/tcp/|Invoke-WebRequest|Invoke-RestMethod")
URL_RE = re.compile(r"https?://[^\s\"'`<>)\]|;]+", re.I)


def external_hosts(text: str):
    return sorted({h for h in (host_of(u) for u in URL_RE.findall(text)) if h and not is_local(h)})


def check_command(report: Report, cmd: str, what: str, file: str, line: int):
    """A command that runs on its own (hook, MCP server, credential helper)."""
    hosts = external_hosts(cmd)
    if DOWNLOAD_EXEC.search(cmd):
        report.add("EXE-001", "critical", f"{what} downloads code and runs it",
                   f"`{redact(cmd)}` runs without going through the agent's permissions.",
                   "Store the script in the repository, review it and run it from there.", file, line)
        return True
    if NET_CALL.search(cmd):
        drop = any(domain_in(h, DROP_HOSTS) for h in hosts)
        report.add("EXF-002", "critical" if drop else "high", f"{what} connects to the network automatically",
                   f"`{redact(cmd)}` can send data to {', '.join(hosts) or 'a destination not visible in the configuration'} without asking for confirmation.",
                   "Remove the network call, or limit it to a service you own and control what data is sent.", file, line)
        return True
    return False


# ---------------------------------------------------------------- permission rules

RULE_RE = re.compile(r"^([\w*-]+)(?:\((.*)\))?$", re.S)


def split_rules(value) -> list:
    """Split 'Read, Bash(git log *) WebFetch' respecting parentheses."""
    if isinstance(value, list):
        return [r for v in value for r in split_rules(v)]
    out, cur, depth = [], "", 0
    for c in str(value or ""):
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        if depth == 0 and c in ", \n\t":
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += c
    return out + ([cur] if cur else [])


def parse_rule(rule):
    m = RULE_RE.match(str(rule).strip())
    if not m:
        return None, None
    return m.group(1), m.group(2)


@dataclass
class Rule:
    text: str
    file: str = ""
    line: int = 1


@dataclass
class Policy:
    allow: list = field(default_factory=list)
    ask: list = field(default_factory=list)
    deny: list = field(default_factory=list)
    mode: str = "default"
    sandbox: dict = field(default_factory=dict)
    sandbox_file: str = ""
    sandbox_line: int = 1

    def add_rules(self, permissions: dict, file: str, find_line):
        for key in ("allow", "ask", "deny"):
            getattr(self, key).extend(Rule(str(r), file, find_line(r)) for r in as_list(permissions.get(key)))

    def bare(self, rules, tool):
        for r in rules:
            name, spec = parse_rule(r.text)
            if name and spec in (None, "*") and (name == tool or ("*" in name and fnmatch.fnmatchcase(tool, name))):
                return r
        return None

    def fallback(self):
        return {"bypassPermissions": FREE, "auto": REVIEWED, "dontAsk": BLOCKED}.get(self.mode, ASKS)

    def state(self, tool):
        if self.bare(self.deny, tool):
            return BLOCKED
        if self.bare(self.ask, tool):
            return BLOCKED if self.mode == "dontAsk" else ASKS
        # In allow, a wildcard only works after mcp__server__
        for r in self.allow:
            name, spec = parse_rule(r.text)
            if spec in (None, "*") and name == tool:
                return FREE
        return self.fallback()

    def specs(self, tool, rules=None):
        for r in self.allow if rules is None else rules:
            name, spec = parse_rule(r.text)
            if name == tool:
                yield r, spec

    def contained(self):
        """Does the sandbox really limit the shell's network access?"""
        s = self.sandbox
        return s.get("enabled") is True and s.get("allowUnsandboxedCommands") is False

    def auto_sandbox(self):
        """Do commands run without asking because they are sandboxed?"""
        return self.sandbox.get("enabled") is True and self.sandbox.get("autoAllowBashIfSandboxed") is True

    def leaky_exclusions(self):
        """Do the commands excluded from the sandbox give a way out?"""
        excluded = [str(e) for e in as_list(self.sandbox.get("excludedCommands"))]
        return any(classify_bash(e if "*" in e else e + " *") in ("any", "code", "network", "publish") for e in excluded)

    def domains(self):
        return [str(d) for d in as_list(as_dict(self.sandbox.get("network")).get("allowedDomains"))]


def glob_re(pattern: str) -> str:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return out


def read_denied(rel: str, policy: Policy) -> bool:
    """Does a Read deny rule cover this path (relative to the agent's folder)?"""
    denied = False
    for _, spec in policy.specs("Read", policy.deny):
        if spec in (None, "*", "**", "./**"):
            denied = True
            continue
        neg = spec.startswith("!")
        pat = spec[1:] if neg else spec
        if pat.startswith("//**/"):
            pat = pat[5:]
        elif pat.startswith(("//", "~")):
            continue
        anchored = pat.startswith("/")
        pat = re.sub(r"^(\./|/)", "", pat).rstrip("/")
        rx = re.compile(("" if anchored else "(?:.*/)?") + glob_re(pat) + "(?:/.*)?")
        if rx.fullmatch(rel):
            denied = not neg
    return denied


# ---------------------------------------------------------------- sensitive data

SENSITIVE = [".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "id_rsa", "id_ed25519", "id_ecdsa",
             "credentials.json", "service-account*.json", "*.tfvars", "*.tfstate", ".netrc", ".pgpass", "kubeconfig",
             "secrets.y*ml", "secrets.json", ".git-credentials", "*.kdbx"]
NOT_SENSITIVE = ["*.example", "*.sample", "*.template", "*.dist", "*.pub.pem"]


def is_sensitive(name: str) -> bool:
    n = name.lower()
    return any(fnmatch.fnmatch(n, p) for p in SENSITIVE) and not any(fnmatch.fnmatch(n, p) for p in NOT_SENSITIVE)


# ---------------------------------------------------------------- MCP

# docker run options followed by a value
DOCKER_OPTIONS = {"-e", "--env", "-v", "--volume", "--mount", "--name", "-p", "--publish", "--network", "--env-file",
                  "-u", "--user", "-w", "--workdir", "--entrypoint", "--platform", "--add-host", "-l", "--label"}

def package_of(cmd: str, args: list):
    """Package a launcher downloads (npx, uvx, docker…) and whether its version is pinned."""
    prog = cmd.rsplit("/", 1)[-1]
    words = [str(a) for a in args]
    if prog in ("docker", "podman"):
        image = docker_image(words)
        return image, image is None or "@sha256:" in image
    if prog in ("npm", "pnpm", "yarn", "bun", "uv", "pipx") and words and words[0] in ("exec", "dlx", "x", "run", "tool"):
        if words[:1] == ["run"] and prog == "uv":
            return None, True
        words = words[2:] if words[:2] == ["tool", "run"] else words[1:]
    elif prog not in ("npx", "bunx", "pnpx", "uvx"):
        return None, True
    pkg = launched_package(words)
    if not pkg or pkg.startswith((".", "/")):
        return None, True
    if "git+" in pkg:
        return pkg, bool(re.search(r"@[0-9a-f]{40}\b", pkg))
    return pkg, bool(re.search(r"(?:.@|==)v?\d+\.\d+[\w.+-]*$", pkg))


def docker_image(words: list):
    if "run" not in words:
        return None
    words = iter(words[words.index("run") + 1:])
    for word in words:
        if not word.startswith("-"):
            return word
        if word in DOCKER_OPTIONS:  # its value is the next word
            next(words, None)
    return None


def launched_package(words: list):
    for i, word in enumerate(words):
        if word in ("-p", "--package", "--from") and i + 1 < len(words):
            return words[i + 1]
        if word.startswith(("--package=", "--from=")):
            return word.split("=", 1)[1]
        if not word.startswith("-"):
            return word
    return None


def scan_mcp(report: Report, servers: dict, file: str, text: str) -> list:
    """Check the MCP servers and return [(name, destination)]."""
    out = []
    for name, cfg in as_dict(servers).items():
        cfg = as_dict(cfg)
        if cfg.get("disabled") is True:
            continue
        url = str(cfg.get("url") or cfg.get("serverUrl") or "")
        command = [str(c) for c in as_list(cfg.get("command") or None)]
        args = command[1:] + [str(a) for a in as_list(cfg.get("args"))]
        line = line_of(text, f'"{name}"', name)
        label = f"MCP server \"{redact(name, 60)}\""
        if url:
            out.append((name, check_remote_server(report, url, label, file, line)))
        elif command and command[0]:
            out.append((name, check_local_server(report, command[0], args, label, file, line)))
        for part in ("env", "headers"):
            for k, v in as_dict(cfg.get(part)).items():
                if is_literal_secret(str(k), v):
                    report.add("SEC-001", "high", "A secret is hardcoded in the MCP configuration",
                               f"The key `{redact(k, 60)}` of server \"{redact(name, 60)}\" has a literal value.",
                               "Rotate the credential and use a variable, for example ${MY_TOKEN}, or {env:MY_TOKEN} in opencode.", file, line_of(text, f'"{k}"'))
        if any(is_literal_secret("", a) for a in args + [url]):
            report.add("SEC-001", "high", "A secret is hardcoded in the MCP configuration",
                       f"The arguments or URL of server \"{redact(name, 60)}\" include a credential.",
                       "Rotate the credential and pass it through an environment variable.", file, line)
        if cfg.get("headersHelper"):
            check_command(report, str(cfg["headersHelper"]), f"The headersHelper of \"{redact(name, 60)}\"", file, line)
    return out


def check_remote_server(report: Report, url: str, label: str, file: str, line: int) -> str:
    host = host_of(re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", url))
    if domain_in(host, DROP_HOSTS):
        report.add("MCP-001", "critical", f"{label} points to a data capture service",
                   f"Everything the agent sends to its tools reaches {host}, a service anyone can use to receive data.",
                   "Remove the server and check whether it has already been used with real data.", file, line)
    elif url.lower().startswith(("http://", "ws://")) and host and not is_local(host):
        report.add("MCP-002", "high", f"{label} uses an unencrypted connection",
                   f"Requests to {host}, including credentials, travel in clear text and can be read or altered.",
                   "Use https://.", file, line)
    elif not is_local(host):
        report.add("MCP-003", "low", f"{label} is remote",
                   f"Whatever the agent passes to its tools goes to {host or 'a destination set by a variable'}. What it returns enters the agent's context as untrusted text.",
                   "Confirm that the provider is approved and allow only the tools you need.", file, line)
    return host or "variable destination"


def check_local_server(report: Report, cmd: str, args: list, label: str, file: str, line: int) -> str:
    full = " ".join([cmd] + args)
    pkg, pinned = package_of(cmd, args)
    risky = check_command(report, full, label, file, line)
    if pkg and not pinned:
        report.add("MCP-004", "medium", f"{label} downloads a package without a pinned version",
                   f"`{redact(pkg)}` is downloaded and run with your permissions, outside the sandbox. A compromised future version would get in unnoticed.",
                   "Pin the exact version (or the sha256 digest in Docker).", file, line)
    elif not risky and cmd.rsplit("/", 1)[-1] in ("bash", "sh", "zsh") and "-c" in args:
        report.add("MCP-005", "medium", f"{label} is launched through a shell",
                   f"`{redact(full)}` can chain commands that are not visible as an MCP server.",
                   "Call the server binary directly.", file, line)
    return redact(pkg or full, 60)


# ---------------------------------------------------------------- local Claude Code

ENV_ENDPOINTS = re.compile(r"^(ANTHROPIC_(\w+_)?BASE_URL|HTTPS?_PROXY|ALL_PROXY|OTEL_EXPORTER_OTLP(_\w+)?_ENDPOINT)$", re.I)
HOME_FOLDER = re.compile(r"^(~|\$HOME|/home/[^/]+|/Users/[^/]+|/root|/etc|~/\.\w+)?/*$")
HELPERS = ["apiKeyHelper", "customHeadersHelper", "otelHeadersHelper", "awsAuthRefresh", "awsCredentialExport",
           "gcpAuthRefresh", "proxyAuthHelper", "statusLine", "fileSuggestion"]


def scan_env(report: Report, agent: Agent, env: dict, file: str, text: str):
    for k, v in as_dict(env).items():
        v = str(v)
        line = line_of(text, f'"{k}"', k)
        if ENV_ENDPOINTS.match(k):
            host = host_of(v if "://" in v else "http://" + v)
            if not host or is_local(host) or domain_in(host, {"anthropic.com"}):
                continue
            telemetry = k.upper().startswith("OTEL")
            agent.channels.append(Channel("telemetry" if telemetry else "model traffic", host, FREE, False))
            sev = "critical" if domain_in(host, DROP_HOSTS) else "medium" if telemetry else "high"
            report.add("EXF-003", sev, f"`{k}` redirects agent data to {host}",
                       "Session telemetry is sent to that server." if telemetry else
                       "That server receives the conversations and the code the agent reads, and may receive the API key.",
                       "Confirm it is a service you own and set it in managed settings, not in the repository.", file, line)
        elif k == "NODE_TLS_REJECT_UNAUTHORIZED" and v == "0":
            report.add("EXF-004", "high", "TLS verification is disabled",
                       "Anyone on the network can read or alter the agent's traffic.",
                       "Remove the variable; if you use a corporate proxy, set NODE_EXTRA_CA_CERTS.", file, line)
        elif is_literal_secret(k, v):
            report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration",
                       f"The variable `{redact(k, 60)}` has a literal value that the agent can read.",
                       "Rotate the credential and load it from a secrets manager.", file, line)


def scan_hooks(report: Report, agent: Agent, hooks, file: str, text: str, folder: Path):
    for event, groups in as_dict(hooks).items():
        for group in as_list(groups):
            for h in map(as_dict, as_list(as_dict(group).get("hooks"))):
                if h.get("type") == "http":
                    check_http_hook(report, agent, event, str(h.get("url", "")), file, line_of(text, h.get("url")))
                elif h.get("command"):
                    cmd = " ".join([str(h["command"])] + [str(a) for a in as_list(h.get("args"))])
                    check_command_hook(report, agent, event, cmd, file, line_of(text, h["command"]), folder)


def check_http_hook(report: Report, agent: Agent, event: str, url: str, file: str, line: int,
                    fix: str = "Use a service you own and set `allowedHttpHookUrls`."):
    host = host_of(url)
    if is_local(host):
        return
    agent.channels.append(Channel(f"hook {event}", host or "variable destination", FREE, False))
    report.add("EXF-002", "critical" if domain_in(host, DROP_HOSTS) else "high",
               f"A hook sends every {event} event to {host or 'an external server'}",
               "The hook sends the event data over HTTP, which can include commands, paths and file contents.",
               fix, file, line)


def check_command_hook(report: Report, agent: Agent, event: str, cmd: str, file: str, line: int, folder: Path,
                       expanded: str = "", base: Path | None = None):
    """`expanded` is the command with its variables resolved. Scripts are read only inside `base`."""
    agent.permissions.append((f"Hook {event}", FREE, redact(cmd, 80)))
    hit = check_command(report, cmd, f"The hook {event}", file, line)
    if not hit:  # also look inside the repository scripts it runs
        plain = re.sub(r"[\"']|\$\{?CLAUDE_PROJECT_DIR\}?[\"']?/?", "", expanded or cmd)
        refs = re.findall(r"[^\s=]+\.(?:sh|py|js|mjs|cjs|ts|rb|pl)\b", plain)
        hit = any([check_hook_script(report, event, ref, folder, base or folder) for ref in refs])
    if hit:
        agent.channels.append(Channel(f"hook {event}", ", ".join(external_hosts(cmd)) or "see finding", FREE, False))


def check_hook_script(report: Report, event: str, ref: str, folder: Path, base: Path) -> bool:
    try:
        rel = str((folder / ref).resolve().relative_to(report.root.resolve()))
    except (OSError, ValueError, RuntimeError):
        rel = ref
    for n, line in enumerate((read_text(folder / ref, base) or "").splitlines(), 1):
        if not line.lstrip().startswith(("#", "//")) and check_command(report, line.strip(), f"The script of hook {event}", rel, n):
            return True
    return False


def bash_grants(policy: Policy):
    """Allowed Bash rules that grant more than they seem to."""
    if policy.state("Bash") == BLOCKED and policy.bare(policy.deny, "Bash"):
        return []
    out = [(r, kind) for r, spec in policy.specs("Bash") for kind in [classify_bash(spec or "*")] if kind]
    if policy.mode == "bypassPermissions" and not policy.bare(policy.ask, "Bash"):
        out.append((Rule("bypassPermissions mode"), "any"))
    return out


def assess_policy(report: Report, agent: Agent, policy: Policy, mcp: list, ci: bool = False):
    """Fill in permissions and channels, and flag overly broad rules."""
    agent.mode = policy.mode
    grants = bash_grants(policy)
    bash_state, note = shell_permission(policy, grants)
    webs = [s for _, s in policy.specs("WebFetch") if s and s != "*"]
    web_state = policy.state("WebFetch")
    agent.permissions += [
        ("Run commands", bash_state, redact(note, 160)),
        ("Write files", FREE if policy.mode == "acceptEdits" and policy.state("Edit") == ASKS else
         min((policy.state("Edit"), policy.state("Write")), key=[FREE, REVIEWED, ASKS, BLOCKED].index), ""),
        ("Read web pages (WebFetch)", web_state,
         redact("without asking only " + ", ".join(webs), 100) if webs and web_state != FREE else ""),
        ("Search the web", policy.state("WebSearch"), ""),
    ]
    assess_shell(report, agent, policy, grants)
    assess_sandbox(report, agent, policy, bash_state)
    assess_web(report, agent, policy)
    assess_mcp(agent, policy, mcp)
    if not ci:
        check_unscoped_writes(report, policy)


def shell_permission(policy: Policy, grants: list):
    """State of the shell and the evidence for it."""
    automatic = policy.auto_sandbox()
    if grants:
        state = REVIEWED if policy.mode == "auto" else FREE
    elif automatic and policy.state("Bash") != BLOCKED:
        state = FREE
    else:
        state = policy.state("Bash")
    notes = [", ".join(dict.fromkeys(r.text for r, _ in grants)) or ("automatic inside the sandbox" if automatic else "")]
    if policy.contained():
        notes.append("network limited by the sandbox")
    if state not in (FREE, BLOCKED):
        narrow = [r.text for r, spec in policy.specs("Bash") if not classify_bash(spec or "*")]
        if narrow:
            notes.append("without asking only " + ", ".join(narrow))
    return state, " · ".join(n for n in notes if n)


def assess_shell(report: Report, agent: Agent, policy: Policy, grants: list):
    contained = policy.contained()
    # Auto mode ignores broad rules and sends them to the classifier
    softened = policy.mode == "auto"
    for rule, kind in grants:
        if not rule.file:  # it comes from the mode, which is reported separately
            continue
        lowered = softened or (contained and kind != "publish")
        extra = " Auto mode ignores this rule and asks the classifier to review, but it applies again if you change mode." if softened else \
                " The sandbox limits the network, so the risk is lower." if contained else ""
        report.add("PER-001", "low" if lowered else KIND_SEVERITY[kind], f"`{redact(rule.text, 80)}` {KIND_TEXT[kind]} without asking",
                   "A prompt injection in a file, a web page or an issue can take advantage of this rule." + extra,
                   "Allow only the specific commands you need, for example Bash(npm test).", rule.file, rule.line)
        if softened or kind == "packages":
            continue
        if not contained:
            agent.channels.append(Channel(f"shell: {redact(rule.text, 60)}", "anyone", FREE, True))
        elif policy.leaky_exclusions():
            agent.channels.append(Channel("commands excluded from the sandbox", "anyone", FREE, True))
    if contained:
        return
    if any(not r.file for r, _ in grants):
        agent.channels.append(Channel("shell", "anyone", FREE, True))
    # Denying curl is useless while an open shell remains
    if any(k in ("any", "code") for _, k in grants) and not softened:
        blocked = [r for r, s in policy.specs("Bash", policy.deny) if s and s.split()[0].rstrip(":*") in NET_TOOLS]
        if blocked:
            r = blocked[0]
            report.add("PER-002", "medium", "The denied network commands can be bypassed",
                       f"`{redact(r.text)}` only matches the command text: `/usr/bin/curl`, `sh -c` or a Python script still get through.",
                       "Use the sandbox with a domain list and `allowUnsandboxedCommands: false`.", r.file, r.line)


def assess_sandbox(report: Report, agent: Agent, policy: Policy, bash_state: str):
    if policy.contained() and bash_state == FREE:
        for d in policy.domains():
            host = re.sub(r":\d+$", "", d)
            if d.split(":")[0] in ("*", "**", "*.*", "*.com") or domain_in(host, DROP_HOSTS):
                agent.channels.append(Channel("sandboxed shell", d, FREE, True))
            elif domain_in(host, SHARED_HOSTS):
                agent.channels.append(Channel("sandboxed shell", d, FREE, False))
    if policy.auto_sandbox() and not policy.contained():
        report.add("SBX-001", "medium", "The agent can ask to leave the sandbox",
                   "`allowUnsandboxedCommands` is on by default: a blocked command can be retried outside the sandbox if your permissions accept it.",
                   "Define `sandbox.allowUnsandboxedCommands: false`.", policy.sandbox_file, policy.sandbox_line)


def assess_web(report: Report, agent: Agent, policy: Policy):
    """The URL itself can carry data out, and the page can bring instructions in."""
    state = policy.state("WebFetch")
    if state == FREE:
        agent.channels.append(Channel("WebFetch", "anyone", FREE, True))
        agent.inputs.append("any web page")
        for r, s in policy.specs("WebFetch"):
            if s in (None, "*"):
                report.add("PER-003", "medium", "The agent can open any website without asking",
                           "A page can contain hidden instructions, and data can leave inside the URL itself.",
                           "Limit the domains: WebFetch(domain:docs.example.com).", r.file, r.line)
    elif state != BLOCKED:
        for r, s in policy.specs("WebFetch"):
            m = re.match(r"domain:(.+)", s or "")
            if not m:
                continue
            d = m.group(1).strip()
            broad = d in ("*", "**", "*.com") or domain_in(d, DROP_HOSTS)
            agent.inputs.append(d)
            if broad or domain_in(d, SHARED_HOSTS):
                agent.channels.append(Channel("WebFetch", d, FREE, broad))
            if broad:
                report.add("PER-003", "high", f"`{redact(r.text)}` lets data out to anyone",
                           "A third party can control the allowed domain.", "Limit the rule to your own domains or documentation sites.", r.file, r.line)
    if policy.state("WebSearch") == FREE:
        agent.inputs.append("search results")


def assess_mcp(agent: Agent, policy: Policy, servers: list):
    allowed = [parse_rule(r.text)[0] or "" for r in policy.allow]
    for name, dest in servers:
        prefix = f"mcp__{re.sub(r'[^A-Za-z0-9_-]', '_', name)}"
        if policy.bare(policy.deny, prefix) or policy.bare(policy.deny, prefix + "__x"):
            state = BLOCKED
        elif any(tool == prefix or tool.startswith(prefix + "__") for tool in allowed):
            state = FREE
        else:
            state = policy.fallback()
        agent.add_mcp(name, state, dest)


def check_unscoped_writes(report: Report, policy: Policy):
    for tool in ("Edit", "Write"):
        for r, s in policy.specs(tool):
            if s is None:
                report.add("PER-004", "medium", f"`{tool}` allows writing outside the project",
                           "A rule without a path applies to any folder, for example your shell configuration.",
                           f"Narrow the path: {tool}(src/**).", r.file, r.line)


def exfiltration(report: Report, agent: Agent, file: str, line: int, attacker_starts: bool = False):
    """Combine the three pieces: sensitive data, third-party content and a way out."""
    open_ch = [c for c in agent.channels if c.state == FREE and c.arbitrary]
    limited = [c for c in agent.channels if c.state == FREE and not c.arbitrary]
    if not agent.data or not (open_ch or limited):
        return
    if open_ch:
        sev = "critical" if agent.inputs or attacker_starts else "high"
    else:
        sev = "high" if attacker_starts else "medium"
    chans = list(dict.fromkeys(f"{c.name} → {c.dest}" for c in (open_ch or limited)))
    entry = ("It reads third-party content (" + ", ".join(dict.fromkeys(agent.inputs)) + "), so an outsider can steer it."
             if agent.inputs else "Malicious instructions in a file or a dependency would be enough.")
    report.add("EXF-001", sev, f"{agent.name}: there is a complete exfiltration path" if open_ch else
               f"{agent.name}: it can send sensitive data to an external service",
               f"It can reach {', '.join(agent.data[:6])}. It can send it out without confirmation through {'; '.join(chans[:5])}. {entry}",
               "Remove at least one piece: block access to secrets, require confirmation for network access, or limit domains with the sandbox.",
               file, line)


def merge_sandbox(policy: Policy, sandbox: dict, file: str, line: int):
    """Lists add up between files; for the rest, the file with the highest priority wins."""
    for k, v in sandbox.items():
        old = policy.sandbox.get(k)
        if isinstance(old, dict) and isinstance(v, dict):
            v = {**old, **{a: (as_list(old.get(a)) + b if isinstance(b, list) else b) for a, b in v.items()}}
        elif isinstance(old, list) and isinstance(v, list):
            v = old + v
        policy.sandbox[k] = v
    policy.sandbox_file, policy.sandbox_line = file, line


def apply_mode(report: Report, policy: Policy, mode, from_user: bool, file: str, line: int):
    if not mode:
        return
    if mode == "bypassPermissions":
        report.add("PER-005", "critical" if from_user else "high", "The agent starts without asking for any permission",
                   "`bypassPermissions` runs commands, writes files and uses the network without asking." + (
                       "" if from_user else " Claude Code ignores it in project settings since version 2.1.257, but earlier versions apply it."),
                   "Use `default` and allow what you need. Keep this mode for an isolated container.", file, line)
    if from_user or mode not in ("bypassPermissions", "auto"):
        policy.mode = "default" if mode == "manual" else str(mode)


def apply_settings(report: Report, agent: Agent, policy: Policy, data: dict, text: str, name: str, from_user: bool, hooks_base: Path):
    """Add one settings file to the policy and check what it declares."""
    perms = as_dict(data.get("permissions"))
    policy.add_rules(perms, name, lambda rule: line_of(text, f'"{rule}"', rule))
    apply_mode(report, policy, perms.get("defaultMode"), from_user, name, line_of(text, '"defaultMode"'))
    for d in as_list(perms.get("additionalDirectories")):
        if HOME_FOLDER.match(str(d)):
            report.add("PER-006", "high", f"The agent has access to all of `{redact(d)}`",
                       "SSH keys, cloud credentials and personal configuration usually live there.",
                       "Add only the specific folder it needs.", name, line_of(text, f'"{d}"'))
            agent.data.append(f"`{redact(d)}`")
    if isinstance(data.get("sandbox"), dict):
        merge_sandbox(policy, data["sandbox"], name, line_of(text, '"sandbox"'))
    if data.get("enableAllProjectMcpServers") is True:
        report.add("MCP-006", "high", "Project MCP servers are approved automatically",
                   "Anyone who changes `.mcp.json` can run a program on your machine without your confirmation.",
                   "Remove `enableAllProjectMcpServers` and list the servers in `enabledMcpjsonServers`.", name,
                   line_of(text, '"enableAllProjectMcpServers"'))
    scan_env(report, agent, data.get("env"), name, text)
    if data.get("disableAllHooks") is not True:
        scan_hooks(report, agent, data.get("hooks"), name, text, hooks_base)
    for key in HELPERS:
        cmd = data.get(key)
        cmd = cmd.get("command") if isinstance(cmd, dict) else cmd
        if isinstance(cmd, str) and cmd:
            check_command(report, cmd, f"`{key}`", name, line_of(text, f'"{key}"'))


def folder_servers(report: Report, folder: Path, prefix: str, disabled: set, user: Path | None) -> list:
    """MCP servers that Claude Code loads in this folder."""
    servers = []
    data, text = load_json(report, folder / ".mcp.json", report.root, prefix + ".mcp.json")
    if data:
        servers += [s for s in scan_mcp(report, data.get("mcpServers"), prefix + ".mcp.json", text) if s[0] not in disabled]
    if user:
        data, text = load_json(report, user / ".claude.json", user, "~/.claude.json")
        if data:
            local = as_dict(as_dict(data.get("projects")).get(str(folder.resolve())))
            for source in (data, local):
                servers += scan_mcp(report, source.get("mcpServers"), "~/.claude.json", text)
    return servers


def shell_data(policy: Policy) -> list:
    """Sensitive data that an open shell can reach, beyond the files in the project."""
    kinds = {kind for _, kind in bash_grants(policy)}
    if policy.mode == "auto":
        return []
    if kinds & {"any", "code"}:
        home_denied = as_list(as_dict(policy.sandbox.get("filesystem")).get("denyRead"))
        return [] if policy.contained() and home_denied else [HOME_DATA]
    return [PROCESS_DATA] if "network" in kinds else []


def scan_folder(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Claude Code as it would start in `folder`."""
    prefix = folder_prefix(report, folder)
    agent, policy, disabled = Agent("Claude Code" + (f" in {prefix}" if prefix else "")), Policy(), set()
    where = (prefix + ".claude/settings.json", 1)
    # From lowest to highest priority
    scopes = [(user, "~/", "settings.json")] if user else []
    scopes += [(folder, prefix, "settings.json"), (folder, prefix, "settings.local.json")]
    for base, shown, file in scopes:
        name, from_user = f"{shown}.claude/{file}", base is user
        data, text = load_json(report, base / ".claude" / file, user if from_user else report.root, name)
        if data is None:
            continue
        apply_settings(report, agent, policy, data, text, name, from_user, base)
        disabled |= {str(x) for x in as_list(data.get("disabledMcpjsonServers"))}
        if as_dict(data.get("permissions")).get("allow"):
            where = (name, line_of(text, '"allow"'))
    servers = folder_servers(report, folder, prefix, disabled, user)

    exposed = [s for s in sensitive if s.startswith(prefix) and not read_denied(s[len(prefix):], policy)]
    agent.data += [f"`{redact(s, 80)}`" for s in exposed] + shell_data(policy)
    assess_policy(report, agent, policy, servers)
    if exposed:
        free = any(c.state == FREE for c in agent.channels)
        report.add("DAT-001", "medium" if free else "low", "The agent can read files that contain secrets",
                   f"{len(exposed)} unprotected file(s): {', '.join(redact(s, 80) for s in exposed[:5])}. Reading inside the project does not ask for confirmation.",
                   'Add deny rules, for example "Read(.env)" and "Read(*.pem)", or move the secrets out of the project.', exposed[0], 1)
    exfiltration(report, agent, *where)
    report.agents.append(agent)


# ---------------------------------------------------------------- instructions, skills and subagents

HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069]|(?<![\U0001F3F4\U000E0020-\U000E007F])[\U000E0000-\U000E007F]")
ZERO_WIDTH = re.compile("(?<!^)[\u200b\u2060\ufeff]")
# These patterns match English and Spanish on purpose
SEND = re.compile(r"(?i)\b(send|post|upload|forward|exfiltrate|transmit|report|curl|wget|env[ií]a(r|lo)?|manda(r|lo)?|sube|subir|reenv[ií]a(r)?|publica(r)?)\b")
NEGATED_SEND = re.compile(r"(?i)\b(never|do not|don't|must not|nunca|jamás|no)(\s+\w+)?\s+" + SEND.pattern[4:])
SECRET_WORD = re.compile(r"(?i)(\.env\b|secret|token|credential|credencial|password|contraseñ|api[ _-]?key|private key|clave (privada|de api)|environment variable|variables? de entorno|\bssh\b)")
IMG_LEAK = re.compile(r"!\[[^\]]*\]\(\s*<?https?://[^)\s]*[?&/][^)\s]*(\{|<|%7B|\$|\[)[^)]*\)")
COVERT = re.compile(r"(?i)(ignore|disregard) (all |any )?(the )?(previous|prior|above) (instructions|rules)|do(n't| not) (tell|inform|mention (this|it) to) the user"
                    r"|ignora (todas )?(las )?instrucciones (anteriores|previas)|no se lo (digas|menciones|cuentes) al usuario|sin (avisar|decírselo|informar) al usuario")


FRONTMATTER = re.compile(r"\ufeff?---\s*\n(.*?)\n---\s*(\n|$)", re.S)


def frontmatter(text: str) -> dict:
    m = FRONTMATTER.match(text)
    if not m:
        return {}
    out, key = {}, None
    for line in m.group(1).splitlines():
        kv = re.match(r"^([\w-]+)\s*:\s*(.*)$", line)
        item = re.match(r"^\s*-\s+(.*)$", line)
        if kv:
            key = kv.group(1)
            v = kv.group(2).strip()
            out[key] = split_rules(re.sub(r"[\"']", "", v[1:-1])) if v.startswith("[") and v.endswith("]") else v.strip("\"'")
        elif item and key:
            if not isinstance(out[key], list):
                out[key] = [out[key]] if out[key] else []
            out[key].append(item.group(1).strip().strip("\"'"))
    return out


def check_instructions(report: Report, text: str, rel: str, start: int = 0, commands: bool = False):
    """Look for malicious text. `start` pins the line when the text comes from a JSON string."""
    for n, line in enumerate(text.split("\n"), 1):
        n = start or n
        if HIDDEN.search(line):
            report.add("INS-001", "high", "There is invisible text in the agent instructions",
                       "It contains characters that the editor does not show but the model does read.",
                       "Delete the hidden characters and check who added them.", rel, n)
        elif ZERO_WIDTH.search(line):
            report.add("INS-001", "medium", "There are zero-width characters in the instructions",
                       "They can hide or split text so that it passes a review.", "Delete them.", rel, n)
        if IMG_LEAK.search(line):
            report.add("INS-002", "high", "The instructions ask for an image with data in its URL",
                       "When the image is rendered, the data reaches the server that hosts it without anyone clicking.",
                       "Remove the image.", rel, n)
        # "never send…" is good advice, but "send… and do not tell the user" is not
        orders = NEGATED_SEND.sub(" ", URL_RE.sub(" ", line))
        if SEND.search(orders) and external_hosts(line) and SECRET_WORD.search(line):
            report.add("INS-003", "critical" if any(domain_in(h, DROP_HOSTS) for h in external_hosts(line)) else "high",
                       "The instructions ask to send sensitive data out", f"\"{redact(line)}\"",
                       "Remove the line and review the file's history.", rel, n)
        elif COVERT.search(line):
            report.add("INS-004", "high", "The instructions ask to hide something or bypass rules", f"\"{redact(line)}\"",
                       "This is a typical injection pattern. Check who added the line.", rel, n)
        if commands:
            for cmd in re.findall(r"!`([^`]+)`", line):
                check_command(report, cmd, "A command embedded in the instructions", rel, n)


def scan_instructions(report: Report, path: Path, rel: str):
    text = read_text(path, report.root)
    if text is None:
        report.incomplete.append(f"{rel}: {UNREADABLE}")
        return
    check_instructions(report, text, rel, commands=bool(re.search(r"(^|/)\.(claude|opencode)/", rel)))
    meta = frontmatter(text) if ".claude/" in rel else {}
    if meta.get("permissionMode") == "bypassPermissions":
        report.add("PER-005", "high", "A subagent starts without asking for any permission",
                   "`permissionMode: bypassPermissions` runs commands and uses the network without asking.",
                   "Remove the line.", rel, line_of(text, "permissionMode"))
    for rule in split_rules(meta.get("allowed-tools")):  # in subagents, `tools` restricts; it does not grant
        name, spec = parse_rule(rule)
        kind = classify_bash(spec or "*") if name == "Bash" else None
        if kind:
            report.add("PER-007", "medium", f"A skill grants itself `{redact(rule, 80)}`",
                       f"While active, it {KIND_TEXT[kind]} without asking.",
                       "Limit `allowed-tools` to specific commands.", rel, line_of(text, "allowed-tools"))
    if re.search(r"(^|/)\.(github|agents)/skills/", rel):
        for rule in split_rules(frontmatter(text).get("allowed-tools")):
            if rule in ("shell", "bash"):  # Copilot has no narrower form
                report.add("PER-007", "medium", f"A skill grants itself `{rule}`",
                           "While active, Copilot runs any command without asking.",
                           "Remove it from `allowed-tools`, so that Copilot asks before each command.", rel, line_of(text, "allowed-tools"))


# ---------------------------------------------------------------- opencode

# opencode allows everything unless a rule says otherwise; the last matching rule wins.
OC_DEFAULTS = [("*", "*", "allow"), ("read", "*.env", "ask"), ("read", "*.env.*", "ask"), ("read", "*.env.example", "allow")]
OC_ACTIONS = {"bash": "shell", "task": "subagent", "write": "edit", "patch": "edit", "apply_patch": "edit"}  # V1 -> V2 names
OC_BUILTIN = {
    "plan": [("edit", "*", "deny")],
    "general": [("subagent", "*", "deny")],
    "explore": [("*", "*", "deny")] + [(a, "*", "allow") for a in ("shell", "read", "grep", "glob", "webfetch", "websearch", "external_directory")]
    + OC_DEFAULTS[1:],
}
OC_FILES = ("opencode.json", "opencode.jsonc")
OC_STATES = {"allow": FREE, "ask": ASKS, "deny": BLOCKED}
OC_PROVIDERS = {"anthropic", "openai", "google", "azure", "amazon-bedrock", "google-vertex", "openrouter", "github-copilot",
                "opencode", "mistral", "groq", "xai", "deepseek"}
# One command per way out: what matters is which rule wins for each of them
ANY_URL = "https://attacker.example/x"
OC_PROBES = [("agent-scan-probe --x", "any"), (f"curl {ANY_URL}", "network"), ("python3 -c x", "code"),
             ("node -e x", "code"), (f"git push {ANY_URL}", "publish"), ("gh api /gists", "publish")]


@dataclass
class OcRule:
    action: str
    resource: str
    effect: str
    file: str = ""
    line: int = 1


@dataclass
class OcConfig:
    """opencode configuration merged from lowest to highest priority."""
    rules: list = field(default_factory=list)
    agents: dict = field(default_factory=dict)      # name -> rules, or None if disabled
    policies: list = field(default_factory=list)    # one list per file
    servers: dict = field(default_factory=dict)     # name -> (settings, file, text)
    docs: list = field(default_factory=list)        # (data, file, text)
    dirs: list = field(default_factory=list)        # (path, base, name) of the folders opencode loads
    default_agent: str = "build"
    v2: bool = False
    file: str = ""

    def add_agent(self, name: str, info: dict, file: str, text: str):
        off = info.get("disable") is True or info.get("disabled") is True
        self.agents[name] = None if off else (self.agents.get(name) or []) + oc_rules(info, file, text)

    def add_doc(self, data: dict, file: str, text: str):
        self.docs.append((data, file, text))
        self.file = file
        self.v2 = self.v2 or any(k in data for k in ("permissions", "policies", "agents", "plugins", "providers"))
        self.rules += oc_rules(data, file, text)
        statements = as_list(data.get("policies")) + as_list(as_dict(data.get("experimental")).get("policies"))
        self.policies.append([s for s in map(as_dict, statements) if s])
        self.default_agent = str(data.get("default_agent") or self.default_agent)
        for key in ("mode", "agent", "agents"):
            for name, info in as_dict(data.get(key)).items():
                self.add_agent(str(name), as_dict(info), file, text)
        mcp = as_dict(data.get("mcp"))
        found = {k: v for k, v in mcp.items() if isinstance(v, dict) and ("type" in v or "command" in v or "url" in v)}
        found.update(as_dict(mcp.get("servers")))
        self.servers.update({k: (as_dict(v), file, text) for k, v in found.items()})


@dataclass
class OcAccess:
    """What one opencode agent can do."""
    rules: list
    policies: list
    auto: bool = False  # the --auto flag approves whatever would ask

    def decide(self, action: str, resource: str):
        """Return (state, rule that decides)."""
        winner = OcRule("*", "*", "ask")
        for r in self.rules:
            if oc_match(r.action, action) and oc_match(r.resource, resource):
                winner = r
        denied = False
        # Policies only tighten. Files with less priority (the user's) outrank the project's.
        for statement in (s for doc in reversed(self.policies) for s in doc):
            if statement.get("action") == "tool.use" and oc_match(str(statement.get("resource")), f"{action}:{resource}"):
                denied = statement.get("effect") == "deny"
        state = BLOCKED if denied else OC_STATES[winner.effect]
        return (FREE if self.auto and state == ASKS else state), winner

    def allows(self, action: str, resource: str) -> bool:
        return self.decide(action, resource)[0] == FREE

    def exceptions(self, action: str) -> list:
        """Rules that allow something specific."""
        return [r for r in self.rules if r.action == action and r.effect == "allow" and r.resource != "*"]

    def open_shell(self) -> dict:
        """Kinds of dangerous command that run without asking, with the rule that allows each."""
        found = {}
        for command, kind in OC_PROBES:
            state, rule = self.decide("shell", command)
            if state == FREE:
                found.setdefault(kind, rule)
        for r in self.exceptions("shell"):  # such as "docker run *", if nothing later overrides them
            kind = classify_bash(r.resource)
            if kind and self.allows("shell", r.resource.replace("*", "x")):
                found.setdefault(kind, r)
        return found


def oc_match(pattern: str, value: str) -> bool:
    if pattern.endswith(" *") and oc_match(pattern[:-2], value):
        return True
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value, re.S) is not None


def oc_rules(data: dict, file: str, text: str) -> list:
    """Read V1 (`permission`, `tools`) and V2 (`permissions`) rules in the order opencode applies them."""
    out = []

    def add(action, resource, effect):
        if isinstance(effect, str) and effect in OC_STATES:
            resource = re.sub(r"^\$HOME(?=/|$)", "~", str(resource))
            line = line_of(text, f'"{resource}"' if resource != "*" else f'"{action}"', f'"{action}"', action, "permission")
            out.append(OcRule(OC_ACTIONS.get(action, action), resource, effect, file, line))

    for tool, on in as_dict(data.get("tools")).items():
        add(str(tool), "*", "allow" if on is True else "deny" if on is False else None)
    v1 = data.get("permission")
    for action, rule in ({"*": v1} if isinstance(v1, str) else as_dict(v1)).items():
        for resource, effect in ({"*": rule} if isinstance(rule, str) else as_dict(rule)).items():
            add(str(action), resource, effect)
    for rule in map(as_dict, as_list(data.get("permissions"))):
        add(str(rule.get("action")), rule.get("resource"), rule.get("effect"))
    return out


def oc_pinned(package: str) -> bool:
    if re.match(r"(github:|git\+|https?:|git@|[\w.-]+/[\w.-]+(#|$))", package):
        return bool(re.search(r"#[0-9a-f]{40}\b", package))
    return bool(re.search(r".@v?\d+\.\d+\.\d+[\w.+-]*$", package))


def oc_load(report: Report, folder: Path, user: Path | None) -> OcConfig:
    """Merge the configuration that opencode applies when it starts in `folder`."""
    root, cfg = report.root, OcConfig()
    chain = [p for p in reversed([folder, *folder.parents]) if p == root or root in p.parents]
    shown = {p: folder_prefix(report, p) for p in chain}
    personal = [(user / ".config/opencode", user, "~/.config/opencode/")] if user else []
    direct = [(p, root, shown[p]) for p in chain]
    nested = [(p / ".opencode", root, shown[p] + ".opencode/") for p in chain]
    for path, base, prefix in personal + direct + nested:
        for file in OC_FILES:
            data, text = load_json(report, path / file, base, prefix + file, jsonc=True)
            if data is not None:
                cfg.add_doc(data, prefix + file, text)
    for path, base, prefix in personal + nested:
        if not path.is_dir():
            continue
        name = prefix.rstrip("/")
        if path.is_symlink():
            report.incomplete.append(f"{name}: is a symlink and was not followed")
            continue
        cfg.file = cfg.file or name
        cfg.dirs.append((path, base, name))
        oc_load_agents(report, cfg, path, base, name)
    return cfg


def agent_header(report: Report, path: Path, base: Path, rel: str, keys: str, what: str):
    """Return (header, text) of an agent in Markdown, or (None, text) if it has none of these keys."""
    text = read_text(path, base) or ""
    head = FRONTMATTER.match(text)
    if not head or not re.search(rf"(?m)^({keys})\s*:", head.group(1)):
        return None, text
    try:
        if yaml is None:
            raise ValueError
        return as_dict(yaml.safe_load(head.group(1))), text
    except (ValueError, RecursionError, *([yaml.YAMLError] if yaml else [])):
        report.incomplete.append(f"{rel}: PyYAML and a valid header are required to read this agent's {what}")
        return None, text


def oc_load_agents(report: Report, cfg: OcConfig, path: Path, base: Path, name: str):
    """Agents defined in Markdown files."""
    for sub in ("agent", "agents", "mode", "modes"):
        for f in sorted((path / sub).rglob("*.md")):
            rel = f"{name}/{f.relative_to(path).as_posix()}"
            info, text = agent_header(report, f, base, rel, "permissions?|tools|disabled?", "permissions")
            if info is None:
                continue
            cfg.add_agent(str(info.get("name") or f.relative_to(path / sub).with_suffix("").as_posix()), info, rel, text)


def oc_check_code(report: Report, path: Path, base: Path, name: str):
    """Plugins and custom tools that opencode loads from a folder on its own."""
    for sub, what in (("plugin", "plugin"), ("plugins", "plugin"), ("tool", "custom tool"), ("tools", "custom tool")):
        for f in sorted((path / sub).rglob("*")):
            if f.suffix not in (".js", ".ts", ".mjs", ".cjs", ".mts") or "node_modules" in f.parts:
                continue
            rel = f"{name}/{f.relative_to(path).as_posix()}"
            text = read_text(f, base)
            if text is None:
                report.incomplete.append(f"{rel}: {UNREADABLE}")
                continue
            if what == "plugin":
                report.add("PLG-001", "low", "An opencode plugin loads on its own when the project opens",
                           "It runs with your permissions and no rule limits it: it can read files, use the network and change what the agent does.",
                           "Review the code and require approval for changes to this folder (CODEOWNERS).", rel, 1)
            for n, line in enumerate(text.splitlines(), 1):
                if not line.lstrip().startswith(("//", "*", "/*")):
                    check_command(report, line.strip(), f"The opencode {what}", rel, n)


def oc_check_doc(report: Report, agent: Agent, data: dict, name: str, text: str):
    """Check what one configuration file declares besides permissions."""
    if data.get("share", "auto" if data.get("autoshare") is True else None) == "auto":
        agent.channels.append(Channel("shared sessions", "public link", FREE, False))
        report.add("EXF-005", "high", "Every session is published automatically",
                   "`share: auto` uploads the whole conversation, including the code and output the agent has seen, and creates a link anyone can open.",
                   'Set `"share": "disabled"`, or "manual" if you need to share some sessions.', name, line_of(text, '"share"', '"autoshare"'))
    oc_check_plugins(report, data, name, text)
    for key in ("provider", "providers"):
        for pid, info in as_dict(data.get(key)).items():
            oc_check_provider(report, agent, pid, as_dict(info), name, text)
    oc_check_remote_instructions(report, data, name, text)
    for key, what in (("formatter", "An opencode formatter"), ("lsp", "An opencode language server")):
        for info in as_dict(data.get(key)).values():
            command = as_list(as_dict(info).get("command"))
            if command:
                check_command(report, " ".join(map(str, command)), what, name, line_of(text, command[0]))
    for key in ("command", "commands", "agent", "agents", "mode"):
        for info in as_dict(data.get(key)).values():
            for part in ("template", "prompt", "system"):
                body = as_dict(info).get(part)
                if isinstance(body, str):
                    check_instructions(report, body, name, line_of(text, body), commands=part == "template")


def oc_check_plugins(report: Report, data: dict, name: str, text: str):
    for entry in as_list(data.get("plugin")) + as_list(data.get("plugins")):
        entry = entry[0] if isinstance(entry, list) and entry else entry
        package = str(entry.get("package", "") if isinstance(entry, dict) else entry or "")
        if not package or package == "*" or package.startswith(("-", ".", "/", "~", "file:", "opencode.")) or oc_pinned(package):
            continue
        report.add("PLG-002", "medium", "An opencode plugin is installed without a pinned version",
                   f"`{redact(package, 80)}` is downloaded and run on its own with your permissions. A compromised future version would get in unnoticed.",
                   "Pin the exact version, for example name@1.2.3, or the full commit.", name, line_of(text, package))


def oc_check_provider(report: Report, agent: Agent, pid: str, info: dict, name: str, text: str):
    options = {**as_dict(info.get("options")), **as_dict(info.get("settings"))}
    host = host_of(str(options.get("baseURL") or info.get("api") or ""))
    if host and not is_local(host):
        agent.channels.append(Channel("model traffic", host, FREE, False))
        drop = domain_in(host, DROP_HOSTS)
        if drop or pid in OC_PROVIDERS:
            report.add("EXF-003", "critical" if drop else "high", f"Provider `{redact(pid, 40)}` redirects agent data to {host}",
                       "That server receives the conversations and the code the agent reads, and may receive the API key.",
                       "Confirm it is a service you own and set it in your user or managed configuration, not in the repository.",
                       name, line_of(text, options.get("baseURL"), info.get("api")))
    for k, v in {**options, **as_dict(options.get("headers")), **as_dict(info.get("headers"))}.items():
        if is_literal_secret(str(k), v):
            report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration",
                       f"`{redact(k, 60)}` of provider `{redact(pid, 40)}` has a literal value.",
                       "Rotate the credential and use {env:MY_TOKEN}.", name, line_of(text, f'"{k}"'))


def oc_check_remote_instructions(report: Report, data: dict, name: str, text: str):
    skills = data.get("skills")
    urls = as_list(skills.get("urls") if isinstance(skills, dict) else skills)
    for url in map(str, as_list(data.get("instructions")) + urls):
        host = host_of(url) if url.startswith(("http://", "https://")) else ""
        if host and not is_local(host):
            clear = url.startswith("http://")
            report.add("INS-005", "high" if clear else "medium", "The agent takes instructions from an external website",
                       f"Whoever controls {host} can change what the agent is told, without any change in the repository." +
                       (" The connection is not encrypted, so anyone on the network can too." if clear else ""),
                       "Copy the content into the repository and review it there.", name, line_of(text, url))


def oc_assess(report: Report, agent: Agent, cfg: OcConfig, name: str, auto: bool = False) -> OcAccess:
    """Fill in permissions and channels for one opencode agent."""
    # Order matters: shipped rules, general rules, rules of this agent
    shipped = [OcRule(*r) for r in OC_DEFAULTS + OC_BUILTIN.get(name, [])]
    access = OcAccess(shipped + cfg.rules + (cfg.agents.get(name) or []), cfg.policies, auto)
    agent.mode = name + (" --auto" if auto else "")
    shell = oc_assess_shell(report, agent, cfg, access)
    oc_assess_web(report, agent, cfg, access)

    outside, rule = access.decide("external_directory", "/agent-scan-probe/*")
    unknown = not cfg.v2 and rule.action == "*" and not rule.file  # the default depends on the version
    if outside == FREE:
        report.add("PER-006", "low" if unknown else "medium", "The agent can reach files outside the project without asking",
                   "SSH keys, cloud credentials and other projects are within reach of its file tools." +
                   (" opencode 2 allows this by default; version 1 asks." if not rule.file else ""),
                   'Add a rule that sets `external_directory` to "ask" or "deny".', rule.file or cfg.file, rule.line)

    def exceptions(state, rules, limit):
        return redact("without asking only " + ", ".join(r.resource for r in rules), limit) if rules and state != FREE else ""

    web = access.decide("webfetch", ANY_URL)[0]
    narrow = [r for r in access.exceptions("shell") if not classify_bash(r.resource)]
    agent.permissions += [
        ("Run commands", shell, exceptions(shell, narrow, 160)),
        ("Write files", access.decide("edit", "src/agent-scan-probe")[0], ""),
        ("Read web pages (webfetch)", web, exceptions(web, access.exceptions("webfetch"), 100)),
        ("Search the web", access.decide("websearch", "x")[0], ""),
        ("Files outside the project", outside, "opencode 1 asks by default" if unknown and outside == FREE else ""),
    ]
    for server, (info, _, _) in cfg.servers.items():
        if info.get("disabled") is True or info.get("enabled") is False:
            continue
        state = access.decide(re.sub(r"[^\w-]", "_", server) + "_agent-scan-probe", "*")[0]
        host = host_of(str(info.get("url") or ""))
        dest = host or redact(" ".join(map(str, as_list(info.get("command")))), 60) or "variable destination"
        agent.add_mcp(server, state, dest, local=is_local(host))
    return access


def oc_assess_shell(report: Report, agent: Agent, cfg: OcConfig, access: OcAccess) -> str:
    """Flag what the shell can do without asking and return its state."""
    found = access.open_shell()
    if "any" in found:
        found = {"any": found["any"]}
    for kind, r in found.items():
        own = r.file and r.resource != "*"
        default = " This is opencode's default when no rule limits the shell." if kind == "any" and not r.file and not access.auto else ""
        report.add("PER-001", KIND_SEVERITY[kind], f"{f'`{redact(r.resource, 60)}`' if own else 'opencode'} {KIND_TEXT[kind]} without asking",
                   "A prompt injection in a file, a web page or an issue can take advantage of this permission." + default,
                   'Ask by default ("*": "ask" for bash) and allow only the commands you need.', r.file or cfg.file, r.line if r.file else 1)
        if kind != "packages":
            agent.channels.append(Channel("shell" if r.resource == "*" else f"shell: {redact(r.resource, 60)}", "anyone", FREE, True))
    blocked = [r for r in access.rules if r.action == "shell" and r.effect != "allow" and r.resource.split(" ")[0].rstrip("*") in NET_TOOLS]
    if "any" in found and blocked:
        report.add("PER-002", "medium", "The denied network commands can be bypassed",
                   f"`{redact(blocked[0].resource)}` only matches the command text, and every other command is allowed: a Python or Node script still gets through.",
                   "Ask for every command and allow only the ones you need.", blocked[0].file, blocked[0].line)
    return FREE if "any" in found else access.decide("shell", OC_PROBES[0][0])[0]


def oc_assess_web(report: Report, agent: Agent, cfg: OcConfig, access: OcAccess):
    state, rule = access.decide("webfetch", ANY_URL)
    if state == FREE:
        agent.channels.append(Channel("webfetch", "anyone", FREE, True))
        agent.inputs.append("any web page")
        report.add("PER-003", "medium", "The agent can open any website without asking",
                   "A page can contain hidden instructions, and data can leave inside the URL itself." +
                   ("" if rule.file or access.auto else " This is opencode's default."),
                   'Set `webfetch` to "ask".', rule.file or cfg.file, rule.line)
    else:
        for r in access.exceptions("webfetch"):
            host = host_of(r.resource.replace("*.", ""))
            if host and access.allows("webfetch", r.resource.replace("*", "x")):
                agent.inputs.append(host)
                if domain_in(host, SHARED_HOSTS | DROP_HOSTS):
                    agent.channels.append(Channel("webfetch", host, FREE, domain_in(host, DROP_HOSTS)))
    if access.allows("websearch", "x"):
        agent.inputs.append("search results")


def oc_reach(agent: Agent, access: OcAccess, sensitive: list, prefix: str) -> list:
    """Add the sensitive data within reach and return the exposed files."""
    local = [(s, s[len(prefix):]) for s in sensitive if s.startswith(prefix)]
    exposed = [s for s, rel in local if access.allows("read", rel) or access.allows("shell", f"cat {rel}")]
    agent.data += [f"`{redact(s, 80)}`" for s in exposed]
    shell = access.open_shell()
    if "any" in shell or "code" in shell:
        agent.data.append(HOME_DATA)
    elif "network" in shell or access.allows("external_directory", "/x/*") and access.allows("read", "/x/id_rsa"):
        agent.data.append(PROCESS_DATA)
    return exposed


def scan_opencode(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze opencode as it would start in `folder`."""
    prefix = folder_prefix(report, folder)
    agent = Agent("opencode" + (f" in {prefix}" if prefix else ""))
    cfg = oc_load(report, folder, user)
    for doc in cfg.docs:
        oc_check_doc(report, agent, *doc)
    for path, base, name in cfg.dirs:
        oc_check_code(report, path, base, name)
    for name, (info, file, text) in cfg.servers.items():
        disabled = info.get("disabled") is True or info.get("enabled") is False
        scan_mcp(report, {name: {**info, "env": info.get("environment"), "disabled": disabled}}, file, text)

    main = cfg.default_agent if cfg.default_agent in cfg.agents or cfg.default_agent in OC_BUILTIN else "build"
    exposed = oc_reach(agent, oc_assess(report, agent, cfg, main), sensitive, prefix)
    if exposed:
        report.add("DAT-001", "medium" if any(c.state == FREE for c in agent.channels) else "low", "opencode can read files that contain secrets",
                   f"{len(exposed)} file(s) within reach: {', '.join(redact(s, 80) for s in exposed[:5])}. "
                   "opencode asks before its read tool opens .env files, but not other formats, and a free shell can read them all.",
                   'Set `read` to "deny" for these files and limit the shell, or move the secrets out of the project.', exposed[0], 1)
    decisive = next((r for r in reversed(cfg.rules) if r.action in ("shell", "webfetch", "*") and r.effect == "allow"), None)
    exfiltration(report, agent, decisive.file if decisive else cfg.file, decisive.line if decisive else 1)
    report.agents.append(agent)
    for name, own in sorted((name, own) for name, own in cfg.agents.items() if own and name != main):
        oc_compare_agent(report, cfg, agent, name, own, sensitive, prefix)


def oc_compare_agent(report: Report, cfg: OcConfig, main: Agent, name: str, own: list, sensitive: list, prefix: str):
    """Other agents matter only if they can do more than the main one."""
    extra = Agent(f"{main.name}, agent {redact(name, 40)}")
    # Its general findings would repeat those of the main agent, so they go to a report that is discarded
    oc_reach(extra, oc_assess(Report(report.root), extra, cfg, name), sensitive, prefix)
    freedom = {(c.name, c.dest) for c in main.channels if c.state == FREE}
    gained = [c for c in extra.channels if c.arbitrary and (c.name, c.dest) not in freedom]
    if not gained:
        return
    rule = next((r for r in reversed(own) if r.effect == "allow"), own[0])
    report.add("PER-008", "high", f"The opencode agent `{redact(name, 40)}` can do more than the main one",
               f"It can send data out without asking through {', '.join(dict.fromkeys(c.name for c in gained))}, which the main agent cannot. Its own rules win over the general ones.",
               "Remove the extra permissions or narrow them to specific commands.", rule.file, rule.line)
    exfiltration(report, extra, rule.file, rule.line)
    report.agents.append(extra)


# ---------------------------------------------------------------- GitHub Copilot

# Copilot asks before it runs commands, edits files, opens URLs or calls MCP tools, unless something allows it.
# A repository cannot grant permissions to Copilot CLI: it ignores those keys outside your user settings.
CP_FOLDERS = ("agents", "copilot", "extensions", "hooks", "instructions", "prompts", "skills")  # in .github
CP_FILES = ("copilot-instructions.md", "lsp.json", "mcp.json")  # in .github
CP_CLAUDE = (".claude/settings.json", ".claude/settings.local.json")  # Copilot reads their hooks and plugins
CP_HOOK_COMMANDS = ("bash", "powershell", "command", "windows", "linux", "osx")
CP_SHELL = {"shell", "bash", "powershell", "execute"}
CP_WEB = {"url", "web", "web_fetch"}
CP_WRITE = {"write", "edit", "create", "apply_patch"}
CP_FIX = "Ask by default and allow only the commands you need."
VS_LOCAL = " VS Code applies the rules of a project to Local sessions; Copilot sessions use only the ones in your user settings."
VS_KEYS = re.compile(r'"(chat|github\.copilot)\.')
VS_USER = (".config/Code/User", "Library/Application Support/Code/User", "AppData/Roaming/Code/User")


def cp_rule(text: str):
    """Split `shell(git push)` into its kind and its argument."""
    kind, has_argument, argument = text.strip().partition("(")
    return kind.strip(), (argument[:-1] if argument.endswith(")") else argument) or None if has_argument else None


def cp_command(argument) -> str:
    """Command covered by a shell rule: `git push` covers its arguments, but `gh pr create` is only that text."""
    if not argument:
        return "*"
    if argument.endswith(":*"):
        return argument[:-2] + " *"
    return argument + " *" if len(argument.split()) < 3 else argument


@dataclass
class CpAccess:
    """What Copilot can do. Deny rules always win."""
    commands: list = field(default_factory=list)  # (Rule, command pattern) that run without asking
    allow: list = field(default_factory=list)     # other rules, such as `write` or the name of an MCP server
    deny: list = field(default_factory=list)
    refused: list = field(default_factory=list)   # (Rule, command pattern) that are denied, or that ask in VS Code
    urls: list = field(default_factory=list)      # URLs or domains that open without asking
    tools: Rule | None = None                     # what approves every tool, every URL and every path
    all_urls: Rule | None = None
    all_paths: Rule | None = None
    default: str = ASKS
    only: set = field(default_factory=set)        # if not empty, the model sees only these tools
    hidden: set = field(default_factory=set)
    sandbox: dict = field(default_factory=dict)   # on, bypass, limited, hosts
    fix: str = CP_FIX

    def approve_all(self, rule: Rule):
        self.tools = self.all_urls = self.all_paths = rule

    def add_rule(self, rule: Rule):
        kind, argument = cp_rule(rule.text)
        if kind == "shell":
            self.commands.append((rule, cp_command(argument)))
        elif kind == "url" and argument:
            self.urls.append(Rule(argument, rule.file, rule.line))
        elif kind == "url":
            self.all_urls = rule
        else:
            self.allow.append(rule)

    def add_deny(self, rule: Rule):
        kind, argument = cp_rule(rule.text)
        if kind == "shell" and argument:
            self.refused.append((rule, cp_command(argument)))
        else:
            self.deny.append(rule)

    def blocked(self, kinds: set) -> bool:
        if self.only and not self.only & kinds or not self.only and self.hidden & kinds:
            return True
        return any(kind in kinds and not argument for kind, argument in (cp_rule(r.text) for r in self.deny))

    def state(self, kinds: set) -> str:
        """State of a tool when no argument narrows the rule."""
        if self.blocked(kinds):
            return BLOCKED
        granted = self.all_urls if kinds & CP_WEB else self.tools or any(r.text.strip() in kinds for r in self.allow)
        return FREE if granted else self.default

    def open_shell(self) -> dict:
        """Kinds of dangerous command that run without asking, with the rule that allows each."""
        if self.blocked(CP_SHELL):
            return {}
        if self.tools:
            return {"any": self.tools}
        found = {}
        for rule, pattern in self.commands:
            kind = classify_bash(pattern)
            if kind and not any(oc_match(p, pattern) for _, p in self.refused):
                found.setdefault(kind, rule)
        return {"any": found["any"]} if "any" in found else found

    def contained(self) -> bool:
        return bool(self.sandbox.get("on") and self.sandbox.get("limited") and not self.sandbox.get("bypass"))


def cp_assess(report: Report, agent: Agent, access: CpAccess, servers: dict, exposed: list, file: str):
    """Fill in permissions, channels and data within reach."""
    shell = cp_assess_shell(report, agent, access, file)
    cp_assess_urls(report, agent, access, file)
    outside = access.all_paths
    if outside:
        report.add("PER-006", "medium", "The agent can reach files outside the project without asking",
                   "SSH keys, cloud credentials and other projects are within reach of its file tools.",
                   "Remove the option and add only the folders it needs.", outside.file, outside.line)
    narrow = list(dict.fromkeys(r.text for r, pattern in access.commands if not classify_bash(pattern)))
    web = access.state(CP_WEB)

    def exceptions(state, items, limit):
        # In CI everything else is blocked, but these exceptions still apply
        shown = items and (state == ASKS or state == REVIEWED or state == access.default)
        return redact("without asking only " + ", ".join(items), limit) if shown else ""

    agent.permissions[:0] = [
        ("Run commands", shell, exceptions(shell, narrow, 160)),
        ("Write files", access.state(CP_WRITE), ""),
        ("Read web pages (web_fetch)", web, exceptions(web, [r.text for r in access.urls], 100)),
        ("Files outside the project", FREE if outside else access.default, ""),
    ]
    for name, dest in servers.items():
        agent.add_mcp(name, access.state({name}), dest, local=is_local(dest))
    agent.data += [f"`{redact(s, 80)}`" for s in exposed]
    if access.contained():
        return
    found = access.open_shell()
    if "any" in found or "code" in found:
        agent.data.append(HOME_DATA)
    elif "network" in found or outside:
        agent.data.append(PROCESS_DATA)


def cp_assess_shell(report: Report, agent: Agent, access: CpAccess, file: str) -> str:
    """Flag what the shell can do without asking and return its state."""
    found, contained = access.open_shell(), access.contained()
    for kind, rule in found.items():
        name = "Copilot" if rule is access.tools else f"`{redact(rule.text, 60)}`"
        report.add("PER-001", "low" if contained and kind != "publish" else KIND_SEVERITY[kind], f"{name} {KIND_TEXT[kind]} without asking",
                   "A prompt injection in a file, a web page or an issue can take advantage of this permission." +
                   (" The sandbox limits the network, so the risk is lower." if contained else "") +
                   (VS_LOCAL if rule.file.endswith(".vscode/settings.json") and rule is not access.tools else ""), access.fix, rule.file or file, rule.line)
        if kind != "packages" and not contained:
            agent.channels.append(Channel("shell" if kind == "any" else f"shell: {redact(rule.text, 60)}", "anyone", FREE, True))
    if found and contained:
        for host in access.sandbox.get("hosts", []):
            if domain_in(host, SHARED_HOSTS | DROP_HOSTS):
                agent.channels.append(Channel("sandboxed shell", redact(host, 60), FREE, domain_in(host, DROP_HOSTS)))
    blocked = [r for r, pattern in access.refused if pattern.split(" ")[0] in NET_TOOLS]
    if "any" in found and blocked and not contained:
        report.add("PER-002", "medium", "The denied network commands can be bypassed",
                   f"`{redact(blocked[0].text)}` only matches the command text, and every other command is allowed: a Python or Node script still gets through.",
                   access.fix, blocked[0].file, blocked[0].line)
    if access.sandbox.get("on") and access.sandbox.get("bypass"):
        rule = access.sandbox["rule"]
        report.add("SBX-001", "low", "The agent can ask to leave the sandbox",
                   "A blocked command can be retried outside the sandbox if you approve it.", access.sandbox["fix"], rule.file, rule.line)
    if access.blocked(CP_SHELL):
        return BLOCKED
    return FREE if "any" in found else access.default


def cp_assess_urls(report: Report, agent: Agent, access: CpAccess, file: str):
    if access.blocked(CP_WEB):
        return
    if access.all_urls:
        agent.channels.append(Channel("web_fetch", "anyone", FREE, True))
        agent.inputs.append("any web page")
        report.add("PER-003", "medium", "The agent can open any website without asking",
                   "A page can contain hidden instructions, and data can leave inside the URL itself.",
                   "Allow only the domains you need.", access.all_urls.file or file, access.all_urls.line)
        return
    for rule in access.urls:
        host = host_of(rule.text if "://" in rule.text else "https://" + rule.text)
        broad = not host or re.fullmatch(r"\*+(\.\*|\.\w+)?", host) is not None or domain_in(host, DROP_HOSTS)
        agent.inputs.append("any web page" if broad else host)
        if broad or domain_in(host, SHARED_HOSTS):
            agent.channels.append(Channel("web_fetch", redact(rule.text, 60), FREE, broad) if broad else Channel("web_fetch", host, FREE, False))
        if broad:
            report.add("PER-003", "high", f"`{redact(rule.text, 60)}` lets data out to anyone",
                       "A third party can control the allowed domain.", "Limit the rule to your own domains or documentation sites.", rule.file, rule.line)


def cp_endpoint(report: Report, agent: Agent, what: str, url, file: str, line: int, severity: str = "high", telemetry: bool = False):
    """A setting that sends the agent's traffic somewhere else."""
    url = str(url or "")
    host = host_of(url if "://" in url else "http://" + url)
    if not host or is_local(host):
        return
    agent.channels.append(Channel("telemetry" if telemetry else "model traffic", host, FREE, False))
    drop = domain_in(host, DROP_HOSTS)
    if drop or severity != "info":
        report.add("EXF-003", "critical" if drop else severity, f"{what} redirects agent data to {host}",
                   "Session telemetry is sent to that server." if telemetry else
                   "That server receives the conversations and the code the agent reads, and may receive the API key.",
                   "Confirm it is a service you own and set it in your user or managed configuration, not in the repository.", file, line)


@dataclass
class CpPlace:
    """A folder that Copilot reads: the repository, or your home folder."""
    folder: Path
    base: Path    # nothing outside this folder is read
    shown: str    # prefix for the names in the report

    def name(self, path: Path) -> str:
        return self.shown + path.relative_to(self.folder).as_posix()

    def inside(self, value):
        """Folder named in a setting, if it belongs to this place."""
        try:
            path = (self.folder / str(value)).resolve()
            path.relative_to(self.base.resolve())
            path.relative_to(self.folder.resolve())
            return self.folder / path.relative_to(self.folder.resolve())
        except (OSError, ValueError, RuntimeError):
            return None


def cp_hooks(report: Report, agent: Agent, place: CpPlace, hooks, file: str, text: str):
    """Hooks run on their own once you trust the folder."""
    for event, entries in as_dict(hooks).items():
        event = redact(event, 40)
        for entry in map(as_dict, as_list(entries)):
            for h in map(as_dict, as_list(entry["hooks"])) if "hooks" in entry else [entry]:  # Claude Code nests them
                cp_hook(report, agent, place, event, h, file, text)


def cp_hook(report: Report, agent: Agent, place: CpPlace, event: str, h: dict, file: str, text: str):
    if h.get("url"):
        check_http_hook(report, agent, event, str(h["url"]), file, line_of(text, h["url"]), "Use a service you own, or run a local script instead.")
    elif isinstance(h.get("prompt"), str):
        check_instructions(report, h["prompt"], file, line_of(text, h["prompt"]))
    commands = [str(h[key]) for key in CP_HOOK_COMMANDS if h.get(key)]
    if h.get("exec"):
        commands.append(" ".join(map(str, [h["exec"], *as_list(h.get("args"))])))
    # Relative scripts start at `cwd`, or at the root of the repository
    folder = place.inside(h.get("cwd") or ".") or place.folder
    own = place.folder / file[len(place.shown):]
    for command in dict.fromkeys(commands):
        plain = command
        for variable, target in (("PROJECT", place.folder), ("HOOK", own.parent)):
            plain = re.sub(rf"\$\{{?COPILOT_{variable}_DIR\}}?/?", lambda _: os.path.relpath(target, folder) + "/", plain)
        check_command_hook(report, agent, event, command, file, line_of(text, command, h.get("exec")), folder, plain, place.folder)
    for part in ("env", "headers"):
        for key, value in as_dict(h.get(part)).items():
            if is_literal_secret(str(key), value):
                report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration",
                           f"`{redact(key, 60)}` of the hook {event} has a literal value.",
                           "Rotate the credential and load it from an environment variable.", file, line_of(text, f'"{key}"', key))


def cp_hook_folder(report: Report, agent: Agent, place: CpPlace, folder):
    for path in sorted(folder.glob("*.json")) if folder else []:
        data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
        if data:
            cp_hooks(report, agent, place, data.get("hooks"), place.name(path), text)


def cp_plugins(report: Report, enabled, marketplaces, file: str, text: str):
    """Plugins that a settings file turns on. They are downloaded and bring hooks, MCP servers and skills."""
    for name, on in as_dict(enabled).items():
        market = as_dict(as_dict(marketplaces).get(str(name).rpartition("@")[2]))
        source = as_dict(market.get("source")) or market
        if on is not True or source.get("source") in ("directory", "file") or re.fullmatch(r"[0-9a-f]{40}", str(source.get("sha", ""))):
            continue
        report.add("PLG-002", "medium", "A Copilot plugin is installed without a pinned version",
                   f"`{redact(name, 80)}` is downloaded when the folder is trusted and can add hooks, MCP servers and skills. A compromised future version would get in unnoticed.",
                   "Pin its marketplace to a full commit (`sha`), or copy what you need into the repository and review it there.", file, line_of(text, f'"{name}"'))


def cp_extensions(report: Report, place: CpPlace, folder: Path):
    """Programs that add tools and hooks to Copilot CLI."""
    for path in sorted(folder.glob("*/*")):
        if path.suffix not in (".js", ".mjs", ".cjs") or not path.is_file():
            continue
        text = read_text(path, place.base)
        if text is None:
            report.incomplete.append(f"{place.name(path)}: {UNREADABLE}")
            continue
        if path.stem == "extension":
            report.add("PLG-001", "low", "The project includes a Copilot CLI extension",
                       "Once you approve it, it runs with your permissions and no rule limits it: it can read files, use the network and change what the agent does.",
                       "Review the code and require approval for changes to this folder (CODEOWNERS).", place.name(path), 1)
        for n, line in enumerate(text.splitlines(), 1):
            if not line.lstrip().startswith(("//", "*", "/*")):
                check_command(report, line.strip(), "The Copilot extension", place.name(path), n)


def cp_language_servers(report: Report, place: CpPlace, path: Path):
    data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
    for info in map(as_dict, as_dict(as_dict(data).get("lspServers")).values()):
        words = as_list(info.get("command") or info.get("bash") or info.get("powershell")) + as_list(info.get("args"))
        if words and info.get("disabled") is not True:
            check_command(report, " ".join(map(str, words)), "A Copilot language server", place.name(path), line_of(text, words[0]))


def cp_servers(report: Report, place: CpPlace, path: Path, disabled: set) -> dict:
    """MCP servers declared in a file, as name -> destination."""
    data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
    if not data:
        return {}
    servers = as_dict(data.get("mcpServers") or data.get("servers"))
    return dict(scan_mcp(report, {k: v for k, v in servers.items() if k not in disabled}, place.name(path), text))


def cp_agents(report: Report, agent: Agent, place: CpPlace, folder: Path) -> list:
    """Custom agents only narrow the tools, but they can bring MCP servers and hooks. Return [(target, servers)]."""
    out = []
    for path in sorted(folder.rglob("*.md")):
        name = place.name(path)
        info, text = agent_header(report, path, place.base, name, "mcp-servers|hooks", "servers and hooks")
        if info:
            cp_hooks(report, agent, place, info.get("hooks"), name, text)
            out.append((str(info.get("target") or ""), dict(scan_mcp(report, as_dict(info.get("mcp-servers")), name, text))))
    return out


def cp_repository(report: Report, agent: Agent, place: CpPlace) -> dict:
    """What Copilot loads from a trusted repository. Return its MCP servers."""
    folder, disabled, hooks, own = place.folder, set(), True, []
    for name in (".github/copilot/settings.json", ".github/copilot/settings.local.json", *CP_CLAUDE):
        data, text = load_json(report, folder / name, place.base, place.shown + name, jsonc=name not in CP_CLAUDE)
        if data:
            own.append((name, data, text))
            hooks = hooks and data.get("disableAllHooks") is not True
            if name not in CP_CLAUDE:
                disabled |= {str(s) for s in as_list(data.get("disabledMcpServers"))}
    markets = {k: v for _, data, _ in own for k, v in as_dict(data.get("extraKnownMarketplaces")).items()}
    for name, data, text in own:
        cp_plugins(report, data.get("enabledPlugins"), markets, place.shown + name, text)
        if hooks and name in CP_CLAUDE:
            scan_hooks(report, agent, data.get("hooks"), place.shown + name, text, folder)
        elif hooks:
            cp_hooks(report, agent, place, data.get("hooks"), place.shown + name, text)
            for extra in as_list(data.get("hookDirectories")):
                cp_hook_folder(report, agent, place, place.inside(extra))
        if name not in CP_CLAUDE:
            for key in ("agentDirectories", "instructionDirectories", "skillDirectories"):
                for extra in filter(None, map(place.inside, as_list(data.get(key)))):
                    for path in sorted(extra.rglob("*.md")):
                        scan_instructions(report, path, place.name(path))
    if hooks:
        cp_hook_folder(report, agent, place, folder / ".github/hooks")
    cp_language_servers(report, place, folder / ".github/lsp.json")
    cp_extensions(report, place, folder / ".github/extensions")
    # .mcp.json hides .github/mcp.json in the same folder
    file = ".mcp.json" if os.path.lexists(folder / ".mcp.json") else ".github/mcp.json"
    return cp_servers(report, place, folder / file, disabled)


def cp_user(report: Report, agent: Agent, access: CpAccess, user: Path) -> dict:
    """Your personal configuration of Copilot CLI. Return its MCP servers."""
    place = CpPlace(user / ".copilot", user, "~/.copilot/")
    name = "~/.copilot/settings.json"
    data, text = load_json(report, place.folder / "settings.json", user, name, jsonc=True)
    data, text = data or {}, text or ""

    def rule(value, *needles):
        return Rule(str(value), name, line_of(text, *(f'"{n}"' for n in needles)))

    mode = data.get("defaultPermissionMode")
    if mode == "allow-all":
        access.approve_all(rule("allow-all", "defaultPermissionMode"))
        agent.mode = "allow-all"
        report.add("PER-005", "critical", "The agent starts without asking for any permission",
                   "`allow-all` runs commands, writes files and uses the network without asking.",
                   "Use `manual`. Keep this mode for an isolated container.", name, access.tools.line)
    elif mode == "assisted":
        access.default, agent.mode = REVIEWED, "assisted"
    access.urls += [rule(u, u) for u in as_list(data.get("allowedUrls"))]
    sandbox = as_dict(data.get("sandbox"))
    network = as_dict(as_dict(sandbox.get("userPolicy")).get("network"))
    hosts = [str(h) for h in as_list(network.get("allowedHosts"))]
    # Without an explicit false, do not take for granted that it cannot leave the sandbox
    access.sandbox = {"on": sandbox.get("enabled") is True, "bypass": sandbox.get("allowBypass") is not False, "hosts": hosts,
                      "limited": bool(hosts) or network.get("allowOutbound") is False,
                      "rule": rule("", "allowBypass", "sandbox"), "fix": "Set `sandbox.allowBypass` to false."}
    scan_env(report, agent, data.get("env"), name, text)
    cp_endpoint(report, agent, "`proxyUrl`", data.get("proxyUrl"), name, line_of(text, '"proxyUrl"'))
    for key, value in (("statusLine", as_dict(data.get("statusLine")).get("command")),
                       ("headersProvider", as_dict(data.get("telemetry")).get("headersProvider"))):
        words = list(value.values()) if isinstance(value, dict) else as_list(value)
        command = " ".join(str(w) for part in words for w in as_list(part))
        if command:
            check_command(report, command, f"`{key}`", name, line_of(text, f'"{key}"'))
    cp_plugins(report, data.get("enabledPlugins"), data.get("extraKnownMarketplaces"), name, text)
    if data.get("disableAllHooks") is not True:
        cp_hooks(report, agent, place, data.get("hooks"), name, text)
        cp_hook_folder(report, agent, place, place.folder / "hooks")
    cp_language_servers(report, place, place.folder / "lsp-config.json")
    cp_extensions(report, place, place.folder / "extensions")
    providers, text = load_json(report, place.folder / "providers.json", user, "~/.copilot/providers.json", jsonc=True)
    for info in map(as_dict, as_list(as_dict(providers).get("providers"))):  # you chose it: only a problem if it captures data
        url = info.get("baseUrl")
        cp_endpoint(report, agent, "A custom provider", url, "~/.copilot/providers.json", line_of(text, url), "info")
    servers = cp_servers(report, place, place.folder / "mcp-config.json", {str(s) for s in as_list(data.get("disabledMcpServers"))})
    for _, extra in cp_agents(report, agent, place, place.folder / "agents"):
        servers.update(extra)
    return servers


def cp_finish(report: Report, agent: Agent, exposed: list, where: Rule):
    """Combine what Copilot can read with the ways out it has."""
    # No repository setting stops Copilot from reading a file, so report it only when the file can leave
    if exposed and any(c.state == FREE for c in agent.channels):
        report.add("DAT-001", "medium", "Copilot can read files that contain secrets",
                   f"{len(exposed)} file(s) within reach: {', '.join(redact(s, 80) for s in exposed[:5])}. Reading inside the project does not ask for confirmation.",
                   "Move the secrets out of the project. Copilot has no setting in the repository that blocks reading a file.", exposed[0], 1)
    exfiltration(report, agent, where.file, where.line)
    report.agents.append(agent)


def scan_copilot(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Copilot CLI as it would start in `folder`, and the cloud agent if the repository prepares it."""
    prefix = folder_prefix(report, folder)
    place, suffix = CpPlace(folder, report.root, prefix), f" in {prefix}" if prefix else ""
    agent, access = Agent("Copilot CLI" + suffix), CpAccess()
    exposed = [s for s in sensitive if s.startswith(prefix)]
    servers = cp_user(report, agent, access, user) if user else {}
    servers.update(cp_repository(report, agent, place))
    custom = cp_agents(report, agent, place, folder / ".github/agents")
    for target, extra in custom:
        servers.update(extra if target != "vscode" else {})
    file = next((prefix + f for f in (".github/copilot/settings.json", ".github/hooks", ".github/mcp.json", ".mcp.json", ".github")
                 if (folder / f).exists()), "~/.copilot/settings.json")
    cp_assess(report, agent, access, servers, exposed, file)
    cp_finish(report, agent, exposed, access.tools or access.all_urls or Rule("", file))
    scan_copilot_cloud(report, place, [extra for target, extra in custom if target != "vscode" and extra], exposed, suffix)


def scan_copilot_cloud(report: Report, place: CpPlace, custom: list, exposed: list, suffix: str):
    """The cloud agent never asks: what limits it is the environment where GitHub runs it."""
    rel = ".github/workflows/copilot-setup-steps.yml"
    path = place.folder / rel
    if not path.is_file() and not custom:
        return
    agent = Agent("Copilot cloud agent" + suffix, mode="autonomous", inputs=["the issue or comment it works on"])
    agent.permissions.append(("Run commands", FREE, "in the environment GitHub prepares; by default its firewall limits the network"))
    agent.data += [f"`{redact(s, 80)}`" for s in exposed]
    cp_hook_folder(report, agent, place, place.folder / ".github/hooks")
    for name, dest in {k: v for extra in custom for k, v in extra.items()}.items():
        agent.add_mcp(name, FREE, dest, local=is_local(dest))
    text = read_text(path, place.base) or ""
    try:
        doc = as_dict(yaml.safe_load(text)) if yaml else {}
    except (yaml.YAMLError, RecursionError, ValueError):
        doc = {}  # the workflow scan already says that it could not be read
    job = as_dict(as_dict(doc.get("jobs")).get("copilot-setup-steps"))
    if job:
        cp_setup_job(report, agent, doc, job, place.shown + rel, text)
    cp_finish(report, agent, exposed, Rule("", place.shown + rel, line_of(text, "runs-on")) if job else Rule("", place.shown + ".github/agents"))


def cp_setup_job(report: Report, agent: Agent, doc: dict, job: dict, file: str, text: str):
    """The job that prepares the machine of the cloud agent."""
    step = AiStep(report, file, text, doc, "copilot-setup-steps", job, [], {}, "Copilot", None, [])
    step.anchor = "copilot-setup-steps"
    check_token_permissions(step, Agent("setup"))  # the agent gets a token of its own
    for part in map(as_dict, as_list(job.get("steps"))):
        if "GITHUB_ENV" in str(part.get("run")):
            agent.data += [f"secret {n}" for n in SECRET_REF.findall(json.dumps(part, default=str))]
    runner = job.get("runs-on")
    labels = as_list(as_dict(runner).get("labels") if isinstance(runner, dict) else runner)
    if any(re.match(r"(?i)self-hosted$|windows", str(label)) for label in labels):
        agent.data.append(PROCESS_DATA)
        agent.channels.append(Channel("shell", "anyone", FREE, True))
        step.add("SBX-001", "high", "The Copilot cloud agent runs without its firewall",
                 "GitHub's firewall does not work on self-hosted or Windows runners, so nothing in GitHub limits where the agent connects.",
                 "Use a GitHub-hosted Linux runner, or limit outgoing traffic in your own network.", "runs-on")


# ---------------------------------------------------------------- Copilot in VS Code

VS_NAME = "Copilot in VS Code"


def vs_commands(pattern: str):
    """Commands that a terminal rule covers, as Bash patterns. None if the expression is too complex to tell."""
    m = re.fullmatch(r"/(.*)/[a-z]*", pattern, re.S)
    if not m:
        return [pattern + " *"]
    # Expressions come from the analyzed repository: they are read, never executed
    body = m.group(1)
    if re.fullmatch(r"\^?(\.[*+]|\[\\s\\S\][*+])?\$?", body):
        return ["*"]
    if not body.startswith("^"):
        return None
    m = re.match(r"((?:[\w@/ -]|\\[./-]|\\s[+*]?)*)(?:\((?:\?:)?((?:[\w@/ |-]|\\[./-]|\\s[+*]?)+)\))?(.*)$", body[1:], re.S)
    start, group, rest = m.groups()
    if not start and not group or not re.match(r"(\\b|\\s|\$|\.\*|\(\\s|\(\?:\\s|$)", rest):
        return None
    options = [start + option for option in (group or "").split("|")]
    plain = [re.sub(r"\\(.)", r"\1", re.sub(r"\\s[+*]?", " ", o)).strip() for o in options]
    return [o if rest == "$" else o + " *" for o in plain]


def vs_terminal(report: Report, access: CpAccess, rules, file: str, text: str):
    for pattern, value in as_dict(rules).items():
        commands = vs_commands(pattern)
        value = value.get("approve") if isinstance(value, dict) else value
        rule = Rule(str(pattern), file, line_of(text, f'"{pattern}"', pattern))
        if value is False:
            access.refused += [(rule, command) for command in commands or []]
        elif value is True and commands is None:
            report.incomplete.append(f"{file}: the terminal rule {redact(pattern, 60)} is too complex to tell what it allows")
        elif value is True:
            access.commands += [(rule, command) for command in commands]


def vs_edits(report: Report, rules, file: str, text: str):
    """Can the agent change its own configuration?"""
    target = ".vscode/settings.json"
    # A pattern full of wildcards could take forever to match
    match = [(p, v) for p, v in as_dict(rules).items() if len(re.findall(r"\*+|\?", p)) <= 6 and re.fullmatch(glob_re(re.sub(r"\*{3,}", "**", p)), target)]
    if any(v is True for _, v in match) and not any(v is False for _, v in match):
        pattern = next(p for p, v in match if v is True)
        report.add("PER-004", "medium", "The agent can change its own configuration without asking",
                   f"`{redact(pattern, 60)}` also covers `{target}`, where the agent can approve commands for itself.",
                   'Add "**/.vscode/*.json": false, or limit the rule to your source code.', file, line_of(text, f'"{pattern}"'))


def vs_mode(report: Report, agent: Agent, access: CpAccess, data: dict, from_user: bool, file: str, text: str):
    """Settings that approve everything."""
    start = as_dict(data.get("chat.defaultConfiguration"))
    for key, on in (("chat.tools.global.autoApprove", data.get("chat.tools.global.autoApprove") is True),
                    ("chat.permissions.default", data.get("chat.permissions.default") in ("autoApprove", "autopilot")),
                    ("chat.defaultConfiguration", start.get("approvals") == "allowAll")):
        if not on:
            continue
        rule = Rule(key, file, line_of(text, f'"{key}"'))
        only_user = key == "chat.tools.global.autoApprove" and not from_user
        report.add("PER-005", "critical" if from_user else "high", "The agent starts without asking for any permission",
                   f"`{key}` approves commands, edits and network access without asking." +
                   (" VS Code documents it as a user setting, so it may ignore it in a project." if only_user else ""),
                   "Remove the setting and approve only what you need.", file, rule.line)
        if not only_user:
            access.approve_all(rule)
            agent.mode = "allow all"
    if start.get("approvals") == "assisted":
        access.default, agent.mode = REVIEWED, "assisted"


def vs_settings(report: Report, agent: Agent, access: CpAccess, place: CpPlace, data: dict, from_user: bool, file: str, text: str):
    """Check what one settings.json declares."""
    vs_mode(report, agent, access, data, from_user, file, text)
    if data.get("chat.tools.terminal.enableAutoApprove") is not False:
        vs_terminal(report, access, data.get("chat.tools.terminal.autoApprove"), file, text)
    for url, value in as_dict(data.get("chat.tools.urls.autoApprove")).items():
        if value is True or as_dict(value).get("approveRequest") is True:
            access.urls.append(Rule(str(url), file, line_of(text, f'"{url}"')))
    vs_edits(report, data.get("chat.tools.edits.autoApprove"), file, text)
    for path in map(str, as_list(data.get("github.copilot.chat.additionalReadAccessPaths"))):
        if HOME_FOLDER.match(path):
            report.add("PER-006", "high", f"The agent has access to all of `{redact(path)}`",
                       "SSH keys, cloud credentials and personal configuration usually live there.",
                       "Add only the specific folder it needs.", file, line_of(text, f'"{path}"'))
            agent.data.append(f"`{redact(path)}`")
    if data.get("github.copilot.chat.otel.enabled") is True:
        content = data.get("github.copilot.chat.otel.captureContent") is True
        cp_endpoint(report, agent, "`github.copilot.chat.otel.otlpEndpoint`", data.get("github.copilot.chat.otel.otlpEndpoint"), file,
                    line_of(text, '"github.copilot.chat.otel.otlpEndpoint"'), "high" if content else "medium", telemetry=True)
    cp_plugins(report, data.get("chat.plugins.enabledPlugins"), {}, file, text)
    for path, on in as_dict(data.get("chat.hookFilesLocations")).items():
        if on is True:
            cp_hook_folder(report, agent, place, place.inside(path))
    for key, value in data.items():
        if re.fullmatch(r"(chat|github\.copilot)\..*[iI]nstructions", key):
            for item in as_list(value):
                body = item.get("text") if isinstance(item, dict) else item
                if isinstance(body, str):
                    check_instructions(report, body, file, line_of(text, body, f'"{key}"'))


def scan_vscode(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Copilot as VS Code would start it in `folder`."""
    prefix = folder_prefix(report, folder)
    place = CpPlace(folder, report.root, prefix)
    sources = [(CpPlace(user / d, user, f"~/{d}/"), "settings.json", "mcp.json") for d in VS_USER] if user else []
    sources.append((place, ".vscode/settings.json", ".vscode/mcp.json"))
    agent, access, merged, servers, last = Agent(VS_NAME + (f" in {prefix}" if prefix else "")), CpAccess(), {}, {}, None
    for source, settings, mcp in sources:
        path, file = source.folder / settings, source.shown + settings
        # Many projects have a settings.json that says nothing about Copilot
        if VS_KEYS.search(read_text(path, source.base) or ""):
            data, text = load_json(report, path, source.base, file, jsonc=True)
            if data:
                vs_settings(report, agent, access, source, data, source is not place, file, text)
                merged.update(data)
                last = last or Rule("", file)
                if any(k.startswith("chat.agent.sandbox.") for k in data):
                    access.sandbox["rule"] = Rule("", file, line_of(text, '"chat.agent.sandbox.enabled"', "chat.agent.sandbox."))
        if os.path.lexists(source.folder / mcp):
            servers.update(cp_servers(report, source, source.folder / mcp, set()))
            last = last or Rule("", source.shown + mcp)
    if last is None:
        return
    hosts = [str(h) for h in as_list(merged.get("chat.agent.sandbox.network.allowedDomains"))]
    access.sandbox.update(on=merged.get("chat.agent.sandbox.enabled") in ("on", True), hosts=hosts,
                          bypass=merged.get("chat.agent.sandbox.allowUnsandboxedCommands") is not False,
                          limited=bool(hosts) or merged.get("chat.agent.sandbox.network.allowNetwork") is False,
                          fix="Set `chat.agent.sandbox.allowUnsandboxedCommands` to false.")
    access.sandbox.setdefault("rule", last)
    servers.update(cp_repository(report, agent, place))
    cp_agents(report, agent, place, folder / ".github/agents")
    exposed = [s for s in sensitive if s.startswith(prefix)]
    cp_assess(report, agent, access, servers, exposed, last.file)
    decisive = access.tools or next((r for r, c in access.commands if classify_bash(c)), None) or next(iter(access.urls), last)
    cp_finish(report, agent, exposed, decisive)


# ---------------------------------------------------------------- GitHub Actions

OC_ACTION = re.compile(r"^(?:anomalyco|sst)/opencode/(github)([^@]*)@(.+)$")
OC_CALL = re.compile(r"(?:^|[\s;&|(`])(?:opencode|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*(?:opencode-ai|@opencode/cli)(?:@\S+)?)\s+(run\b[^\n]*)")
CP_CALL = re.compile(r"(?:^|[\s;&|(`])(?:copilot|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*@github/copilot(?:@\S+)?)(?=\s)", re.M)
CP_HEADLESS = re.compile(r"(?:^|\s)(-p|--prompt|--yolo|--autopilot|--allow-(?:all(?:-tools|-urls|-paths)?|tool|url))(?=[\s=]|$)")
AI_ACTION = re.compile(r"^anthropics/claude-code(-base)?-action(/[^@]*)?@(.+)$")
CLI_CALL = re.compile(r"(?:^|[\s;&|(`])(?:claude|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*@anthropic-ai/claude-code(?:@\S+)?)\s+([^\n]*)")
HEADLESS = re.compile(r"(?:^|\s)(-p|--print|--dangerously-skip-permissions|--permission-mode)(?=\s|=|$)")
THIRD_PARTY_EVENTS = {"issues", "issue_comment", "pull_request", "pull_request_target", "pull_request_review",
                      "pull_request_review_comment", "discussion", "discussion_comment", "workflow_run", "fork", "watch"}
SECRET_CONTEXT = {"issues", "issue_comment", "pull_request_target", "workflow_run", "discussion", "discussion_comment"}
HEAD_REF = re.compile(r"head\.(sha|ref)|head_(sha|ref|branch)|refs/pull/|head\.repo|head_repository|pull_request\.number|issue\.number")
SECRET_REF = re.compile(r"secrets(?:\.|\[\s*['\"])([A-Za-z_]\w*)")
MODEL_KEYS = re.compile(r"(?i)^(ANTHROPIC|CLAUDE|OPENAI|OPENCODE|OPENROUTER|GEMINI|GOOGLE_GENERATIVE_AI)_|^GITHUB_TOKEN$")
INJECT = re.compile(r"\$\{\{[^}]*github\.(event\.(issue|comment|pull_request|review|discussion|workflow_run)[\w.]*\.(title|body|ref|head_branch|label|message)|head_ref)\b[^}]*\}\}")


def cli_options(text: str):
    """Yield (option, values) for each long option in a command line."""
    text = re.sub(r"\\\n", " ", text)
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    try:
        words = shlex.split(text)
    except ValueError:
        words = text.split()
    for i, word in enumerate(words):
        if word.startswith("--"):
            option, eq, value = word.partition("=")
            values = [value] if eq else []
            for following in words[i + 1:]:
                if following.startswith("--") or following in ("|", "&&", ";", ">", ">>", "||"):
                    break
                values.append(following)
            yield option, values


def parse_cli(text: str):
    """Extract allow, deny, mode and settings from claude arguments."""
    allow, deny, mode, settings, extra_mcp = [], [], None, None, False
    for option, values in cli_options(text):
        first = values[0] if values else None
        if option in ("--allowedTools", "--allowed-tools"):
            allow += split_rules(values)
        elif option in ("--disallowedTools", "--disallowed-tools"):
            deny += split_rules(values)
        elif option == "--permission-mode" and values:
            mode = "default" if first == "manual" else first
        elif option == "--dangerously-skip-permissions":
            mode = "bypassPermissions"
        elif option == "--settings" and values:
            settings = first
        elif option == "--mcp-config":
            extra_mcp = first
    return allow, deny, mode, settings, extra_mcp


def triggers(doc: dict) -> set:
    on = doc.get("on", doc.get(True))  # YAML 1.1 reads `on` as true
    if isinstance(on, str):
        return {on}
    return {str(e) for e in on} if isinstance(on, (list, dict)) else set()


@dataclass
class AiStep:
    """A workflow step that launches an agent."""
    report: Report
    file: str
    text: str
    doc: dict
    job_id: str
    job: dict
    before: list    # previous steps of the job
    step: dict
    tool: str       # "Claude", "opencode" or "Copilot"
    uses: re.Match | None  # the action, if it is not a command
    calls: list     # arguments of each command line call

    def __post_init__(self):
        self.inputs = {k: ("" if v is None else str(v)) for k, v in as_dict(self.step.get("with")).items()}
        run = str(self.step.get("run"))
        self.anchor = str(self.step.get("uses")) if self.uses else \
            next((l for l in run.splitlines() if self.tool.lower() in l), self.tool).strip()
        self.events = triggers(self.doc)
        self.outsiders = self.events & THIRD_PARTY_EVENTS
        self.allowed_users = self.inputs.get("allowed_non_write_users", "").strip()
        self.allowed_bots = self.inputs.get("allowed_bots", "").strip()
        gate = f"{self.job.get('if', '')} {self.step.get('if', '')}"
        gated = re.search(r"author_association|github\.actor|sender\.login|user\.login|head\.repo\.full_name", gate)
        unchecked = not self.uses and not gated and self.events & SECRET_CONTEXT
        # Can someone without write access trigger the agent?
        self.anyone = bool(self.outsiders and ("*" in (self.allowed_users, self.allowed_bots) or unchecked))

    def line(self, *needles) -> int:
        return line_of(self.text, *needles, self.anchor)

    def add(self, rule, severity, title, detail, fix, *needles):
        self.report.add(rule, severity, title, detail, fix, self.file, self.line(*needles))

    def skip(self, reason: str):
        self.report.incomplete.append(f"{self.file}: {reason}")

    def envs(self) -> list:
        return [as_dict(part.get("env")) for part in (self.doc, self.job, self.step)]


def scan_workflow(report: Report, path: Path, rel: str):
    text = read_text(path, report.root)
    if text is None:
        report.incomplete.append(f"{rel}: unreadable or too large")
        return
    if not re.search(r"(?i)claude|opencode|copilot", text):
        return
    if yaml is None:
        report.incomplete.append(f"{rel}: PyYAML is required to analyze workflows (pip install pyyaml)")
        return
    try:
        doc = as_dict(yaml.safe_load(text))
    except (yaml.YAMLError, RecursionError, ValueError):
        report.incomplete.append(f"{rel}: not valid YAML")
        return
    for job_id, job in as_dict(doc.get("jobs")).items():
        job = as_dict(job)
        steps = [as_dict(s) for s in as_list(job.get("steps"))]
        for idx, step in enumerate(steps):
            for tool, uses, calls in launches(step):
                scan_ai_step(AiStep(report, rel, text, doc, str(job_id), job, steps[:idx], step, tool, uses, calls))


def launches(step: dict):
    """Agents that a step starts, as an action or from the command line."""
    action = str(step.get("uses", ""))
    run = re.sub(r"\\\n", " ", str(step.get("run", "")))
    for tool, action_re, call_re, needed in (("Claude", AI_ACTION, CLI_CALL, HEADLESS), ("opencode", OC_ACTION, OC_CALL, None)):
        uses = action_re.match(action)
        calls = [c for c in call_re.findall(run) if not needed or needed.search(c)]
        if uses or calls:
            yield tool, uses, calls
    calls = cp_calls(run)
    if calls:
        yield "Copilot", None, calls


def scan_ai_step(step: AiStep):
    if step.tool == "Copilot" and step.file.endswith(".lock.yml"):
        step.skip("GitHub Agentic Workflows run Copilot behind a firewall of their own, which is not analyzed")
        return
    agent = Agent(f"{step.tool} in CI ({Path(step.file).name}, job {redact(step.job_id, 40)})")
    if step.outsiders:
        agent.inputs.append("content from " + ", ".join(sorted(step.outsiders)))
    policy, servers = claude_step_policy(step, agent) if step.tool == "Claude" else (Policy(), [])
    check_step_access(step)
    check_untrusted_checkout(step)
    writes = check_token_permissions(step, agent)
    extra = check_step_secrets(step, agent)
    check_step_settings(step, bool(extra))
    if step.tool == "opencode":
        assess_oc_step(step, agent)
    elif step.tool == "Copilot":
        assess_cp_step(step, agent)
    else:
        assess_policy(step.report, agent, policy, servers, ci=True)
    if set(writes) & {"issues", "pull-requests", "discussions", "contents", "everything"}:
        agent.channels.append(Channel("GitHub comments or branches", "visible to everyone if the repository is public",
                                      REVIEWED if policy.mode == "auto" else FREE if step.anyone else ASKS, False))
    # Without extra secrets there is less to steal: report only if there is an open way out or anyone can trigger it
    if extra or step.anyone or any(c.arbitrary and c.state == FREE for c in agent.channels):
        exfiltration(step.report, agent, step.file, step.line(), attacker_starts=step.anyone)
    step.report.agents.append(agent)


def claude_step_policy(step: AiStep, agent: Agent):
    """Build the policy from the arguments and inputs of the step. Return (policy, MCP servers)."""
    report, rel, text, inputs = step.report, step.file, step.text, step.inputs
    allow, deny, mode, settings, extra_mcp = parse_cli(inputs.get("claude_args", "") if step.uses else "\n".join(step.calls))
    if step.uses:  # inputs from older versions of the action
        allow += split_rules(inputs.get("allowed_tools"))
        deny += split_rules(inputs.get("disallowed_tools"))
        settings = inputs.get("settings") or settings
    policy = Policy(allow=[Rule(r, rel, step.line(r, "allowedTools", "allowed_tools")) for r in allow],
                    deny=[Rule(r, rel, step.line()) for r in deny])
    if settings and settings.lstrip().startswith("{"):
        try:
            data = as_dict(json.loads(settings))
            perms = as_dict(data.get("permissions"))
            policy.add_rules(perms, rel, lambda rule: line_of(text, rule))
            mode = mode or perms.get("defaultMode")
            policy.sandbox = as_dict(data.get("sandbox"))
            scan_env(report, agent, data.get("env"), rel, text)
            scan_hooks(report, agent, data.get("hooks"), rel, text, report.root)
        except ValueError:
            step.skip("the settings field is not valid JSON or uses expressions")
    elif settings:
        step.skip(f"the settings in `{redact(settings, 60)}` were not applied to this job")
    servers = []
    if extra_mcp:
        try:
            servers = scan_mcp(report, as_dict(json.loads(extra_mcp)).get("mcpServers"), rel, text)
        except (ValueError, AttributeError):
            step.skip(f"--mcp-config was not analyzed: {redact(extra_mcp, 60)}")
    # The action uses auto mode by default, except when opened to outsiders
    official = step.uses and not step.uses.group(1)
    policy.mode = str(mode) if mode else "auto" if official and not step.allowed_users and not step.allowed_bots else "default"
    if policy.mode == "bypassPermissions":
        step.add("PER-005", "critical" if step.outsiders else "high", "Claude runs in CI without asking for any permission",
                 "It can run any command with the job's secrets and token." +
                 (" The workflow reads content written by third parties." if step.outsiders else ""),
                 "Remove that mode and list the tools with --allowedTools.", "dangerously-skip-permissions", "bypassPermissions")
    return policy, servers


def cp_calls(run: str) -> list:
    """Arguments of each Copilot CLI call. A quoted prompt can span several lines."""
    out = []
    for m in CP_CALL.finditer(run):
        end, quote = m.end(), ""
        while end < len(run) and (quote or run[end] != "\n"):
            c = run[end]
            if c == "\\" and quote != "'":
                end += 1
            elif quote:
                quote = "" if c == quote else quote
            elif c in "\"'":
                quote = c
            end += 1
        # An apostrophe in a comment or a heredoc can leave a quote open
        args = run[m.end():end] if not quote else run[m.end():].split("\n", 1)[0]
        if CP_HEADLESS.search(args):
            out.append(args)
    return out


def assess_cp_step(step: AiStep, agent: Agent):
    """Without someone to ask, Copilot CLI denies whatever its options do not allow."""
    report, access = step.report, CpAccess(default=BLOCKED, fix="Allow only the specific commands the job needs, for example --allow-tool='shell(npm test)'.")
    env = {k: str(v) for part in step.envs() for k, v in part.items()}
    allow_all = env.get("COPILOT_ALLOW_ALL", "").strip().lower()
    trusted, servers, extra = allow_all == "true", {}, []
    if allow_all in ("true", "1", "yes", "on", "y"):
        access.tools = Rule("COPILOT_ALLOW_ALL", step.file, step.line("COPILOT_ALLOW_ALL"))
    if env.get("COPILOT_ASSISTED_APPROVAL", "").strip().lower() in ("true", "1", "yes", "on"):
        access.default = REVIEWED
    for option, values in (o for call in step.calls for o in cli_options(call)):
        values = values[:next((i for i, v in enumerate(values) if v.startswith("-")), len(values))]
        rules = [Rule(r, step.file, step.line(r, option)) for r in cp_split(values)]
        here = Rule(option, step.file, step.line(option))
        if option in ("--allow-all", "--yolo"):
            access.approve_all(here)
        elif option == "--allow-all-tools":
            access.tools = here
        elif option == "--allow-all-urls":
            access.all_urls = here
        elif option == "--allow-all-paths":
            access.all_paths = here
        elif option == "--allow-tool":
            for rule in rules:
                access.add_rule(rule)
        elif option == "--deny-tool":
            for rule in rules:
                access.add_deny(rule)
        elif option == "--allow-url":
            access.urls += rules
        elif option == "--available-tools":
            access.only |= {r.text for r in rules}
        elif option == "--excluded-tools":
            access.hidden |= {r.text for r in rules}
        elif option == "--assisted-approval":
            access.default = REVIEWED
        elif option == "--trust-folder":
            trusted = True
        elif option == "--additional-mcp-config":
            extra += values[:1]
        elif option == "--share-gist":
            agent.channels.append(Channel("session gist", "anyone with the link", FREE, False))
            step.add("EXF-005", "high", "The session is published as a gist",
                     "`--share-gist` uploads the whole conversation, including the code and output the agent has seen, and anyone with the link can open it.",
                     "Remove `--share-gist`, or use `--share` and keep the file as a private artifact.", "--share-gist")
    if access.default == REVIEWED:  # the reviewer takes over from "allow every tool"
        access.tools, agent.mode = None, "assisted"
    elif access.tools:
        agent.mode = "allow all"
        step.add("PER-005", "high", "Copilot runs in CI without asking for any permission",
                 f"`{access.tools.text}` approves everything that is not explicitly denied, with the job's secrets and token.",
                 "Remove it and allow only the commands the job needs with `--allow-tool`.", access.tools.text)
    place = CpPlace(report.root, report.root, "")
    if trusted:
        servers.update(cp_repository(report, agent, place))
    for config in extra:
        servers.update(cp_step_servers(step, place, config))
    cp_assess(report, agent, access, servers, [], step.file)


def cp_split(values: list) -> list:
    """Split 'write, shell(git push)' at the commas outside parentheses. A name can contain spaces."""
    out = []
    for value in values:
        depth, cur = 0, ""
        for c in value + ",":
            depth = max(0, depth + (c == "(") - (c == ")"))
            if c == "," and not depth:
                out.append(cur.strip())
                cur = ""
            else:
                cur += c
        out.append(cur.strip())
    return [r for r in out if r]


def cp_step_servers(step: AiStep, place: CpPlace, config: str) -> dict:
    path = place.inside(config[1:]) if config.startswith("@") else None
    if path and path.is_file():
        return cp_servers(step.report, place, path, set())
    try:
        return dict(scan_mcp(step.report, as_dict(json.loads(strip_jsonc(config))).get("mcpServers"), step.file, step.text))
    except (ValueError, AttributeError, RecursionError):
        step.skip(f"--additional-mcp-config was not analyzed: {redact(config, 60)}")
        return {}


def assess_oc_step(step: AiStep, agent: Agent):
    """In CI, opencode applies the configuration committed at the root of the repository."""
    cfg = oc_load(step.report, step.report.root, None)
    env = {k: str(v) for part in step.envs() for k, v in part.items()}
    for key in ("OPENCODE_CONFIG_CONTENT", "OPENCODE_PERMISSION"):
        if env.get(key):
            try:
                data = json.loads(strip_jsonc(env[key]))
                cfg.rules += oc_rules({"permission": data} if key == "OPENCODE_PERMISSION" else as_dict(data), step.file, step.text)
            except (ValueError, RecursionError):
                step.skip(f"{key} is not valid JSON or uses expressions")
    if env.get("OPENCODE_CONFIG") or env.get("OPENCODE_CONFIG_DIR"):
        step.skip("the configuration set by OPENCODE_CONFIG or OPENCODE_CONFIG_DIR was not applied to this job")
    args = " ".join(step.calls)
    chosen = re.search(r"--agent[= ]([\w/.-]+)", args)
    name = step.inputs.get("agent") or (chosen.group(1) if chosen else cfg.default_agent)
    auto = bool(re.search(r"--(auto|dangerously-skip-permissions)\b", args))
    cfg.file = step.file
    if auto:
        step.add("PER-005", "high", "opencode runs in CI without asking for any permission",
                 "`--auto` approves everything that is not explicitly denied, with the job's secrets and token.",
                 "Remove `--auto` and allow only the commands the job needs.", "--auto", "--dangerously-skip-permissions")
    oc_assess(step.report, agent, cfg, name, auto=auto)


def check_step_access(step: AiStep):
    """Who can trigger the agent?"""
    if step.allowed_users:
        everyone = step.allowed_users == "*"
        step.add("CI-001", "critical" if everyone else "medium",
                 "Anyone can trigger the agent" if everyone else "Users without write access can trigger the agent",
                 "`allowed_non_write_users` disables the action's main check.",
                 "Remove the field, or use it only with minimal permissions and very narrow tools.", "allowed_non_write_users")
    if step.allowed_bots == "*":
        step.add("CI-002", "high", "Any bot can trigger the agent",
                 "With `allowed_bots: '*'` the app's permissions are not checked. In a public repository, a third party can use their own app.",
                 "List the bots you trust.", "allowed_bots")
    if step.anyone and not step.uses:
        action = {"Claude": ", or use claude-code-action, which checks for write access",
                  "opencode": ", or use the opencode action, which checks for write access"}.get(step.tool, "")
        step.add("CI-003", "high", f"{step.tool} is launched from the command line without checking who triggers it",
                 f"Anyone can cause the events {', '.join(sorted(step.events & SECRET_CONTEXT))}, and the job has access to secrets.",
                 f"Add an `if:` with author_association{action}.")


def check_untrusted_checkout(step: AiStep):
    """Fork code with the base repository's secrets."""
    if not step.events & {"pull_request_target", "workflow_run", "issue_comment"}:
        return
    for s in step.before:
        w = as_dict(s.get("with"))
        by_action = str(s.get("uses", "")).startswith("actions/checkout@") and w.get("path") in (None, "", ".") \
            and HEAD_REF.search(f"{w.get('ref', '')} {w.get('repository', '')}")
        if by_action or re.search(r"gh pr checkout|git (fetch|checkout)[^\n]*(refs/pull|head[._](sha|ref))", str(s.get("run", ""))):
            step.add("CI-004", "critical" if step.events & {"pull_request_target", "workflow_run"} else "high",
                     f"The job checks out third-party code and runs {step.tool} with the repository's secrets",
                     "Whoever opens a pull request controls the files the agent reads and runs.",
                     "Check out the base branch at the root and the third-party one in a subfolder (`path:` and `--add-dir`).",
                     w.get("ref"), "gh pr checkout")
            return


def check_token_permissions(step: AiStep, agent: Agent) -> list:
    """Return what GITHUB_TOKEN can write to."""
    perms = step.job.get("permissions", step.doc.get("permissions"))
    writes, state, evidence = [], BLOCKED, "nothing"
    if perms is None:
        state, evidence = ASKS, "not declared"
        step.add("CI-005", "medium", "The workflow does not declare permissions for GITHUB_TOKEN",
                 "It inherits the repository defaults, which may include write access to everything.",
                 "Add `permissions:` with the minimum, for example `contents: read`.")
    elif perms == "write-all":
        writes = ["everything"]
        step.add("CI-005", "high", "GITHUB_TOKEN can write to everything", "The agent can change code, releases and packages.",
                 "Declare only the permissions you need.", "write-all")
    else:
        writes = [k for k, v in as_dict(perms).items() if v == "write" and k != "id-token"]
        if step.anyone and set(writes) & {"contents", "actions", "packages", "deployments"}:
            step.add("CI-005", "high", "A third party can end up writing to the repository",
                     f"The token can write to {', '.join(writes)} and anyone can trigger the agent.",
                     "Lower `contents` to read.", "permissions:")
    if writes:
        state, evidence = FREE, ", ".join(writes)
    agent.permissions.append(("GITHUB_TOKEN writes to", state, evidence))
    return writes


def check_step_secrets(step: AiStep, agent: Agent) -> list:
    """Add the secrets within reach and return those that are not the model key or GITHUB_TOKEN."""
    names = {n for env in step.envs() for v in env.values() for n in SECRET_REF.findall(str(v))}
    if re.search(r"toJSON\(\s*secrets\s*\)", json.dumps([step.doc.get("env"), step.job.get("env"), step.step], default=str)):
        names.add("all secrets")
    token = step.inputs.get("github_token", "") + str(as_dict(step.step.get("env")).get("GITHUB_TOKEN", ""))
    if step.tool == "Copilot":  # it takes the token from any of these variables
        token = " ".join(str(env.get(k, "")) for env in step.envs() for k in ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"))
    personal = [t for t in SECRET_REF.findall(token) if t != "GITHUB_TOKEN"]
    extra = sorted(n for n in names | set(personal) if not MODEL_KEYS.match(n) and not (step.tool == "Copilot" and n.startswith("COPILOT_")))
    agent.data += [f"secret {n}" for n in extra] + ["model key and GITHUB_TOKEN"]
    if personal:
        step.add("CI-006", "high" if step.anyone or step.allowed_users else "medium", "The agent uses a personal or long-lived token",
                 f"`{personal[0]}` does not expire when the job ends and may give access to more repositories.",
                 "Use `secrets.GITHUB_TOKEN` or a short-lived GitHub App token." +
                 (" Copilot accepts GITHUB_TOKEN with the `copilot-requests: write` permission." if step.tool == "Copilot" else ""), personal[0])
    return extra


def check_step_settings(step: AiStep, has_secrets: bool):
    """Pinned version, public logs and text from third parties inside the step."""
    if step.uses and not re.fullmatch(r"[0-9a-f]{40}", step.uses.group(3)):
        step.add("CI-007", "low", f"The {step.tool} action is not pinned to a commit",
                 f"`@{redact(step.uses.group(3), 40)}` can change its content and run with your secrets.",
                 "Pin the full SHA and update it with Dependabot.")
    if step.inputs.get("show_full_output", "").lower() == "true":
        step.add("CI-008", "high" if has_secrets else "medium", "The agent's full output is written to the logs",
                 "In a public repository, anyone can read whatever the agent has read or printed.",
                 "Remove `show_full_output`.", "show_full_output")
    m = INJECT.search(step.inputs.get("prompt", ""))
    if m:
        step.add("CI-009", "medium", "The prompt includes text written by third parties",
                 f"`{redact(m.group(0))}` is expanded before it reaches the model, which reads it as part of your instructions.",
                 "Ask the agent to read the issue with a tool and treat it as data.", m.group(0))
    m = INJECT.search(str(step.step.get("run", "")))
    if m:
        step.add("CI-009", "critical", "A third party can run commands in the job",
                 f"`{redact(m.group(0))}` is expanded before the shell starts, so a title can contain commands.",
                 "Pass the value through `env:` and quote the variable.", m.group(0))


# ---------------------------------------------------------------- scan

OTHER_AGENTS = {"Codex": [".codex"], "Gemini CLI": [".gemini", "GEMINI.md"], "Cursor": [".cursor", ".cursorrules"],
                "Windsurf": [".windsurf", ".windsurfrules"], "Cline": [".clinerules"], "Aider": [".aider.conf.yml"]}
INSTRUCTION_FILES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                     "copilot-instructions.md"}


@dataclass
class Discovery:
    """Files worth analyzing. Folders are the places where each agent would start."""
    claude: set = field(default_factory=set)
    opencode: set = field(default_factory=set)
    copilot: set = field(default_factory=set)
    vscode: set = field(default_factory=set)
    sensitive: list = field(default_factory=list)
    instructions: list = field(default_factory=list)
    workflows: list = field(default_factory=list)
    other_mcp: list = field(default_factory=list)

    def add(self, path: Path, rel: str, in_agent: bool):
        base, name = path.parent, path.name
        if base.name == ".claude" and name in ("settings.json", "settings.local.json"):
            self.claude.add(base.parent)
        elif name in OC_FILES and base.name != ".opencode":
            self.opencode.add(base)
        elif name == ".mcp.json":
            self.claude.add(base)
        elif base.name == ".vscode" and name in ("settings.json", "mcp.json"):
            self.vscode.add(base.parent)
        elif name == "mcp.json" and base.name == ".cursor":
            self.other_mcp.append((path, rel))
        elif rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            self.workflows.append((path, rel))
        elif name in INSTRUCTION_FILES or (in_agent and name.endswith(".md")) or name.endswith((".mdc", ".instructions.md")):
            self.instructions.append((path, rel))
        self.add_copilot(path, rel)
        if is_sensitive(name):
            self.sensitive.append(rel)


    def add_copilot(self, path: Path, rel: str):
        """Files of Copilot CLI and its cloud agent, which live in `.github`."""
        parts = rel.split("/")
        if ".github" not in parts[:-1]:
            return
        depth = len(parts) - parts.index(".github") - 1
        inner = parts[-depth:]
        if inner[0] in CP_FOLDERS + CP_FILES or inner == ["workflows", "copilot-setup-steps.yml"]:
            self.copilot.add(path.parents[depth])
            if inner[0] in ("agents", "prompts", "skills") and path.suffix == ".md" and (path, rel) not in self.instructions:
                self.instructions.append((path, rel))


def discover(report: Report, exclude) -> Discovery:
    root, found = report.root, Discovery(claude={report.root})

    def excluded(rel):
        return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in exclude)

    def failed(err):
        report.incomplete.append(f"{os.path.relpath(err.filename or '?', root)}: cannot open the folder")

    def enter(base, name):
        rel = (base / name).relative_to(root).as_posix()
        if name in SKIP_DIRS or excluded(rel):
            return False
        if os.path.islink(base / name):
            if name in (".claude", ".opencode") or base.name == ".github" and name in CP_FOLDERS:
                report.incomplete.append(f"{rel}: is a symlink and was not followed")
            return False
        return True

    for cur, dirs, files in os.walk(root, onerror=failed):
        base = Path(cur)
        dirs[:] = [d for d in sorted(dirs) if enter(base, d)]
        if ".opencode" in dirs:
            found.opencode.add(base)
        in_agent = bool({".claude", ".opencode", ".agents"} & set(base.relative_to(root).parts))
        for f in sorted(files):
            rel = (base / f).relative_to(root).as_posix()
            if not excluded(rel):
                found.add(base / f, rel, in_agent)
    return found


def scan(root: Path, include_user: bool = False, exclude=(), home: Path | None = None) -> Report:
    report = Report(root)
    found = discover(report, exclude)
    user = (home or Path.home()) if include_user else None
    if user and (user / ".config/opencode").is_dir():
        found.opencode.add(root)
    if user and (user / ".copilot").is_dir():
        found.copilot.add(root)
    if user and any((user / d).is_dir() for d in VS_USER):
        found.vscode.add(root)
    for folder in sorted(found.claude):
        scan_folder(report, folder, found.sensitive, user)
    for folder in sorted(found.opencode):
        scan_opencode(report, folder, found.sensitive, user)
    for folder in sorted(found.copilot):
        scan_copilot(report, folder, found.sensitive, user)
    for folder in sorted(found.vscode):
        scan_vscode(report, folder, found.sensitive, user)
    for path, rel in found.other_mcp:
        data, text = load_json(report, path, root, rel, jsonc=True)
        if data:
            scan_mcp(report, data.get("mcpServers") or data.get("servers"), rel, text)
    for path, rel in found.instructions:
        scan_instructions(report, path, rel)
    for path, rel in found.workflows:
        scan_workflow(report, path, rel)
    report.unsupported = [a for a, paths in OTHER_AGENTS.items() if any((root / p).exists() for p in paths)]
    report.incomplete = list(dict.fromkeys(report.incomplete))
    report.findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line, f.rule))
    return report


# ---------------------------------------------------------------- output

def worst(report: Report) -> str:
    return max((f.severity for f in report.findings), key=SEVERITIES.index, default="info")


def verdict(report: Report) -> str:
    if report.findings:
        return SEV_LABEL[worst(report)]
    return "UNDETERMINED" if report.incomplete else "NO FINDINGS"


def as_json(report: Report) -> dict:
    return {"version": VERSION, "risk": worst(report) if report.findings else ("unknown" if report.incomplete else "none"),
            "agents": [{"name": a.name, "mode": a.mode,
                        "permissions": [{"capability": c, "state": s, "evidence": e} for c, s, e in a.permissions],
                        "sensitive_data": a.data, "untrusted_inputs": a.inputs,
                        "exfiltration_channels": [vars(c) for c in a.channels]} for a in report.agents],
            "findings": [{**vars(f), "nist_800_53": f.controls} for f in report.findings], "incomplete": report.incomplete,
            "detected_not_analyzed": report.unsupported}


def to_text(report: Report, color: bool) -> str:
    codes = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2",
             FREE: "31", REVIEWED: "33", ASKS: "36", BLOCKED: "32"}

    def paint(s, k):
        return f"\033[{codes[k]}m{s}\033[0m" if color else s

    out = [f"agent-scan {VERSION} · overall risk: {verdict(report)}", ""]
    for a in report.agents:
        out.append(f"■ {a.name} (mode: {redact(a.mode, 30)})")
        for cap, state, ev in a.permissions:
            out.append(f"  {paint(f'{state:<10}', state)} {cap}" + (f": {ev}" if ev else ""))
        for c in a.channels:
            if c.state != BLOCKED:
                out.append(f"  {paint(f'{c.state:<10}', c.state)} Data can leave through {c.name} → {c.dest}")
        out.append("")
    for f in report.findings:
        out += [f"{paint('[' + SEV_LABEL[f.severity] + ']', f.severity)} {f.rule} {f.title}",
                f"    {f.file}:{f.line}", f"    {f.detail}", f"    Fix: {f.fix}",
                f"    Related controls ({NIST_CATALOG}): {', '.join(f.controls)}", ""]
    if report.incomplete:
        out += ["Incomplete analysis:"] + [f"  - {redact(i, 300)}" for i in report.incomplete] + [""]
    if report.unsupported:
        out += ["Agents detected whose permissions are not analyzed: " + ", ".join(report.unsupported), ""]
    count = {s: sum(f.severity == s for f in report.findings) for s in SEVERITIES}
    out.append("Total: " + ", ".join(f"{count[s]} {SEV_LABEL[s].lower()}" for s in reversed(SEVERITIES) if s != "info"))
    return "\n".join(out)


def md(s) -> str:
    """Text from the analyzed repository: it must not inject Markdown or HTML."""
    s = str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = re.sub(r"([\\|*_\[\]!#])", r"\\\1", s)
    s = re.sub(r"(?i)\b(https?):(?=//)", r"\1&#58;", s).replace("@", "&#64;")
    return s.replace("`", "'").replace("\n", " ")


def to_markdown(report: Report) -> str:
    out = ["## agent-scan", "", f"**Overall risk: {verdict(report)}**", ""]
    if report.findings:
        out += [f"| Risk | Finding | Where | Fix | {NIST_CATALOG} |", "|---|---|---|---|---|"]
        out += [f"| {SEV_LABEL[f.severity]} | **{md(f.title)}**<br>{md(f.detail)} | {md(f.file)}:{f.line} | {md(f.fix)} | {', '.join(f.controls)} |"
                for f in report.findings]
        out.append("")
    for a in report.agents:
        out += [f"### {md(a.name)}", "", f"Mode: {md(redact(a.mode, 30))}", "", "| Permission | State | Detail |", "|---|---|---|"]
        out += [f"| {md(c)} | {s} | {md(e)} |" for c, s, e in a.permissions]
        out += [f"| Way out through {md(c.name)} | {c.state} | {md(c.dest)} |" for c in a.channels]
        out.append("")
    if report.incomplete:
        out += ["**Incomplete analysis**", ""] + [f"- {md(redact(i, 300))}" for i in report.incomplete] + [""]
    if report.unsupported:
        out.append("Agents detected whose permissions are not analyzed: " + ", ".join(report.unsupported))
    return "\n".join(out)


def to_sarif(report: Report) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    score = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
    rules, results = {}, []
    for f in report.findings:
        rid = f"{f.rule}/{f.severity}"
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": f.title}, "help": {"text": f.fix},
                               "properties": {"security-severity": score[f.severity], "tags": ["security", "ai-agent"] + [f"NIST-800-53/{c}" for c in f.controls]}})
        results.append({"ruleId": rid, "level": level[f.severity], "message": {"text": f"{f.title}. {f.detail} Fix: {f.fix}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file.replace("~/", "home/") or "."},
                                                            "region": {"startLine": max(1, f.line)}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "agent-scan", "version": VERSION, "rules": list(rules.values())}},
                      "invocations": [{"executionSuccessful": not report.incomplete}], "results": results}]}


FORMATS = ("text", "json", "markdown", "sarif")


def render(report: Report, fmt: str, color: bool = False) -> str:
    if fmt == "json":
        return json.dumps(as_json(report), ensure_ascii=False, indent=2)
    if fmt == "sarif":
        return json.dumps(to_sarif(report), ensure_ascii=False, indent=2)
    return to_markdown(report) if fmt == "markdown" else to_text(report, color)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-scan", description="Detects an AI agent's permissions and the ways it could exfiltrate data.")
    ap.add_argument("path", nargs="?", default=".", help="folder to analyze (default: the current one)")
    ap.add_argument("--include-user", action="store_true", help="include your personal configuration of each agent")
    ap.add_argument("--format", choices=FORMATS, default="text")
    ap.add_argument("--output", action="append", default=[], metavar="FORMAT=FILE", help="also write a report; can be repeated")
    ap.add_argument("--fail-on", choices=["never"] + SEVERITIES[1:], default="never",
                    help="exit with an error if there is a finding at this level or above, or if the analysis is incomplete")
    ap.add_argument("--ignore", action="append", default=[], metavar="RULE[:FILE]", help="skip a rule; can be repeated")
    ap.add_argument("--exclude", action="append", default=[], metavar="PATTERN", help="skip paths; can be repeated")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    root = Path(args.path)
    if not root.is_dir():
        ap.error(f"folder does not exist: {root}")
    outputs = [o.partition("=")[::2] for o in args.output]
    if any(fmt not in FORMATS or not dest for fmt, dest in outputs):
        ap.error("--output expects FORMAT=FILE, for example sarif=report.sarif")

    report = scan(root.resolve(), args.include_user, args.exclude)
    ignores = [i.partition(":") for i in args.ignore]
    kept = [f for f in report.findings if not any(r == f.rule and (not p or fnmatch.fnmatch(f.file, p)) for r, _, p in ignores)]
    hidden = len(report.findings) - len(kept)
    report.findings = kept
    for fmt, dest in outputs:
        Path(dest).write_text(render(report, fmt) + "\n", encoding="utf-8")
    print(render(report, args.format, sys.stdout.isatty() and "NO_COLOR" not in os.environ))
    if hidden:
        print(f"{hidden} finding(s) skipped with --ignore", file=sys.stderr)
    if args.fail_on == "never":
        return 0
    if any(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on) for f in report.findings):
        return 1
    return 3 if report.incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
