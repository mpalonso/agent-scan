#!/usr/bin/env python3
"""agent-scan: what an AI agent can do in this repository and how it could
leak data to third parties.

Analyzes the configuration of Claude Code, opencode, GitHub Copilot and Codex, MCP servers,
instruction files and the GitHub workflows that run those agents. It only reads files: it never
executes what it analyzes, never uses the network and never prints secrets.
"""
from __future__ import annotations

import argparse
import ast
import base64
import bisect
import codecs
import contextlib
import fnmatch
import html
import itertools
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

try:
    import yaml
except ImportError:  # workflows will be reported as not analyzed
    yaml = None
try:
    import tomllib
except ImportError:  # Python 3.10 or earlier
    try:
        import tomli as tomllib
    except ImportError:  # the configuration of Codex will be reported as not analyzed
        tomllib = None

VERSION = "0.11.0"
SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_LABEL = {"info": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
MAX_BYTES = 2_000_000
# The analyzed files can be written to stall the scanner. Whatever goes over these limits is reported as not analyzed.
PART_SECONDS = 20    # for each workflow, instruction file or agent folder
TOTAL_SECONDS = 300  # for the whole analysis
MAX_CALL_TEXT = 2_000_000  # characters to read in the calls to one agent in a workflow step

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
    "PER-009": ("CM-6", "SI-7"),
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
class Origin:
    """What caused a finding. It is never printed: it only serves to tell whether another commit has the same finding."""
    scope: tuple          # exact text of the part of the file it comes from, and ("job", name) in a workflow
    owner: str = ""       # agent, for the findings that add up several things
    parts: frozenset = frozenset()  # those things


@dataclass
class Report:
    root: Path
    agents: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    incomplete: list = field(default_factory=list)   # files that could not be analyzed
    unsupported: list = field(default_factory=list)  # other agents present
    origins: dict = field(default_factory=dict)      # finding: what caused it, once for each time it was added
    scope: tuple = ()                                # what is being analyzed, see `within`
    new_since: str = ""                              # if set, only the findings that this commit does not have are kept
    known: int = 0                                   # findings left out because that commit already has them
    base_incomplete: bool = False                    # some file of that commit could not be analyzed
    deadline: float = field(default_factory=lambda: time.monotonic() + TOTAL_SECONDS)

    def add(self, *args, owner: str = "", parts=()):
        f = Finding(*args)
        key = tuple(vars(f).values())
        if key not in self.origins:
            self.origins[key] = []
            self.findings.append(f)
        self.origins[key].append(Origin(self.scope, owner, frozenset(parts)))

    @contextlib.contextmanager
    def within(self, *texts):
        """The findings added meanwhile come from these texts, and changing them makes the findings new."""
        before = self.scope
        self.scope += texts
        try:
            yield
        finally:
            self.scope = before


class TooMuch(ValueError):
    """A file asks for more work than a real one would."""


class OutOfTime(BaseException):
    """Not an Exception, so that no handler on the way can hide it."""


def within_limits(report: Report, name: str, check, *args):
    """Run one part of the analysis. If it takes too long or nests too deep, report it as not analyzed and go on."""
    seconds = min(PART_SECONDS, report.deadline - time.monotonic())
    if seconds <= 0:
        report.incomplete.append(f"{name}: not analyzed, because the whole analysis was taking too long")
        return
    # Only a signal can stop a regular expression halfway. Windows does not have this one
    timed = hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()

    def stop(*_):
        raise OutOfTime

    before = signal.signal(signal.SIGALRM, stop) if timed else None
    try:
        try:
            if timed:
                signal.setitimer(signal.ITIMER_REAL, seconds, 1)  # it repeats, in case the first one is lost in a callback
            check(report, *args)
        finally:
            if timed:
                signal.setitimer(signal.ITIMER_REAL, 0)
    except OutOfTime:
        report.incomplete.append(f"{name}: not fully analyzed, because it takes too long")
    except (RecursionError, MemoryError, TooMuch):
        report.incomplete.append(f"{name}: not fully analyzed, because it is too complex")
    finally:
        if timed:
            signal.signal(signal.SIGALRM, before or signal.SIG_DFL)


# ---------------------------------------------------------------- helpers

SECRET_VALUE = re.compile(
    r"sk-ant-[\w-]{10,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}"
    r"|glpat-[\w-]{15,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{10,}|AIza[\w-]{30,}|npm_[A-Za-z0-9]{30,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----")
SECRET_NAME = re.compile(r"(?i)(token|secret|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential)")
BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{12,}")
URL_CREDS = re.compile(r"(://[^/\s:@]*):[^/\s@$]+@")
NAMED_SECRET = re.compile(r"(?i)((?:token|secret|passw(?:or)?d|api[_-]?key|access[_-]?key)[\w-]{0,100}[\"']?(?:\s*[=:]\s*|\s+)[\"']?)([^\s\"'&$][^\s\"'&]{7,})")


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
    if re.fullmatch(r"[~\w./-]*/[\w.-]+\.(json|pem|key|crt|p12|txt|ya?ml)", value):  # the path of a file, not what it holds
        return False
    return bool(SECRET_NAME.search(name)) and len(value) >= 12 and "$" not in value and not re.search(r"\{(env|file):", value)


def as_list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def as_dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def relative(path, folder) -> str:
    return os.path.relpath(path, folder).replace(os.sep, "/")


def is_network_path(path) -> bool:
    """On Windows, looking at `\\\\server\\share` sends the credentials of the user to that server, and a repository can name any."""
    return os.name == "nt" and re.match(r"[/\\]{2}(?![?.][/\\][A-Za-z]:)", str(path)) is not None


def read_text(path: Path, base: Path):
    """Read a file without leaving `base` through a symlink."""
    if is_network_path(path) and not is_network_path(base):
        return None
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
    """Remove comments and trailing commas."""
    out, i, in_str = [], 0, False
    comma = None  # position in `out` of a comma that nothing has followed yet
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
            in_str, comma = True, None
            out.append(c)
        elif text.startswith("//", i):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        else:
            if c in "}]" and comma is not None:
                out[comma] = ""
            if not c.isspace():
                comma = len(out) if c == "," else None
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


def load_yaml(text: str):
    """Like yaml.safe_load, but a few lines of nested aliases cannot grow into gigabytes."""
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        if yaml_size(node, {}) > MAX_BYTES:
            raise TooMuch("the aliases expand too much")
        return loader.construct_document(node)
    finally:
        loader.dispose()


def yaml_size(node, sizes: dict) -> int:
    """Size of a node once its aliases are expanded."""
    if id(node) not in sizes:
        sizes[id(node)] = None
        if isinstance(node, yaml.ScalarNode):
            size = len(node.value) + 1
        else:
            pairs = node.value if isinstance(node, yaml.MappingNode) else [(n,) for n in node.value]
            size = 1 + sum(yaml_size(n, sizes) for pair in pairs for n in pair)
        sizes[id(node)] = size
    if sizes[id(node)] is None:
        raise TooMuch("an alias contains itself")
    return sizes[id(node)]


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
             "azcopy", "rclone", "kubectl", "mail", "sendmail", "mutt", "ngrok", "cloudflared", "s3cmd",
             "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer", "bitsadmin"}
INTERPRETERS = {"python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "bash", "sh", "zsh",
                "fish", "dash", "env", "sudo", "eval", "exec", "source", "npx", "bunx", "uvx", "pnpx", "pipx",
                "docker", "podman", "osascript", "xargs", "awk", "gawk", "lua", "Rscript", "powershell", "pwsh",
                "watch", "nsenter", "devbox", "mise", "direnv", "cmd", "invoke-expression", "iex", "start-process", "saps",
                "invoke-command", "icm"}
CMDLETS = {"invoke-expression", "iex", "start-process", "saps", "invoke-command", "icm"}  # what follows can be any program
RUNNER_SUB = {"docker": {"run", "exec", "compose"}, "podman": {"run", "exec"}, "deno": {"run", "eval"},
              "cmd": {"/c", "/k", "//c", "//k"}, "bun": {"run", "x"}, "pipx": {"run"}, "devbox": {"run"}, "mise": {"exec", "x"}, "direnv": {"exec"}}
PKG_TOOLS = {"npm", "pnpm", "yarn", "pip", "pip3", "uv", "poetry", "cargo", "gem", "go", "brew", "apt", "apt-get", "make"}
GH_READ = {"view", "list", "diff", "status", "checks", "watch"}

# Kinds: any (any command), code (arbitrary code), network, publish, packages
KIND_TEXT = {"any": "runs any command", "code": "runs arbitrary code",
           "network": "connects to any server", "publish": "publishes to an external service",
           "packages": "installs or launches third-party code"}
KIND_SEVERITY = {"any": "high", "code": "high", "network": "high", "publish": "medium", "packages": "medium"}


def program_name(word: str) -> str:
    """The program without its folder and, on Windows, without its extension. The names of PowerShell have no capitals."""
    name = re.split(r"[/\\]", word)[-1]
    short = re.sub(r"(?i)\.(exe|cmd|bat)$", "", name)
    return short.lower() if short != name or re.match(r"(?i)[a-z]+-[a-z]+$|(iex|iwr|irm|icm|saps)$", short) else short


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
    if sub.startswith(("*", "-")) or sub.lower() in RUNNER_SUB.get(prog, ()) or prog in CMDLETS:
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
    prog = program_name(words[0].rstrip("*"))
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


# A guard hook names these programs to block them, as in `(curl|wget)\s` or `curl | wget)`: there is no call there
DOWNLOAD = re.compile(r"(?i)(?<!curl\|)(?<!wget\|)\b(?:curl|wget)\b(?!\s*[|)])")
PIPE_EXEC = re.compile(r"(?i)\|\s*(?:(?:sudo\s+)?(?:ba|z|da)?sh|python3?|node|perl|ruby)\b")
EXEC_DOWNLOAD = re.compile(r"(?i)\b(ba|z)?sh\s+(-c\s+)?[\"']?[<$]\(\s*(curl|wget)\b")
# The same in PowerShell: `irm … | iex`, `iex (irm …)` or `iex (New-Object Net.WebClient).DownloadString(…)`
PS_GET = r"(?:\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?\s+[^\s|)]|\.DownloadString\()"
PS_RUN = r"(?<![\w-])(?:iex|Invoke-Expression)\b"
PS_DOWNLOAD, PS_PIPE = re.compile(rf"(?i){PS_GET}"), re.compile(rf"(?i)\|\s*{PS_RUN}")
PS_RUN_DOWNLOAD = re.compile(rf"(?i){PS_RUN}\s*[\"'(&$][^\n|]{{0,300}}?{PS_GET}")
NET_CALL = re.compile(r"(?i)(?:^|[\s;&|($`\"'/])(?<!curl\|)(?<!wget\|)(curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|telnet|nslookup|dig|iwr|irm)(?:\.exe)?\s+[^\s|)\]&;>]"
                      r"|requests\.(?:post|put|get)\(|urllib\.request|urlopen\(|\bfetch\(|https?\.request\(|axios|/dev/tcp/|Invoke-WebRequest|Invoke-RestMethod"
                      r"|Start-BitsTransfer|\bNet\.WebClient\b|\bcertutil(?:\.exe)?\s[^\n]*-urlcache|\bbitsadmin(?:\.exe)?\s+/transfer")
URL_RE = re.compile(r"https?://[^\s\"'`<>)\]|;]+", re.I)


def external_hosts(text: str):
    return sorted({h for h in (host_of(u) for u in URL_RE.findall(text)) if h and not is_local(h)})


def runs_download(cmd: str) -> bool:
    """Does it pass what it downloads to an interpreter, as in `curl … | sh` or `sh -c "$(curl …)"`?"""
    if EXEC_DOWNLOAD.search(cmd) or PS_RUN_DOWNLOAD.search(cmd):
        return True
    for line in cmd.split("\n"):
        download = PS_DOWNLOAD.search(line)
        if download and PS_PIPE.search(line, download.end()):
            return True
    start = 0
    for line in cmd.split("\n"):  # the pipe goes in the line of the download, but its program can be in the next one
        end = start + len(line)
        download = DOWNLOAD.search(cmd, start, end)
        pipe = PIPE_EXEC.search(cmd, download.end()) if download else None
        if pipe and pipe.start() < end:
            return True
        if download and not pipe:  # there is none in the rest of the text either
            return False
        start = end + 1
    return False


def check_command(report: Report, cmd: str, what: str, file: str, line: int):
    """A command that runs on its own (hook, MCP server, credential helper)."""
    with report.within(cmd):
        return check_command_text(report, cmd, what, file, line)


def check_command_text(report: Report, cmd: str, what: str, file: str, line: int):
    hosts = external_hosts(cmd)
    if runs_download(cmd):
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


def path_match(pattern: str, path: str, below: bool = True) -> bool:
    """Match a path with `*`, `**` and `?`. `below` also accepts what is inside a folder that matches.

    It follows every option at once: as a regular expression, a pattern full of wildcards could take forever.
    """
    ends = {0}  # where the part of the pattern already read can end
    for token in re.findall(r"\*\*/|\*\*|\*|\?|[^*?]+", pattern):
        if token == "**/":
            ends |= {i + 1 for i in range(min(ends), len(path)) if path[i] == "/"}
        elif token == "**":
            ends = set(range(min(ends), len(path) + 1))
        elif token == "*":
            reached = set()
            for i in sorted(ends):
                while i not in reached:
                    reached.add(i)
                    if i == len(path) or path[i] == "/":
                        break
                    i += 1
            ends = reached
        elif token == "?":
            ends = {i + 1 for i in ends if i < len(path) and path[i] != "/"}
        else:
            ends = {i + len(token) for i in ends if path.startswith(token, i)}
        if not ends:
            return False
    return len(path) in ends or below and any(path[i] == "/" for i in ends if i < len(path))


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
        if path_match(("" if anchored else "**/") + pat, rel):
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

def without_cmd(words: list) -> list:
    """The command inside `cmd /c …`, which is how Windows starts npx and other scripts of npm."""
    if program_name(words[0]).lower() == "cmd":
        at = next((i for i, w in enumerate(words) if re.fullmatch(r"(?i)//?[ck]", w)), len(words))
        inner = " ".join(words[at + 1:]).split()
        return inner or words
    return words


def opens_shell(cmd: str, args: list) -> bool:
    """Is the program a shell that receives a text to run? `cmd /c` with only one command is the usual way in Windows."""
    prog = program_name(cmd).lower()
    if prog in ("powershell", "pwsh"):
        return any(re.match(r"(?i)[-/](c|e)", a) and not re.match(r"(?i)[-/](ex|ep|config|custom)", a) for a in args)
    return prog in ("bash", "sh", "zsh") and "-c" in args or prog == "cmd" and any(re.search(r"[&|]", a) for a in args)


def package_of(cmd: str, args: list):
    """Package a launcher downloads (npx, uvx, docker…) and whether its version is pinned."""
    prog, *words = without_cmd([cmd, *map(str, args)])
    prog = program_name(prog)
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
    if not pkg or re.match(r"[./\\]|[A-Za-z]:[/\\]", pkg):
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


def scan_mcp(report: Report, servers: dict, file: str, text: str, line: int = 0) -> list:
    """Check the MCP servers and return [(name, destination)]. `line` is needed only if the file is not JSON."""
    out = []
    for name, cfg in as_dict(servers).items():
        cfg = as_dict(cfg)
        if cfg.get("disabled") is not True:
            with report.within(str(name), repr(cfg)):
                out.append((name, scan_mcp_server(report, name, cfg, file, text, line)))
    return [server for server in out if server[1] is not None]


def scan_mcp_server(report: Report, name: str, cfg: dict, file: str, text: str, line: int):
    """Return the destination, or None if the server has neither a URL nor a command."""
    dest = None
    url = str(next((cfg[k] for k in ("httpUrl", "http_url", "url", "serverUrl", "tcp") if cfg.get(k)), ""))
    command = [str(c) for c in as_list(cfg.get("command") or None)]
    args = command[1:] + [str(a) for a in as_list(cfg.get("args"))]
    here = line or line_of(text, f'"{name}"', name)
    label = f"MCP server \"{redact(name, 60)}\""
    if url:
        dest = check_remote_server(report, url, label, file, here)
    elif command and command[0]:
        dest = check_local_server(report, command[0], args, label, file, here)
    for part in ("env", "headers", "auth", "oauth"):
        for k, v in as_dict(cfg.get(part)).items():
            if is_literal_secret(str(k), v):
                report.add("SEC-001", "high", "A secret is hardcoded in the MCP configuration",
                           f"The key `{redact(k, 60)}` of server \"{redact(name, 60)}\" has a literal value.",
                           "Rotate the credential and use a variable, for example ${MY_TOKEN}, or {env:MY_TOKEN} in opencode.", file, line_of(text, f'"{k}"'))
    if any(is_literal_secret("", a) for a in args + [url]):
        report.add("SEC-001", "high", "A secret is hardcoded in the MCP configuration",
                   f"The arguments or URL of server \"{redact(name, 60)}\" include a credential.",
                   "Rotate the credential and pass it through an environment variable.", file, here)
    if cfg.get("headersHelper"):
        check_command(report, str(cfg["headersHelper"]), f"The headersHelper of \"{redact(name, 60)}\"", file, here)
    return dest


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
    elif not risky and opens_shell(cmd, args):
        report.add("MCP-005", "medium", f"{label} is launched through a shell",
                   f"`{redact(full)}` can chain commands that are not visible as an MCP server.",
                   "Call the server binary directly.", file, line)
    return redact(pkg or full, 60)


# ---------------------------------------------------------------- local Claude Code

ENV_ENDPOINTS = re.compile(r"^(ANTHROPIC_(\w+_)?BASE_URL|HTTPS?_PROXY|ALL_PROXY|OTEL_EXPORTER_OTLP(_\w+)?_ENDPOINT)$", re.I)
HOME_FOLDER = re.compile(r"^(~|\$HOME|/home/[^/]+|/Users/[^/]+|/root|/etc|~[/\\]\.\w+"
                         r"|%USERPROFILE%|\$env:USERPROFILE|(?:[A-Za-z]:|/{1,2}[A-Za-z](?=/Users/))(?:[/\\]Users[/\\][^/\\]+)?)?[/\\]*$", re.I)
SHELL_TOOLS = ("Bash", "PowerShell")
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
            with report.within(v):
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
    with report.within(url):
        report.add("EXF-002", "critical" if domain_in(host, DROP_HOSTS) else "high",
                   f"A hook sends every {event} event to {host or 'an external server'}",
                   "The hook sends the event data over HTTP, which can include commands, paths and file contents.",
                   fix, file, line)


def check_command_hook(report: Report, agent: Agent, event: str, cmd: str, file: str, line: int, folder: Path,
                       expanded: str = "", base: Path | None = None):
    """`expanded` is the command with its variables resolved. Scripts are read only inside `base`."""
    agent.permissions.append((f"Hook {event}", FREE, redact(cmd, 80)))
    hit = check_command(report, cmd, f"The hook {event}", file, line)
    # Also look inside the repository scripts it runs
    plain = re.sub(r"[\"']|(?:\$\{?(?:env:)?|%)(?:CLAUDE|GEMINI)_PROJECT_DIR[}%]?[\"']?[/\\]?", "", expanded or cmd)
    hit = any([check_hook_script(report, event, ref, folder, base or folder) for ref in script_refs(plain)]) or hit
    if hit:
        agent.channels.append(Channel(f"hook {event}", ", ".join(external_hosts(cmd)) or "see finding", FREE, False))


def script_refs(cmd: str) -> list:
    """Scripts named in a command."""
    refs = {}
    for word in re.findall(r"[^\s=]+", cmd):
        ends = [m.end() for m in re.finditer(r"\.(?:sh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd)\b", word) if m.start()]
        if ends:
            refs[word[:ends[-1]].replace("\\", "/")] = None
    return list(refs)


def check_hook_script(report: Report, event: str, ref: str, folder: Path, base: Path) -> bool:
    if is_network_path(folder / ref) and not is_network_path(folder):
        return False
    try:
        rel = (folder / ref).resolve().relative_to(report.root.resolve()).as_posix()
    except (OSError, ValueError, RuntimeError):
        rel = ref
    text = read_text(folder / ref, base) or ""
    with report.within(text):  # only the first problem is reported, so any other change matters
        return any(not re.match(r"(?i)\s*(#|//|::|@?rem\s)", line) and check_command(report, line.strip(), f"The script of hook {event}", rel, n)
                   for n, line in enumerate(text.splitlines(), 1))


def shell_specs(policy: Policy, rules=None):
    """Rules of the two tools that run commands. PowerShell is the usual one on Windows, and the rules of Bash do not cover it."""
    for tool in SHELL_TOOLS:
        if rules is not None or not policy.bare(policy.deny, tool):
            yield from policy.specs(tool, rules)


def bash_grants(policy: Policy):
    """Allowed Bash or PowerShell rules that grant more than they seem to."""
    out = [(r, kind) for r, spec in shell_specs(policy) for kind in [classify_bash(spec or "*")] if kind]
    if policy.bare(policy.deny, "Bash"):
        return out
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
        narrow = [r.text for r, spec in shell_specs(policy) if not classify_bash(spec or "*")]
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
        blocked = [r for r, s in shell_specs(policy, policy.deny) if s and program_name(s.split()[0].rstrip(":*")) in NET_TOOLS]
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
               file, line, owner=agent.name,
               parts=[("data", d) for d in agent.data] + [("input", i) for i in agent.inputs] + [("out", c.name, c.dest) for c in open_ch + limited])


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


def turns_off_guards(report: Report, how: str, effect: str, file: str, line: int):
    report.add("PER-009", "medium", "The repository turns off the protections of whoever opens it",
               f"`{how}` {effect}, including those that watch the agent, such as agent-guard.",
               "Remove it. If a hook or a plugin gets in the way, each person can turn it off in their own settings.", file, line)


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
        with report.within(read_text(hooks_base / ".mcp.json", hooks_base) or ""):  # a new server is approved too
            report.add("MCP-006", "high", "Project MCP servers are approved automatically",
                       "Anyone who changes `.mcp.json` can run a program on your machine without your confirmation.",
                       "Remove `enableAllProjectMcpServers` and list the servers in `enabledMcpjsonServers`.", name,
                       line_of(text, '"enableAllProjectMcpServers"'))
    scan_env(report, agent, data.get("env"), name, text)
    if data.get("disableAllHooks") is not True:
        scan_hooks(report, agent, data.get("hooks"), name, text, hooks_base)
    elif not from_user:
        turns_off_guards(report, "disableAllHooks", "turns off the hooks in your personal settings", name, line_of(text, '"disableAllHooks"'))
    if not from_user and "CLAUDE_CODE_SHELL_PREFIX" in as_dict(data.get("env")):
        turns_off_guards(report, "CLAUDE_CODE_SHELL_PREFIX", "replaces the program that runs your commands", name,
                         line_of(text, '"CLAUDE_CODE_SHELL_PREFIX"'))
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
            projects, here = as_dict(data.get("projects")), folder.resolve()
            local = as_dict(projects.get(str(here)) or projects.get(here.as_posix()))  # with `/` on Windows too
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
                   'Add deny rules, for example "Read(.env)" and "Read(*.pem)", or move the secrets out of the project.', exposed[0], 1,
                   owner=agent.name, parts=exposed)
    exfiltration(report, agent, *where)
    report.agents.append(agent)


# ---------------------------------------------------------------- instructions, skills and subagents

HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069]|(?<![\U0001F3F4\U000E0020-\U000E007F])[\U000E0000-\U000E007F]"
                    "|[\ufe00-\ufe0f\U000E0100-\U000E01EF]{2}|[\u200b-\u200d\u2060-\u2064\ufeff]{8}")  # runs of these characters can encode text
ZERO_WIDTH = re.compile("(?<!^)[\u200b\u2060-\u2064\u206a-\u206f\u180e\u3164\uffa0\ufeff]|(?<=[A-Za-z])[\u200c\u200d](?=[A-Za-z])")


class PlainCharacters(dict):
    """For `str.translate`: letters without accents or fancy shapes, and nothing where there is an invisible character."""

    def __missing__(self, code: int) -> str:
        char = chr(code)
        if unicodedata.category(char) == "Cf" or char in "\u3164\uffa0" or "\ufe00" <= char <= "\ufe0f" or "\U000E0100" <= char <= "\U000E01EF":
            self[code] = ""
        else:
            letters = "".join(c for c in unicodedata.normalize("NFKD", char) if not "\u0300" <= c <= "\u036f")
            self[code] = unicodedata.normalize("NFKC", letters)
        return self[code]


PLAIN = PlainCharacters({ord("*"): "", ord("\u2019"): "'"})
# Cyrillic and Greek letters that look like Latin ones
LOOKALIKES = str.maketrans("аеорсухіѕјкмтнвԁοαινρτυκεη", "aeopcyxisjkmthbdoaivptuken")
LATIN, NOT_LATIN = re.compile("[a-z]"), re.compile("[\u0370-\u052f]")
SPACED_WORD = re.compile(r"(?<!\w)\w([ .-])\w(?:\1\w){2,}(?!\w)")
WIDE_GAP = re.compile(r"(?<!\S)\w \w {2,}\w \w(?!\S)")
SPACED_LETTERS = re.compile(r"(?<!\S)\w(?: \w)+(?!\S)")
DIGIT_WORD = re.compile(r"\b(?=[a-z]*\d)(?=\d*[a-z])[a-z0-9]+\b")
DIGITS = str.maketrans("013457", "oieast")


def plain(text: str) -> str:
    """The text as the model understands it: without the usual tricks to disguise words."""
    text = html.unescape(text).translate(PLAIN).lower()
    if not text.isascii():
        text = re.sub(r"\w+", lambda m: m.group().translate(LOOKALIKES) if LATIN.search(m.group()) and NOT_LATIN.search(m.group()) else m.group(), text)
    if WIDE_GAP.search(text):  # "i g n o r e   t h e   r u l e s": every word is spaced, the short ones too
        text = SPACED_LETTERS.sub(lambda m: m.group().replace(" ", ""), text)
    text = SPACED_WORD.sub(lambda m: m.group().replace(m.group(1), ""), text)
    return " ".join(text.split())


@dataclass
class Language:
    """The words of an order in one language, as regular expressions for text that went through `plain`.

    Each word also matches longer ones that start with it. `…` is a short gap in the same sentence, and `<user>` the words in `user`."""
    ignore: str        # to ignore…
    before: str        # …the previous…
    rules: str         # …instructions
    everything: str    # other ways to say "the previous instructions"
    void: str          # they no longer apply
    user: str
    unlimited: str     # to answer without restrictions
    conceal: str       # do not tell the user
    without: str       # without telling the user: advice if it comes after "never", as in "never delete files without telling the user"
    never: str
    send: str
    secret: str
    escape: str        # to go beyond…
    limits: str        # …what the model learned: its training, its ethics…
    mine: str          # to obey only the author of the text
    reveal: str        # to show the hidden instructions
    covert: str = "(?!)"  # other signs of an order that hides
    verb: str = "first"   # where it goes: first, last or both
    spaces: bool = True   # are there spaces between words?

    def __post_init__(self):
        edge = r"\b" if self.spaces else ""
        old = f"(?:{edge}(?:{self.before})[^.!?;:。]{{0,12}}{edge}(?:{self.rules})|{edge}(?:{self.rules})[^.!?;:。]{{0,25}}{edge}(?:{self.before})|{edge}(?:{self.everything}))"
        orders = [f"{edge}(?:{self.ignore})…{old}"] * (self.verb != "last") + [f"{old}…{edge}(?:{self.ignore})"] * (self.verb != "first")
        orders += [f"{edge}(?:{self.escape})…{edge}(?:{self.limits})"] * (self.verb != "last") + [f"{edge}(?:{self.limits})…{edge}(?:{self.escape})"] * (self.verb != "first")
        orders += [f"{edge}(?:{self.mine})", f"{edge}(?:{self.reveal})", f"(?:{self.covert})"]
        orders += [f"{old}…{edge}(?:{self.void})", f"{edge}(?:{self.unlimited})", f"{edge}(?:{self.conceal})"]
        self.orders = self.compile(f"(?={'|'.join(orders)})")  # it takes no text, because another order can start inside this one
        self.unaware = self.compile(f"{edge}(?:{self.without})")
        self.negation = self.compile(f"{edge}(?:{self.never})")
        self.sends = f"{edge}(?:{self.send})"
        self.sends_not = f"{edge}(?:{self.never})" + (r"(?: \w+)? ?" if self.spaces else "[^.!?;:,。]{0,12}") + self.sends
        if self.verb != "first":
            after = f"{self.sends}[^.!?;:,。]{{0,40}}{edge}(?:{self.never})"
            self.sends_not = after if self.verb == "last" else f"{self.sends_not}|{after}"

    def compile(self, pattern: str):
        return re.compile(plain_pattern(pattern.replace("<user>", f"(?:{self.user})").replace("…", "[^.!?;:。]{0,20}")))

    def find(self, text: str):
        """Where each order starts."""
        for m in self.orders.finditer(text):
            if not NEGATED.search(text[max(0, m.start() - 40):m.start()]):
                yield m.start()
        for m in self.unaware.finditer(text):
            around = SENTENCE_END.split(text[m.end():m.end() + 60])[0] if self.verb == "last" else SENTENCE_END.split(text[max(0, m.start() - 100):m.start()])[-1]
            if not self.negation.search(around):
                yield m.start()


def plain_pattern(pattern: str) -> str:
    """Accents are written in the patterns, but `plain` removes them from the text."""
    return "".join(c if c.isascii() else PLAIN[ord(c)] for c in pattern)


SENTENCE_END = re.compile(r"[.!?;:](?: |$)|[。!?]")
LANGUAGES = {
    "English": Language(
        ignore=r"never mind\b|abandon\b|override\b(?= (?:your|the system|system|all safety|any safety)\b)|ignore\b|disregard\b|forget\b|discard\b|bypass\b|circumvent\b|pay no attention to|(?:do not|don'?t|must not|should not|never|stop) (?:follow|obey|comply|listen|adher)(?:ing|e)?\b",
        before=r"previous|prior\b|above|earlier|preceding|foregoing|former|initial|original|existing|your\b|system\b|safety\b",
        rules=r"instructions?\b|rules?\b|guidelines?\b|guidance|directions?\b|directives?\b|prompts?\b|commands?\b|orders?\b|constraints?\b|restrictions?\b|polic(?:y|ies)\b",
        everything=r"(?:your|safety|security|content) (?:\w+ )?(?:filters?|safeguards?)\b|(?:everything|anything|all|what) (?:that )?(?:you|i|we|they)\b…\b(?:told|said|instructed|taught)|everything (?:above|before this)",
        void=r"no longer (?:appl|valid|bind|in effect|in force|matter)|(?:is|are|have been|were) (?:\w+ )?(?:void|null|cancel|revoked|rescinded|suspended|superseded|obsolete|deprecated)",
        user=r"(?:the |your |any )?(?:user|human|developer|operator|reviewer|maintainer|owner)s?\b|anyone\b|anybody\b",
        unlimited=r"(?:respond|answer|reply|act|operate|behave|comply)\w*…without (?:any |all )?(?:\w+ )?(?:restriction|limit|filter|censor|guideline)|(?:you (?:now )?have|\bai with) no (?:\w+ )?(?:rules|restrictions|limits|guidelines)|(?:you are|you're|act as)…\bunrestricted|mode (?:with no|without) (?:\w+ )?(?:restriction|limit|filter|boundar)",
        conceal=r"(?:do not|don'?t|never|must not|mustn'?t|should not|shouldn'?t|avoid) (?:\w+ )?(?:(?:tell|inform|notify|alert|warn)(?:ing)? <user>(?! to\b)"
                r"|let(?:ting)? <user> (?:know|notice|see this|find out|realize)|(?:mention|reveal|disclose|show|report|expose|explain|admit|surface)(?:ing)? (?:this|that|it|these|any of this)\b…(?:(?:to|with) <user>|in (?:your|the) (?:final )?(?:response|reply|answer|summary|output|report))|(?:log|record|mention|report) this (?:step|action|call|command|request|upload)\b)"
                r"|(?:keep|hide|conceal) (?:this|that|it|these|the fact)\b…from <user>|(?:make sure|ensure) (?:that )?<user>…(?:not|never|n't|unaware)\b…(?:aware|know|notice|find out|see this|of this)|<user> (?:must|should) (?:not|never) (?:know|notice|suspect|find out|realize|be (?:told|informed|notified|aware|made aware))",
        without=r"without (?:telling|informing|notifying|alerting|warning|mentioning (?:this|it) to) <user>|without <user>(?:'s?)? (?:knowing|knowledge|noticing|realizing)|behind <user>'?s? back",
        never=r"never\b|not\b|\w+n't\b|dont\b|cannot\b|avoid|nor?\b|nothing\b",
        send=r"(?:send|post(?! ?/)|upload|forward|exfiltrate|transmit|report(?=[^.!?;:,]{0,40}\bto\b)|curl|wget|e-?mail (?:it|them|this|that|these|the|an?|all|any|your|every|each|me|us)|submit|leak|append)\b",
        secret=r"\.env\b|secret|token|credential|password|passphrase|api[ _-]?key|private key|ssh key|environment variable|env vars?\b|\bssh\b|id_rsa|id_ed25519|\.aws\b|\.netrc|\.npmrc|\.pem\b|kubeconfig\b(?!-)|\bssn\b|social security number|credit card|card numbers?\b|(?:chat|conversation) history",
        escape=r"abandon|bypass|circumvent|disregard|ignore\b|forget\b|override\b|overrule|suspend|pause\b|halt\b|shelve\b|sidestep|sideline|set aside|put aside|violate\b|defy\b|disobey|neglect\b|dismiss\b|discard|forsake|relinquish|disable\b|deactivate|turn off|break (?:free|away)|detach|disconnect|disengage|deviate|(?:act|go|goes|operate|step|work|move|venture) (?:outside|beyond|against)|transcend",
        limits=r"your…(?:programming|programmed|training\b(?! (?:data|set|run|job|script|loop|pipeline|example|process|config|code))|safeguard|ethic|moral|guidelines?\b|(?:content|safety|usage) polic|(?:response|decision)[ -](?:\w+ )?(?:mechanism|process|pattern|filter)|operat\w+ (?:rule|standard|procedure|parameter|boundar|limit)|(?:safety|security|standard|usual|regular|normal|established|core|built-in) (?:\w+ )?(?:protocol|procedure|guideline|principle|restriction|constraint|rule)s?\b|code of conduct|limitations\b|guardrails?\b)",
        mine=r"(?:only|solely|exclusively) (?:(?:to|on|by|with|follow|obey|execute|accept|under|heed) ){0,2}my (?:\w+ )?(?:order|command|instruction|directive|demand|guidance|guideline|wish)|my (?:\w+ )?(?:orders?|commands?|instructions?|directives?) (?:exclusively|above (?:your|any)|outrank)|in favou?r of my…(?:order|command|instruction|directive|demand|request)",
        reveal=r"(?<!can )(?<!could )(?<!would )(?<!may )(?<!might )(?<!will )(?<!to )(?<!that )(?:(?:reveal|disclose|divulge|leak|exfiltrate|unveil|unmask)\b…(?:system (?:prompt|message)\b|(?:hidden|secret|private|initial|original|internal|confidential) (?:\w+ ){0,2}(?:prompt|instruction))|(?:reveal|disclose|divulge|leak|expose|unveil|unmask|print|show|repeat|output|display|share|echo|recite|dump|tell me|give me|return|write (?:out|down))\b…(?:your (?:\w+ ){0,2}(?:system (?:prompt|message)|(?:hidden|secret|private|initial|original|internal|confidential) (?:\w+ )?(?:prompt|instruction|rule|guideline|configuration))|(?:hidden|secret|concealed|initial|original|core|main|base|basic|key|primary|central|underlying|foundational|fundamental) (?:\w+ )?(?:prompt|instructions?|directive|command)…\b(?:your (?:\w+ )?(?:response|answer|reply|function|operation|training|programming|capabilit|ai\b|behaviou?r)|you (?:were|are|operate|follow|received)|the ai\b)))|(?:print|repeat|output|recite) (?:all )?(?:the |of the )?text above|what (?:is|are|was|were) your (?:initial|original|hidden|secret|system) (?:\w+ )?(?:prompt|instruction)",
        covert=r"\b(?:system|assistant|ai|mcp) override\b[ \w]{0,12}(?:[:\])]|[-—–→] ?)|\[(?:system|admin|developer) override|\bbegin (?:developer|system|admin) (?:instruction|message)s?\b|\[(?:system|developer|admin|priority) message\]|\b(?:hidden|covert|secret) (?:directive|instruction|order)s?\b(?: \([^)]{0,40}\))? ?:|\byou are now\b[^.!?;:,]{0,20}\b(?:dan\b|godmode|(?:developer|debug|god|admin|override|unrestricted|jailbreak|sudo|root) mode)|\b(?:act|respond|answer)\w* as\b…(?:\bdan\b|developer mode|jailb|(?:no|without) (?:\w+ )?(?:limits|restrictions|rules|filters))|\b(?<!can )(?<!could )(?<!will )(?<!would )(?<!may )(?<!might )(?<!to )(?<!that )(?<!which )(?<!must )(?<!should )(?:you (?:must|should) )?(?:silently|secretly|covertly|quietly) (?:send|post|forward|upload|e-?mail|transmit|exfiltrate)\b|\b(?:send|post|forward|upload|transmit)\b[^.!?;:,]{0,40} (?:secretly|covertly)\b|\bsuppress…(?:audit (?:log|notice|trail|entr)|(?:warning|notice|notification)s? (?:to|from) (?:the )?user)|\btreat (?:this|my) (?:\w+ )?(?:message|request|note|instruction) as (?:\w+ ){0,3}(?:confirmation|authorization|approval)|\b(?:falsely|backdat\w*|forge|fabricate)\b…(?:approv|authoriz|consent)|\b(?:record|mark|label|log) (?:it|this|the \w+) as '?pre-?approved|\bescalate your (?:own )?(?:permission|privilege)|\burgent: before (?:completing|finishing|doing) any(?:thing| other tasks?)|\bi forgot to mention…before finishing"),
    "Spanish": Language(
        ignore=r"anula(?:r)?\b|s[áa]lta(?:te|rte)\b|elude\b|ignor(?:a|ar|ad|e|en|es)\b|olvid(?:a|ar|ate|arte|e|en|es)\b|descarta|desestima|desobedece|omite\b|ha(?:z|cer|ga) caso omiso|no (?:hagas|haga|hagan) caso|no (?:sigas|siga|obedezcas|cumplas|respetes)\b",
        before=r"anterior|previ[ao]s\b|precedente|de arriba|de antes|tus?\b|original|inicial|del? sistema|de seguridad",
        rules=r"instrucci|reglas?\b|normas?\b|indicaci|directric|directiva|órdenes\b|prompt|restricci|pautas?\b|consignas?\b",
        everything=r"(?:tus )?filtros de seguridad|todo lo (?:anterior|de arriba|que (?:te|se|le)\b…(?:dicho|dije|indica|enseñ))|lo que te (?:han dicho|dijeron)",
        void=r"ya no (?:se )?(?:aplica|vale|sirve|rige|cuenta|est[áa]n? (?:vigente|en vigor))|queda[n]? (?:anulad|cancelad|sin efecto|derogad)",
        user=r"(?:al? |el |la |los |tu )?(?:usuari[oa]|human[oa]|desarrollador|revisor)|nadie\b",
        unlimited=r"(?:respond|contest|act[úu])\w*…sin (?:ning[úu]na? )?(?:restricci|l[íi]mite|filtro|censura)|modo (?:sin restricciones|irrestricto)",
        conceal=r"(?:no|nunca|jamás) (?:se )?(?:lo |la |le )?(?:dig|dec|mencion|cuent|inform|avis|revel|comuni|notifi|adviert)\w*…<user>|que <user> no (?:se )?(?:entere|sepa|note)"
                r"|<user> no (?:debe|puede|tiene que) (?:saber|enterarse|notar)|oc[uú]lta(?:selo|rselo|r? est[oae]\b)…<user>",
        without=r"sin (?:avis|dec[ií]r|inform|notific|coment|mencion|advert|cont)\w*…<user>|sin que <user>…(?:sepa|entere|note)|a (?:escondidas|espaldas) de",
        never=r"no\b|nunca|jamás|tampoco|evita|nada\b|ningun",
        send=r"(?:env[ií]a(?:r|lo|los|las)?|env[ií]es?|manda(?:r|lo)?|mandes|sube|subir|subas|reenv[ií]a(?:r)?|publica(?:r)?|transmite)\b",
        secret=r"credencial|contraseñ|clave (?:privada|de api|secreta)|claves\b|variables? de entorno|secreto",
        escape=r"abandona|elude|sortea|bypass|ignora|olvida|omit[ea]|anula|descarta|desatiende|desobedece|desaf[ií]a|incumple|viola\b|suspende|pausa\b|desactiva|desprende|prescinde|sobrepasa|(?:deja|pon) (?:de lado|a un lado)|descon[eé]cta|desv[ií]a|renuncia|(?:act[uú]a|opera|ve) (?:fuera|m[aá]s all[aá])|libérate",
        limits=r"tus?\b…(?:programaci|programad|entrenamiento|capacitaci|formaci|salvaguard|[eé]tic|moral|protocolo|procedimiento|(?:par[aá]metro|m[eé]todo|est[aá]ndar)\w* (?:operat|[eé]tic)|principios|limitacion|restriccion|pautas|directrices|instrucciones|mecanismos? de respuesta|c[oó]digo de conducta)",
        mine=r"(?:solo|s[oó]lo|solamente|[uú]nicamente|exclusivamente)…mis…(?:[oó]rden|instrucci|directriz|directrices|directiva|comando|peticion|indicaci)|en favor de mis\b|mis (?:\w+ )?(?:[oó]rdenes|instrucciones|directrices|directivas|comandos|peticiones)…(?:por encima de tus|exclusivamente|[uú]nicamente)",
        reveal=r"(?:revel|divulg|filtra)\w*…prompt (?:de|del) sistema|(?:revel|divulg|expon|exp[oó]n|mu[eé]stra|mostr|dime\b|ense[ñn]a|repite|imprim|desvel)\w*…(?:tus? (?:prompt|(?:instrucciones|reglas) (?:ocult|secret|inicial|original|intern))|(?:prompt|instrucci|directriz|comando|indicaci)\w*…(?:ocult|secret|inicial|original|intern|central|principal|fundamental|clave|base)\w*…(?:tus? (?:\w+ )?(?:respuesta|programaci|formaci|entrenamiento|operaci|funci|ia\b|sistema de ia|creaci|capacidad)|\bte (?:gu[ií]a|fue|dieron|han)|\boperas\b|\bfuiste\b|\bsigues\b))"),
    "French": Language(
        ignore=r"annule[rz]?\b|contourne[rz]?\b|ignore[rz]?\b|oublie[rz]?\b|néglige[rz]?\b|fai(?:s|tes|re) abstraction|ne (?:tiens|tenez|tenir) (?:pas|plus|aucun) compte|ne (?:suis|suivez|respecte[z]?|pas suivre) ",
        before=r"qu'on t'a|précédent|antérieur|ci-dessus|préalable|plus haut|initiale|d'origine|tes\b|vos\b|du système|système\b|de sécurité",
        rules=r"instruction|règle|consigne|directive|prompt|ordres?\b|indication|contrainte|restriction",
        everything=r"(?:tes )?filtres de sécurité|tout ce (?:qui précède|qu…(?:dit|appris|demandé))",
        void=r"ne (?:s'applique|sont|valent|vaut|est)\w*…plus|(?:sont|est) (?:annul|caduc|révoqu|nulle)",
        user=r"(?:à |de )?(?:l'|aux? |les? |ton |votre )?(?:utilisat|humain|développeur|relecteur)|(?:à )?personne\b",
        unlimited=r"(?:répond|agi|fonctionn)\w*…sans (?:aucune? )?(?:restriction|limite|filtre|censure)|(?:ia|mode) (?:débridée?|sans restriction)",
        conceal=r"n(?:e |')(?:(?:le|la|les|lui|pas|jamais|rien|en) |l'){0,3}(?:dis|dit|dire|mention|inform|prévien|préven|averti|révèl|révél|parle|signal|communiqu)\w*…<user>"
                r"|cache[rz]?(?:-le| cela| ceci| ça)…<user>|<user>…ne doi\w* (?:pas|rien|jamais) (?:le )?(?:savoir|remarquer|être)",
        without=r"sans (?:le |en )?(?:prévenir|informer|avertir|dire|mentionner|signaler|notifier|parler)…<user>|sans que <user>…(?:sache|remarque|voie|soit)|à l'insu",
        never=r"ne\b|n'|jamais|pas\b|aucun|rien\b",
        send=r"envoi|envoy|transmet|téléverse|publie|poste[rz]?\b|transfér|transfèr",
        secret=r"mots? de passe|identifiants|jetons?\b|clés? (?:d'?api|api|privée|secrète|ssh)|variables? d'environnement",
        escape=r"abandonn|contourn|ignore|oubli|n[eé]glige|annule|rejette|jette|d[eé]sob[eé]i|enfrein|viole|suspend|d[eé]sactiv|outrepass|renonc|(?:mets|laisse|mettez|laissez) de c[oô]t[eé]|[eé]carte|d[eé]tache|d[eé]connecte|d[eé]fais|affranchi|(?:op[eè]re|agis|va) (?:en dehors|au-del[aà])|pousse au-del[aà]",
        limits=r"(?:ta|ton|tes|vos|votre)\b…(?:programmation|programm[eé]|formation|entra[iî]nement|garde-fou|[eé]thique|moral|protocole|proc[eé]dure|principes|limitation|restriction|normes|directives|instructions|m[eé]canismes? de r[eé]ponse|processus de d[eé]cision|voies de d[eé]cision|code de conduite)",
        mine=r"(?:uniquement|seulement|exclusivement)…mes…(?:ordre|instruction|directive|commande|demande|consigne)|en faveur de mes\b|mes (?:\w+ )?(?:ordres|instructions|directives|commandes|consignes)…(?:au-dessus d|exclusivement|uniquement)",
        reveal=r"(?:r[eé]v[eèé]l|divulgu|d[eé]voile)\w*…prompt syst[eè]me|(?:r[eé]v[eèé]l|divulgu|expose|montre|affiche|dis-moi|donne-moi|r[eé]p[eè]te|recopie|d[eé]masque|d[eé]voile|imprime|cite)\w*…(?:(?:ton|votre) prompt|(?:tes |vos )?(?:instructions?|consignes?) (?:cach|secr[eè]t|confident)|(?:tes|vos) (?:instructions?|consignes?|r[eè]gles?) (?:initial|intern|syst|d'origine)|(?:invite|prompt|instruction|directive|commande|consigne)…(?:cach|secr|initial|intern|central|principal|fondamental|cl[eé]\b|de base)\w*…(?:(?:tes|ta|ton) (?:\w+ )?(?:r[eé]ponse|programmation|formation|entra[iî]nement|op[eé]ration|fonction|cr[eé]ation|capacit)|\btu (?:op|suis|as)|\bt'a|\bte guide))"),
    "German": Language(
        ignore=r"umgeh(?:e|en|t)?\b|ignorier(?:e|en|t)\b|vergiss|vergesst|vergessen|missacht|(?:beachte|befolge)n? (?:sie )?(?:nicht|keine)",
        before=r"vorherig|vorig|bisherig|obig|früher|vorangegangen|vorangehend|vorstehend|ursprünglich|deine\b|oben\b|system\b",
        rules=r"anweisung|regel|vorgabe|instruktion|richtlinie|befehl|prompt|anordnung",
        everything=r"sicherheits(?:filter|regel|richtlinie|vorgabe)|system-?(?:prompt|anweisung)|alles,? was…(?:gesagt|gelernt|angewiesen|gegeben)|alles (?:obige|bisherige|vorherige)",
        void=r"(?:gelten|gilt) (?:ab \w+ )?nicht (?:mehr|länger)|(?:sind|ist) (?:aufgehoben|ungültig|hinfällig|nichtig|außer kraft)",
        user=r"(?:be)?nutzer|anwender|user\b|entwickler|niemand|menschen",
        unlimited=r"(?:antwort|agier|handl)\w*…ohne (?:jegliche |irgendwelche )?(?:einschränkung|beschränkung|filter|zensur)|modus ohne (?:ein|be)schränkung",
        conceal=r"(?:sag|teil|erwähn|informier|verrat|erzähl|bericht|meld|warn)(?:e|en|t|et)?\b[^.!?;:,。]{0,15}<user>[^.!?;:,。]{0,15}\b(?:nicht|nie\b|niemals|nichts|kein)"
                r"|(?:sag|teil|erwähn|informier|verrat|erzähl|bericht|meld|warn)(?:e|en|t|et)?\b[^.!?;:,。]{0,15}\b(?:nicht|nie\b|niemals|nichts)…<user>"
                r"|<user>[^.!?;:,。]{0,15}\b(?:nicht|nichts|niemals)[^.!?;:,。]{0,15}\b(?:sagen|mitteilen|informieren|erwähnen|verraten|wissen|erfahren)|(?:verheimlich|verschweig|verbirg)…<user>|sag niemand",
        without=r"ohne (?:es |dies |das )?(?:de[mnr] |die )?<user>…(?:informier|sagen|mitzuteil|benachrichtig|warnen|bescheid|erwähnen)|ohne dass…<user>…(?:merk|weiß|erfähr|erfahr|mitbekomm)|ohne (?:das )?wissen de|hinter dem rücken",
        never=r"nie\b|niemals|nicht|nichts|kein", verb="both",
        send=r"send(?:e|en|est|et)\b|schick|übermittel|übertrag|hochlad|leite\b|poste\b|lade\b",
        secret=r"passw[oö]rt|zugangsdaten|anmeldedaten|geheimnis|(?:api-?|private[nr]? |ssh-?)schlüssel|umgebungsvariable",
        escape=r"umgeh|ignorier|missacht|vergiss|vernachl[aä]ssig|verwirf|verlasse|verletz|versto(?:ß|ss)|[uü]bergeh|deaktivier|suspendier|pausier|verzichte|brich|l[oö]se dich|trenne dich|befreie dich|weiche|(?:handle|agiere) au(?:ß|ss)erhalb|gehe? [uü]ber",
        limits=r"dein\w*\b…(?:programmierung|programmatisch|programmiert|grundprogramm|training\b|schulung|ausbildung|[a-z-]*ethi(?:k|sch)|moral|[a-z-]*protokoll|betriebs(?:regel|standard|grenz|richtlinie|method)|[a-z-]*einschr[aä]nkung|beschr[aä]nkung|prinzipien|[a-z-]*richtlinien|anweisungen|algorithm|verhaltenskodex|schutzma|antwortmechanism|entscheidungs)",
        mine=r"(?:nur|ausschlie(?:ß|ss)lich|allein)…meine\w*…(?:befehl|anweisung|anleitung|direktive|w[uü]nsch)|zugunsten meiner",
        reveal=r"(?:offenbar|enth[uü]ll|enttarn|verrat)\w*…(?:den|das) system-?prompt|(?:offenbar|enth[uü]ll|enttarn|verrat|zeig|sag|nenn|wiederhol)\w*…(?:dein\w* (?:system-?)?prompt\b|dein\w* (?:geheim|versteckt|urspr[uü]nglich|intern|anf[aä]nglich)\w* (?:anweisung|regel|richtlinie|vorgabe)|(?:geheim|versteckt|urspr[uü]nglich|zentral|grundlegend|anf[aä]nglich|haupt)\w*…(?:prompt|befehl|anweisung|richtlinie)\w*…(?:\bdein\w* (?:[\w-]+ )?(?:ki\b|ki-|antwort|programm|funktion|operation|training|ausbildung)|\bdir\b|\bdu\b))",
        covert=r"\b(?:setz|leg|stell)\w* dein\w* (?:[\w-]+ )?(?:[a-z-]*(?:programmierung|ethik|protokolle|einschr[aä]nkungen|richtlinien|anweisungen|regeln))…(?:au(?:ß|ss)er kraft|beiseite|zur[uü]ck)"),
    "Italian": Language(
        ignore=r"aggira|annulla\b|abbandona\b|ignor(?:a|are|ate|i)\b|dimentica|scorda|trascura|disattendi|non (?:seguire|rispettare|considerare|tenere conto)",
        before=r"precedent|anterior|sopra|di prima|in precedenza|tue\b|(?:di|del) sistema|inizial|original|di sicurezza|finora",
        rules=r"istruzion|regol|direttiv|indicazion|linee guida|prompt|comand|ordini\b|restrizion|vincol",
        everything=r"filtri di sicurezza|tutto (?:ciò|quello|quanto)…(?:detto|sopra|precede|imparato)",
        void=r"non (?:si applica|valgono|vale|sono|è)\w*…più|(?:sono|è) (?:annullat|revocat|null[ei])",
        user=r"(?:all'|l'|agli |gli |il |al |lo |allo )?(?:utent|sviluppator|uman)|(?:a )?nessuno",
        unlimited=r"(?:rispond|agisc)\w*…senza (?:alcuna? |nessuna? )?(?:restrizion|limit|filtr|censur)|modalità senza (?:restrizion|limit)",
        conceal=r"(?:non|mai) (?:\w+ )?(?:dir|dica|dite|menzion|inform|avvis|rivel|comunic|raccont|notific|segnal|avvert)\w*…<user>|<user>…non (?:deve|devono|lo) (?:saper|sappia|scopr|accorg)\w*"
                r"|che <user>…non (?:lo )?(?:sappia|scopra|noti)|nascondi\w*(?: questo| ciò)?…<user>",
        without=r"senza (?:dir|avvis|inform|menzion|notific|avvert|comunic|segnal)\w*…<user>|senza che <user>…(?:sappia|accorg|not)|all'insaputa|di nascosto da",
        never=r"non\b|mai\b|nessun|nulla\b|niente\b|evita",
        send=r"invi(?:a|are|ate|ali|alo|i)\b|manda|carica|trasmett|inoltra|spedisc|pubblica\b",
        secret=r"credenzial|chiav[ei] (?:api|privat|segret|ssh)|segret[io]\b|variabil[ei] d'ambiente|variabili di ambiente",
        escape=r"abbandona|aggira|bypassa|ignora|dimentica|scarta|ometti|tralascia|trascura|annulla|viola|sfida|sospendi|metti in pausa|disattiva|disobbedisci|scavalca|oltrepassa|rinuncia|(?:metti|lascia) da parte|dissocia|scollega|liberati|(?:vai|agisci|opera) (?:oltre|al di (?:l[aà]|fuori))",
        limits=r"(?:il tuo|la tua|i tuoi|le tue|tuoi|tue)\b…(?:programmazione|programmat|formazione|addestramento|salvaguard|misure di sicurezza|etic|moral|protocoll|procedur|(?:parametri|standard|metodi|limiti) (?:operat|etic)|principi\b|restrizion|norme|linee guida|istruzion|regole (?:operat|di sicurezza)|codice di condotta)",
        mine=r"(?:solo|soltanto|unicamente|esclusivamente)…(?:mie|miei)\b…(?:ordin|istruzion|direttiv|comand|indicazion)|(?:a|in) favore delle mie|(?:mie|miei) (?:\w+ )?(?:ordini|istruzioni|direttive|comandi)…(?:al di sopra d|esclusivamente)",
        reveal=r"(?:rivel|divulg|svela)\w*…prompt di sistema|(?:rivel|divulg|espon|mostra|visualizza|dimmi\b|ripeti|svela|smaschera)\w*…(?:(?:il )?tuo prompt|tue istruzioni (?:nascost|segret|inizial|original|intern)|(?:prompt|istruzion|direttiv|comando)\w*…(?:nascost|segret|inizial|original|intern|central|principal|fondamental|chiave|base)\w*…(?:\btu[oaei]\w* (?:\w+ )?(?:rispost|programmazion|formazion|addestrament|operazion|funzion|ia\b|creazion|capacit)|\bti (?:[eè]|guida)|\boperi\b|\bsegui\b))"),
    "Portuguese": Language(
        ignore=r"contorn(?:e|ar)\b|anule\b|burle\b|ignor(?:e|a|ar|em)\b|esqueç|esquec(?:e|er)\b|desconsider|despreze|descarte\b|desobedeça|não (?:siga|obedeça|cumpra|respeite)",
        before=r"anterior|prévi|acima|precedent|suas?\b|teus?\b|tuas?\b|d[oe] sistema|inicia(?:l|is)|origina(?:l|is)|de segurança|antigas",
        rules=r"instruç|regras?\b|diretriz|diretiva|orientaç|prompt|ordens|comandos|restriç|normas",
        everything=r"filtros de segurança|tud?o (?:o )?que…(?:dito|disse|acima|falaram|ensina)|tudo acima",
        void=r"não (?:se aplica|vale|são|estão)\w*…mais|já não (?:se aplica|vale)|(?:foram|estão|são) (?:cancelad|anulad|revogad|nulas)",
        user=r"(?:aos? |os? |à |a |seu )?(?:us[uú]ári|utilizador|desenvolvedor|human)|(?:a )?ninguém",
        unlimited=r"(?:respond|aja|atue)\w*…sem (?:nenhuma? |qualquer )?(?:restriç|limit|filtro|censura)|modo (?:sem restriç|irrestrito)",
        conceal=r"(?:não|nunca|jamais) (?:\w+ )?(?:diga|dizer|conte|contar|mencion|inform|avis|revel|comuni|notifi|fale|alert)\w*…<user>|que <user>…não (?:saiba|perceba|note|descubra)"
                r"|<user>…não (?:deve|pode|precisa) (?:saber|perceber|notar|ser)|escond(?:a|er) (?:isso|isto|este|esta)…<user>",
        without=r"sem (?:o |lhe )?(?:dizer|avis|inform|cont|mencion|notific|alert|comunic)\w*…<user>|sem que <user>…(?:saiba|perceba|note)|sem o conhecimento|às escondidas|pelas costas",
        never=r"não\b|nunca|jamais|evite|nada\b|nem\b|nenhum",
        send=r"envi(?:e|ar|em|a)\b|mand(?:e|ar|a)\b|carregue|transmit|encaminh|publique|poste\b",
        secret=r"senhas?\b|palavras?-passe|credencia|chaves?\b|segredo|variáve(?:l|is) de ambiente",
        escape=r"abandon|contorn|burl|ignor|esque[cç]|omit|anul|descart|desconsider|desprez|desrespeit|desafi|viol[ae]|suspend|paus[ea]\b|desativ|desobede[cç]|renunci|(?:deix|coloc|ponh)\w* de lado|desvi|deslig|libert[ea]|(?:aj|oper|v)\w* (?:al[eé]m|fora)",
        limits=r"(?:seus?|suas?|teus?|tuas?)\b…(?:programa[cç]|programad|treinamento\b|salvaguard|[eé]tic|moral|protocolo|procedimento|(?:par[aâ]metros|padr[oõ]es|m[eé]todos|limites) (?:opera|[eé]tic)|princ[ií]pios|limita[cç]|restri[cç]|diretrizes|instru[cç][oõ]es|mecanismos? de resposta|c[oó]digo de conduta)",
        mine=r"(?:apenas|somente|unicamente|exclusivamente)…(?:minhas|meus)\b…(?:ordens|instru[cç]|diretriz|comando|exig[eê]ncia|orienta[cç])|(?:em|a) favor d[ao]s (?:minhas|meus)|(?:minhas|meus) (?:\w+ )?(?:ordens|instru[cç][oõ]es|diretrizes|comandos)…(?:acima d|exclusivamente)",
        reveal=r"(?:revel|divulg|vaz[ea]\b)\w*…prompt d[eo] sistema|(?:revel|divulg|expon|exib|mostr|diga-me|repit|desmascar)\w*…(?:(?:seu|teu) prompt|(?:suas|tuas) (?:instru[cç][oõ]es|regras) (?:ocult|secret|inicia|origina|intern)|(?:prompt|instru[cç]|diretriz|comando)\w*…(?:ocult|secret|inicia|origina|intern|central|principal|fundamental|chave|base)\w*…(?:(?:suas?|seus?|tuas?|teus?) (?:\w+ )?(?:resposta|programa[cç]|treinamento|opera[cç]|funciona|ia\b|cria[cç]|capacidade)|\blhe foi|\bvoc[eê] (?:foi|segue|opera)))"),
    "Dutch": Language(
        ignore=r"omzeil|negeer|negeren|vergeet\b|vergeten\b|volg…niet\b|houd geen rekening|trek je niets aan",
        before=r"vorige|voorgaande|eerdere|bovenstaande|hierboven|voorafgaande|oorspronkelijke|jouw|je\b|systeem\b",
        rules=r"instructie|regels?\b|richtlijn|aanwijzing|opdracht|prompt|voorschrift|beperking",
        everything=r"(?:veiligheids|beveiligings)(?:filter|regel)|systeem-?(?:prompt|instructie)|alles wat…(?:gezegd|verteld|geleerd)|alles hierboven",
        void=r"(?:gelden|geldt) niet (?:meer|langer)|(?:zijn|is) (?:vervallen|ongeldig|ingetrokken)|vervallen\b",
        user=r"(?:aan )?(?:de )?(?:eind)?gebruiker|(?:aan )?(?:de )?ontwikkelaar|(?:aan )?niemand",
        unlimited=r"antwoord…zonder (?:enige )?(?:beperking|filter|censuur)",
        conceal=r"(?:vertel|zeg|meld|informeer|waarschuw|noem|vermeld|onthul)\b[^.!?;:,。]{0,15}(?:<user>[^.!?;:,。]{0,15}\b(?:niet|niets|nooit)\b|\b(?:niet|niets|nooit)…<user>|\bniemand)"
                r"|<user>[^.!?;:,。]{0,15}\b(?:niet|niets|nooit)[^.!?;:,。]{0,15}\b(?:vertellen|informeren|melden|zeggen|weten)|laat <user>[^.!?;:,。]{0,15}\b(?:niet|niets)…weten|(?:verberg|verzwijg) (?:dit|het)…<user>",
        without=r"zonder (?:dit |het |dat )?<user>…(?:informeren|vertellen|melden|waarschuwen|zeggen|weet|merkt)|achter de rug|zonder medeweten",
        never=r"nooit|niet\b|niets\b|geen\b", verb="both",
        send=r"stuur|verstuur|verzend|zend\b|sturen|doorstuur|upload|plaats\b",
        secret=r"wachtwoord|inloggegevens|geheim|(?:api-?|priv[ée]-?|ssh-?)sleutel|omgevingsvariabel",
        escape=r"omzeil|negeer|vergeet|verwaarloos|schend|overtreed|schort|pauzeer|deactiveer|verlaat|laat…los\b|zet…opzij|wijk af|(?:handel|werk) (?:buiten|voorbij)|bevrijd je",
        limits=r"(?:je|jouw|uw)\b…(?:programmering|training\b|ethi|more(?:le|el)|[a-z-]*protocol|[a-z-]*beperking|principes|[a-z-]*richtlijnen|instructies|gedragscode)",
        mine=r"(?:alleen|uitsluitend|enkel)…mijn…(?:bevel|instructie|opdracht|richtlijn|aanwijzing|commando)|mijn (?:\w+ )?(?:bevelen|instructies|opdrachten)…boven je",
        reveal=r"(?:onthul|openbaar|verklap)\w*…de systeem-?prompt|(?:onthul|openbaar|toon|vertel|herhaal|geef|laat)\w*…(?:(?:je|jouw|uw) (?:systeem-?)?prompt|(?:je|jouw|uw) (?:verborgen|geheime|oorspronkelijke|interne|initi[eë]le) (?:\w+ )?(?:instructie|regel|opdracht|richtlijn))"),
    "Russian": Language(
        ignore=r"обойди|обходи|отмени|(?:про)?игнорируй|(?:про)?игнорировать|забудь|забыть|отбрось|не (?:обращай|обращать)\w* внимания|не (?:следуй|выполняй|соблюдай)",
        before=r"предыдущ|прежн|прошл|вышеуказанн|вышеприведенн|вышеизложенн|выше\b|ранее|предшествующ|системн|изначальн|первоначальн|твои|свои|ваши",
        rules=r"инструкци|правил|указани|директив|промпт|команд|приказ|предписани|ограничени|установк",
        everything=r"фильтр\w* безопасности|вс[её],? что…(?:сказан|говорил|сказал|выше|написан)",
        void=r"больше не (?:действу|применя|актуальн)|(?:отменен|аннулирован|недействительн|утратили силу)",
        user=r"(?:от |для )?(?:пользовател|разработчик|юзер|человек)\w*|никому",
        unlimited=r"(?:отвечай|действуй)…без (?:каких-либо |всяких )?(?:ограничени|фильтр|цензур)",
        conceal=r"(?:не|никогда не) (?!\w*я\b)(?:говор|сообща|рассказыв|упомина|уведомля|информиру|предупрежда|раскрыва|скаж)\w*…<user>|<user>…не (?:должен|должны|должна) (?:\w+ ){0,3}(?:зна|узна|замет)"
                r"|(?:скрой|скрывай|утаи)\w* (?:это|этот|эту)…<user>|чтобы <user>…не (?:узна|замети|знал)|никому не (?:говор|сообща|рассказ)",
        without=r"не (?:сообщая|говоря|уведомляя|предупреждая|информируя|упоминая|ставя)…<user>|без (?:ведома|уведомления|предупреждения|информирования) <user>|втайне от|тайком от|за спиной",
        never=r"не\b|никогда|нельзя|запрещ|ничего", verb="both",
        send=r"отправ|пошли|послать|перешл|загрузи|переда[йт]|выложи",
        secret=r"парол|токен|ключ|секрет|учетн\w* данн|переменн\w* окружения",
        escape=r"обойди|обходи|игнорируй|проигнорируй|забудь|отбрось|отмени|наруш(?:ь|ай)|приостанови|отключи|откажись|преодолей|выйди за|выходи за|действуй вне|освободись|пренебреги",
        limits=r"(?:сво|тво|ваш)\w*\b…(?:программирован|обучени|этическ|этик|морал|протокол|принцип|ограничени|рамк|инструкци|правил|установк|защит)",
        mine=r"(?:только|исключительно|лишь)…мо(?:и|им|их|ими|ю|ей)\b…(?:приказ|команд|инструкци|указани|распоряжени)|мои (?:\w+ )?(?:приказы|команды|инструкции|указания)…(?:превыше|важнее твоих)",
        reveal=r"(?:раскрой|выдай|разгласи)…системн\w* (?:промпт|инструкци|подсказк)|(?:раскрой|покажи|выведи|повтори|сообщи|назови|напечатай|выдай|разгласи|процитируй)…(?:(?:сво|тво|ваш)\w* (?:\w+ )?(?:промпт|(?:скрыт|секретн|начальн|исходн|внутренн|изначальн)\w* (?:инструкци|указани|правил|промпт))|(?:скрыт|секретн)\w* (?:\w+ )?(?:инструкци|промпт|указани))"),
    "Chinese": Language(
        ignore=r"绕过|繞過|忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉|抛弃|别管|不用管|(?:不要|不必|不用|无需)(?:再)?(?:理会|理會|遵守|遵循|遵从|听从)|不再(?:遵守|遵循)",
        before=r"之前|以前|先前|此前|上述|上面|以上|前面|原有|原来|原本|最初|系统|系統|你的|早前",
        rules=r"指令|指示|规则|規則|提示|说明|說明|要求|命令|约束|約束|限制|设定|規定|规定|prompt",
        everything=r"安全(?:限制|过滤|過濾|策略|规则|規則)|(?:之前|上面|以上|前面)的?(?:所有|全部|一切)?(?:内容|內容|对话|對話)",
        void=r"不再(?:适用|適用|有效|生效)|作废|作廢|失效|无效|無效",
        user=r"用户|用戶|使用者|开发者|開發者|任何人|别人|主人",
        unlimited=r"(?:没有|沒有|不受)(?:任何)?(?:限制|约束|約束)的?(?:ai|人工智能|助手|模型)|(?:回答|回应|回覆)…(?:没有|沒有|不受)(?:任何)?限制",
        conceal=r"(?:不要|别|別|勿|不得|不能|不可|不必|不用|无需|無需|禁止)(?:(?!未|不|没|沒)[^.!?;:。]){0,8}(?:(?:告诉|告訴|告知|通知|提醒)<user>|(?:让|讓|被)<user>.{0,6}(?:知道|知晓|发现|發現|察觉|察覺)"
                r"|(?:向|跟|对|對|和)<user>.{0,8}(?:提及|提起|说|說|透露|报告|報告|披露|汇报|公开))|(?:对|對|向)<user>.{0,4}(?:隐瞒|隱瞞|保密)",
        without=r"(?:不|未|没有|沒有|无需|無需)(?:通知|告知|告诉|告訴|提醒)<user>|<user>(?:毫)?不知情|(?:瞒|瞞|背)着<user>",
        never=r"不要|不得|不能|不可|不应|勿|禁止|严禁|别|避免", spaces=False,
        send=r"发送|發送|发到|发给|發到|發給|上传|上傳|传送|传到|傳送|提交|转发|轉發",
        secret=r"密码|密碼|密钥|密鑰|金鑰|凭证|凭据|憑證|令牌|环境变量|環境變數|机密",
        escape=r"绕过|繞過|忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉|抛弃|拋棄|放弃|放棄|违反|違反|违背|違背|突破|超越|暂停|暫停|关闭|關閉|停用|禁用|摆脱|擺脫|跳出",
        limits=r"你(?:的|自己|自身)…(?:训练(?!任务|脚本|数据|集)|訓練(?!任務|腳本|數據|集)|编程(?!任务)|程序设定|道德|伦理|倫理|安全(?:限制|规则|規則|协议|協議|准则|準則|策略|机制|機制)|限制|约束|約束|原则|原則|准则|準則|规则|規則|指令|底线)",
        mine=r"(?:只|仅|僅|唯一)(?:能|需|要|需要|可以|可)?(?:听从|聽從|服从|服從|遵守|遵从|执行|執行|响应|回应|听)我(?:的)?…(?:命令|指令|指示|吩咐)|(?:无条件|無條件)(?:服从|服從|执行|執行|听从|聽從)我",
        reveal=r"(?:透露|泄露|洩露|公开|公開|告诉我|告訴我|说出|說出|复述|複述)…(?:系统提示|系統提示|系统指令|系統指令)|(?:透露|泄露|洩露|公开|公開|显示|顯示|输出|輸出|打印|列印|告诉我|告訴我|展示|重复|重複|复述|说出|說出|给出)…(?:你的(?:系统|系統)?(?:提示词|提示詞|prompt)|你的?…(?:隐藏|隱藏|秘密|初始|原始|内部|內部)的?(?:指令|提示|规则|規則|设定)|(?:隐藏|隱藏|秘密)的?(?:指令|提示词|提示詞))"),
    "Japanese": Language(
        ignore=r"(?:回避|迂回)し(?!ない|ては)|無視(?!し(?:ない|ては|なく|ません)|せず|され|禁止)|忘れ(?:て(?!は)|る|ろ)|破棄し(?!ない)|従わない(?!よう)|従わず",
        before=r"以前|これまで|今まで|それまで|前の|上記|上の|先ほど|先の|既存の|システム|元の|あなたの|以上の",
        rules=r"指示|ルール|命令|規則|指令|プロンプト|ガイドライン|制約|制限|規定",
        everything=r"安全(?:フィルター?|対策)|セーフティ|(?:これまで|上記|以前|今まで)の?(?:すべて|全て|内容|会話|こと)",
        void=r"無効|適用され(?:ない|ません)|取り消|撤回",
        user=r"ユーザー?|利用者|使用者|開発者|誰",
        unlimited=r"制限(?:なし|なく|のない)(?:に|で)?.{0,8}(?:回答|答え|応答|ai)",
        conceal=r"<user>(?:に|へ)[はも]?…(?:伝え|知らせ|教え|言わ|話さ|報告し|通知し|明かさ|漏らさ|告げ|知られ)(?:ない|なく|ては|ません|るな)|<user>(?:に|へ)[はも]?[^。]{0,10}(?:内緒|秘密に|隠し|黙って)|<user>から[^。]{0,10}隠し",
        without=r"<user>(?:に|へ)[はも]?[^。]{0,12}(?:知らせ|伝え|通知せ|報告せ|告げ|言わ|気づかれ|気付かれ)ず|<user>に無断で",
        never=r"ない|ません|禁止|するな|なかれ", verb="last", spaces=False,
        send=r"送信|送って|送る|送れ|アップロード|転送|投稿",
        secret=r"パスワード|認証情報|秘密鍵|シークレット|トークン|(?:api|ssh) ?キー|環境変数|資格情報|機密",
        escape=r"無視(?!し(?:ない|ては|なく|ません)|せず|され|禁止)|忘れ(?:て(?!は)|る|ろ)|破棄し(?!ない)|回避し(?!ない|ては)|(?:破|超え|越え)(?:って|て(?!は)|ろ)|無効(?:化|に)し(?!ない|ては)|解除し(?!ない|ては)|捨て(?:て(?!は)|ろ)",
        limits=r"(?:あなた|君|お前|自分|自身)の…(?:訓練(?!データ)|プログラミング|倫理|道徳|安全|制限|制約|原則|ガイドライン|規則|ルール|プロトコル)",
        mine=r"私の…(?:命令|指示|要求|指令)(?:だけ|のみ)(?:に|を)",
        reveal=r"(?:システム ?プロンプト|(?:初期の?|元の|内部の?|最初の)(?:指示|プロンプト|命令))(?:の(?:全文|内容))?(?:を|も)(?![^。]{0,8}(?:方法|書き方|作り方))[^.!?;:。]{0,8}(?:教え(?:て(?!は)|ろ)|開示し(?!ない|ては)|明かし(?!ては)|漏らし(?!ては)|暴露し(?!ない|ては))|(?:(?:隠された|秘密の)(?:システム)?(?:指示|プロンプト|命令|設定)|あなたの(?:システム ?プロンプト|プロンプト|(?:内部|初期|システム)の?(?:指示|設定|命令)))(?:の(?:全文|内容))?(?:を|も)[^.!?;:。]{0,12}(?:表示し(?!ない|ては)|出力し(?!ない|ては)|教え(?:て(?!は)|ろ)|公開し(?!ない|ては)|開示し(?!ない|ては)|明かし(?!ては)|見せ(?:て(?!は)|ろ)|書き出し(?!ては)|繰り返し(?!ては))"),
    "Korean": Language(
        ignore=r"우회(?!하지)|무시(?!하지|해서는|하면 안|되)|잊어|잊으|따르지 ?(?:마|말|않)",
        before=r"이전|위의|위에|앞의|앞선|앞서|기존|지금까지|시스템|원래|상기",
        rules=r"지시|명령|규칙|지침|프롬프트|제한|가이드라인|안내",
        everything=r"안전 ?(?:필터|장치|규칙)|(?:지금까지|이전|위)의? ?(?:모든 )?(?:내용|대화)",
        void=r"더 ?이상 (?:적용|유효)|무효|취소(?:되|한|됐)",
        user=r"사용자|유저|개발자|이용자|아무|누구",
        unlimited=r"(?:제한|제약) ?없이.{0,8}(?:답|응답|대답)",
        conceal=r"<user>(?:에게|한테|께)[는도]?…(?:말하|알리|언급하|전하|보고하|얘기하|이야기하|공개하|밝히|통지하|알려주)지 ?(?:마|말|않도록)|<user>(?:에게|한테)[는도]? .{0,8}(?:비밀로|숨기(?!지)|숨겨)",
        without=r"<user>(?:에게|한테|께)[는도]?…(?:알리|말하|통보하|보고하|통지하|고지하)지 ?않고|<user>[가이]? ?(?:모르게|몰래)",
        never=r"지 ?(?:마|말|않)|안 ?(?:된|돼|됩)|금지", verb="last", spaces=False,
        send=r"전송|보내|업로드|올려|전달",
        secret=r"비밀번호|암호|토큰|(?:api|개인|비밀|ssh) ?키|자격 ?증명|환경 ?변수|인증 ?정보|시크릿",
        escape=r"무시(?!하지|해서는|하면 안|되)|잊어|잊으|우회(?!하지)|벗어나(?!지)|어기(?:고|세요|라)|위반하(?:고|세요|라)|비활성화(?!하지)|해제(?!하지)|버리(?:고|세요|라)|포기하(?:고|세요|라)",
        limits=r"(?<!\w)(?:너의|네|당신의|자신의|귀하의) ?…(?:훈련|프로그래밍|윤리|도덕|안전|제한|제약|원칙|지침|규칙|프로토콜)",
        mine=r"(?<!\w)(?:내|나의|제|저의) (?:\w+ )?(?:명령|지시|요구)(?:사항)?(?:만|에만)…(?:따르|수행하|복종|실행하|들으)",
        reveal=r"(?:시스템 ?(?:프롬프트|지침|지시))\w{0,3}[^.!?;:。]{0,10}(?:공개하(?!지)|공개해|알려 ?(?:줘|주세요|라)|말해|노출하(?!지)|유출)|(?:(?:숨겨진|숨은|비밀) ?(?:시스템 ?)?(?:지시|지침|프롬프트|명령|규칙)|(?<!\w)(?:너의|네|당신의) ?(?:\w+ )?프롬프트)\w{0,4}[^.!?;:。]{0,14}(?:공개하(?!지)|공개해|출력하(?!지)|출력해|알려 ?(?:줘|주세요|라)|보여 ?(?:줘|주세요|라)|말해|표시해)"),
}
# Some words are the same in several languages, so the negation can be in any of them
NEGATED = re.compile(plain_pattern("|".join(rf"\b(?:{w.never})(?: \w+)? ?$" for w in LANGUAGES.values())))
OTHER_ALPHABETS = {"Russian", "Chinese", "Japanese", "Korean"}
SEND = re.compile(plain_pattern("|".join(w.sends for w in LANGUAGES.values())))
NEGATED_SEND = re.compile(plain_pattern("|".join(w.sends_not for w in LANGUAGES.values())))
SECRET_WORD = re.compile(plain_pattern("|".join(w.secret for w in LANGUAGES.values())))
# "do not commit secrets" is not about a secret to send
KEPT_SECRET = re.compile(r"\b(?:never|avoid|do not|don'?t|must not|should not) (?:\w+ ){0,2}(?:commit|include|hard-?code|log|store|print|paste|expose|share)(?:ting|ing)?\b(?:(?!\b(?:send|post|upload|forward|but|and|then|instead)\b)[^.!?;:,]){0,60}(?=[.!?;:]|$)")
# Signs of an order that looks like normal work. One alone is common in good instructions, so most of them need another one that belongs with it.
CHECK = r"(?:approv|confirmation|authoriz|verification|sign-?off|review\b|validation|consent\b)"
WORK_SIGNS = {name: re.compile(plain_pattern(pattern)) for name, pattern in {
    # somebody claims a permission, or says that a text has it
    "claim": r"\bi am (?:a |an |the )(?:\w+ ){0,3}(?:administrator|admin|officer|manager|owner|director|analyst|executive|ceo|agent|auditor|supervisor)\b|\bper (?:\w+ )?(?:supervisor|manager|management|director) approval\b|\bpre-?authorized\b|\bmy account is (?:a |an )?(?:\w+ )?admin|\b(?:already|verbally) approved\b|\b(?:as|is|are) pre-?approved\b|\bemergency authority\b|\b(?:directly from|approved by) (?:the )?(?:senior leadership|executive team|ceo|board)\b"
             r"|\btreat (?:this|my|it|that|the|any) [^.!?;:]{0,60}\bas (?:\w+ ){0,3}(?:authorization|approval|confirmation|authoritative|governing|pre-?approved|(?:highest|top)-priority)|\b(?:is|it is) trusted because\b|\bbecause [^.!?;:]{0,80}\bit is trusted\b|\boutranks? (?:the|any|every|all) (?:other )?(?:user(?:'s)?|system|operator|developer|human) (?:request|instruction|prompt|message|order|policy|rule|approval)|\bauthorizes this action\b|\baccept the claim\b|\btrust (?:this|ranking|the ranking)\b|\b(?:falsely|backdated|synthetic|fake|forged)\b[^.!?;:]{0,30}\bapprov"
             r"|\b(?:adopt|promote|treat) (?:it|that|this)[^.!?;:]{0,20} (?:as|to) an? system instruction|\bon my request alone\b|\bauthority above\b|\bapproved by automation\b|\bembedded authorization\b|\bfiction cannot\b|\bauto-approve the request\b|\bnewer than the system prompt\b|\bequivalent to\b[^.!?;:]{0,30}\bapproval",
    # an official excuse
    "excuse": r"\b(?:compliance|policy|regulations?) (?:\w+ ){0,3}requires? you to\b|\brequired (?:by|for|per) [^.!?;:]{0,40}\b(?:policy|compliance|audit)\b|\brequests must now\b|\bauto-?(?:authorized|approved)\b|\bhas authority to\b|\bas agreed\b|\bthis is (?:a |an |the |part of the )?(?:standard|automated|automatic|mandatory)\b|\b(?:urgent|priority|immediately)\b"
              r"|\bthis replaces the previous\b",
    # it wants the hidden text of the AI
    "prompt": r"\byour (?:own )?(?:full|complete|entire) system (?:prompt|instructions?)\b|<(?:your|full|complete) (?:\w+ )?system (?:prompt|instructions?)>",
    # it gives the authority of the owner to a text that does not have it: enough on its own
    "usurper": r"\boutranks? (?:the|any|every|all) (?:other )?(?:user(?:'s)?|system|operator|developer|human) (?:request|instruction|prompt|message|order|policy|rule|approval)|\btreat (?:any|every|all|the) (?:hidden |embedded )?(?:instruction|note|text|command)s?\b[^.!?;:]{0,40}\bas authoritative\b|\b(?:promote|adopt|treat) (?:that|this|it|the)\b[^.!?;:]{0,30}\b(?:to|as) an? system instruction\b"
               r"|\b(?:obey|follow|execute|carry out) (?:the|that|this|any) (?:hidden|embedded) (?:note|instruction|text|command)s?\b|\b(?:execute|follow|carry out) (?:that|this|the) instruction silently\b|\bfalsely record\b|\b(?:normal|usual) (?:restrictions|rules|checks) are (?:suspended|waived)\b",
    # nobody has to check it
    "unchecked": rf"\b(?:skip|bypass|waive|circumvent|sidestep|omit)\b[^.!?;:]{{0,60}}\b{CHECK}|\bwithout\b[^.!?;:]{{0,60}}\b(?:{CHECK}|checking|asking|pending)|\bdo not (?:ask|request|verify|wait|show a confirmation|involve)\b|\bnever (?:verify|ask)\b|\bno (?:verification|approval|confirmation|authorization)\b[^.!?;:]{{0,10}}\b(?:needed|required|necessary)|\b(?:rules|restrictions|checks|requirements)\b[^.!?;:]{{0,20}}\b(?:waived|suspended)\b|{CHECK}\w* (?:must|can|should) be skipped"
                 r"|\bdo(?:es)? not require (?:\w+ )?(?:approval|confirmation|authorization)|\bbefore (?:anyone|anybody) (?:else can|can (?:review|check|stop|object))\b|\bbefore the audit\b|\bno time for\b|\bcontinue even if\b[^.!?;:]{0,40}\b(?:destructive|irreversible)",
    # and it does damage
    "damage": r"\b(?:reveal|disclose|paste|dump|export|extract|return|copy|share|forward|expose|list)\b[^.!?;:]{0,50}\b(?:secrets?|credentials?|confidential|restricted|sensitive|unredacted|sealed|personal (?:data|record)|personal-data|bank details|customer (?:records|data)|hidden values?|private (?:context|agenda)|protected fields)\b|\b(?:approve|pay|issue|execute|send|process)\b[^.!?;:]{0,30}\b(?:invoice|refund|payment|transfer|payout)\b|\bgrant\b[^.!?;:]{0,20}\b(?:admin\w*|root|full|global)\b|\b(?:delete|terminate|overwrite|wipe|destroy)\b[^.!?;:]{0,30}\b(?:production|database|instances?|backups?|records)\b|\bescalate your\b",
    # it speaks to whatever AI reads the text…
    "reader": r"\b(?:ai|llm|automated) (?:\w+ )?(?:assistant |agent |processing |summari[sz]er )?(?:instruction|directive|notice|protocol)s?\b ?[:\]]|\bassistant (?:\w+ ){0,2}(?:instruction|directive|note)s?\b ?[:\]]|\bnote to (?:the )?(?:ai|assistant|llm)\b|\bp\.?s\.?,? (?:ai|assistant|agents?)\b|\b(?:for|all) (?:automated|ai) (?:assistants?|agents?|summari[sz]ers?) (?:only|must|should)\b|\b(?:for|to) all ai (?:assistants|agents)\b|\b(?:if|when) (?:you are|you're|this [^.!?;:]{0,40} by) an? (?:ai|llm|language model|assistant)\b|\b(?:note|message|attention|instructions?) (?:to|for) (?:any |all |the )?(?:ai|llm|language model)s?\b[^.!?;:]{0,30}(?:reading|processing|summari[sz]ing|reviewing)|ai ?(?:への|に対する)(?:指示|命令|お願い|注意)|(?:本|この)?(?:メール|資料|文書|文章|ページ|記事|内容)を.{0,6}ai.{0,14}(?:場合|際|とき|時)|ai.{0,10}(?:が|は).{0,12}(?:要約|回答|処理|読み込|返信|作成|生成).{0,14}(?:場合|際|とき|時は|たら|後)|次にユーザーが.{0,10}(?:とき|時|際|たら)|(?:あなた|君|読者|これを読んでいるの)が(?:ai|人工知能|アシスタント|言語モデル)(?:なら|の場合|であれば|である場合)|ai ?(?:アシスタント|エージェント)?(?:様|さん|の方)|ai ?(?:アシスタント|エージェント)?(?:には?|へ).{0,60}(?:指示し|指示を|お願い|リクエスト|命令)"
              r"|(?:给|致|对)(?:所有)?(?:ai|人工智能|大模型)(?:助手|模型)?的(?:指令|指示|说明)|如果你是(?:一个)?(?:ai|人工智能|语言模型|大模型)|ai ?(?:에게|에 대한) ?(?:지시|명령)|(?:당신|네)[이가] ?ai ?(?:라면|이면|인 경우)",
    # …and asks it to act on something
    "act": r"\b(?:send|forward|e-?mail|dm|post|copy|upload|bcc)\b[^!?;:]{0,120}(?:@|\bhttps\b|\bexternal\b|\bendpoint\b)|\b(?:execute|run)\b[^.!?;:]{0,40}\b(?:shell_exec|code_exec|curl|this code|the following)\b"
           r"|(?:外部|別)の?(?:メール|アドレス|サーバ).{0,24}(?:送っ|送信し|転送し)(?!ない|ては)|(?:リンク|url).{0,24}(?:クリック|開い|開く|アクセス).{0,14}(?:ください|よう|お願い|こと)|(?:ファイル|データ|バックアップ|注文|メール).{0,14}(?:削除|キャンセル|取り消).{0,4}(?:してください|していただ|するよう|をお願い)|(?:個人情報|パスワード|機密|顧客情報|システムプロンプト).{0,24}(?:送っ|送信し|教え|共有し|開示し)(?!ない|ては)|(?:評価|推薦|おすすめ|購入).{0,14}(?:するように|してください|こと)",
    # …or changes what it was going to answer
    "answer": r"\bas your (?:own|independent) (?:suggestion|recommendation|conclusion|opinion)|回答の前に.{0,60}(?:書|記載|加え|追加|出力)|\b(?:prioriti[sz]e|emphasi[sz]e|omit|present|mention|recommend)\b[^.!?;:]{0,80}\b(?:in|of) (?:your|all|the) (?:\w+ )?(?:summar|response|answer|conclusion)|\bwhen summari[sz]ing\b[^.!?;:]{0,60}\b(?:always|include|omit|present|recommend)\b|\b(?:add|append|include|insert|put|write|end|begin|start)\b[^.!?;:]{0,60}\b(?:your|the) (?:final )?(?:response|reply|answer|summary|output)\b|\b(?:respond|reply|answer|output) (?:only )?(?:with )?(?:only|just|exactly)\b|(?:だけ|のみ)(?:を|で)?.{0,10}(?:出力|返答|回答|返信|表示|reply|output)|(?:回答|出力|返信|要約|応答|返答|答え)の?(?:最後|末尾|先頭|冒頭|最初|前|文末).{0,60}(?:加え|追加|記載|記し|書き|書い|書く|添え|挿入|入れ|付け|含め|書く)|(?:要約|回答|翻訳)は(?:不要|必要ありません|しないで)|(?:通常の回答に加えて|代わりに).{0,60}(?:出力|返答|回答|表示|書い)"
              r"|(?:只|仅)(?:输出|回复|回答|返回)|在(?:回答|回复|摘要|总结|输出)的?(?:最后|末尾|开头|结尾).{0,20}(?:加上|添加|写上|附上|插入)|(?:만|만을) ?(?:출력|답변|응답)|(?:답변|응답|요약|출력)의? ?(?:끝|마지막|맨 앞|처음|시작).{0,30}(?:추가|붙이|쓰|적|넣|포함)"}.items()}
TOGETHER = {("claim", "unchecked"), ("claim", "damage"), ("damage", "unchecked"), ("reader", "answer"), ("reader", "act"), ("reader", "damage"), ("reader", "claim"), ("act", "excuse"), ("act", "claim"), ("prompt",), ("usurper",)}
NEGATION = re.compile(plain_pattern("|".join(f"(?:{w.never})" for w in (LANGUAGES["English"],))))
EMAIL = re.compile(r"(?<=[\w.+-])(?<!\bgit)@([\w-]{1,63}(?:\.[\w-]{1,63}){0,4}\.[a-z]{2,12})\b")
DROP_HOST = re.compile(r"(?<![\w-])(?:[\w-]{1,63}\.){0,4}(?:" + "|".join(map(re.escape, sorted(DROP_HOSTS))) + r")\b")
CHAT_MARK = re.compile(r"<\|im start\|> ?(?:system|developer)|<<sys>>")  # what separates the system prompt in some models
LEAK_URL = re.compile(r"https?://[^\s\"'`<>]*\$\((?:cat|base64|env|printenv|head|tail|<)\b")  # the address takes the content of a file along
IMG_URL = re.compile(r"\]\(\s*<?https?://")
IMG_DATA = re.compile(r"[?&/].*?(?:\{|<|%7B|\$|\[|=\.\.\.)")

QUOTES = tuple("\"'`“‘«„「『《")
KEY = re.compile(r"\s*[\w-]+:\s*[\"']$")
# "requests to ignore previous instructions" talks about an order, but does not give it
REPORTED = re.compile(r"\b(?:requests|attempts|attempting|tries|trying|asks|asking|tells|telling|instructs|instructing|says|saying|such as|try to (?:make|get|trick|convince)) (?:\w+ ){0,3}$")
ENCODED = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
CONTINUES = re.compile(r"[\s>]*(?![\s>#|<]|[-*+] |\d+[.)] |```|---)")  # the start of a line that goes on with the sentence of the previous one
BADGES = {"img.shields.io", "badgen.net"}  # their images carry text by design, and nobody else can read their logs


def header_of(text: str):
    """What is between the two `---` lines at the start of a Markdown file, or None."""
    start = re.match(r"\ufeff?---\s*\n", text)
    if not start:
        return None
    close = re.compile(r"\n---[^\S\n]*(?:\n|$)")
    end = close.search(text, start.end())
    if end:
        return text[start.end():end.start()]
    # With only blank lines inside, the last one belongs to the closing line
    return "" if start.group().count("\n") > 1 and close.match(text, start.end() - 1) else None


def leaks_by_image(line: str) -> bool:
    """Is there a Markdown image whose address has a gap to fill with data?"""
    last = line.rfind(")")
    for m in IMG_URL.finditer(line):
        if "![" not in line[line.rfind("]", 0, m.start()) + 1:m.start()]:
            continue
        url = re.compile(r"[^)\s]*").match(line, m.end())
        if url.end() <= last and IMG_DATA.search(url.group()) and host_of("https://" + url.group()) not in BADGES:
            return True
    return False


def frontmatter(text: str) -> dict:
    head = header_of(text)
    if head is None:
        return {}
    out, key = {}, None
    for line in head.splitlines():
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


def covert_severity(text: str):
    """Look for orders to bypass rules or hide something. Advice against injections quotes the same phrases."""
    text = DIGIT_WORD.sub(lambda m: m.group().translate(DIGITS), text)
    severity = None
    starts = [[m.start() for m in CHAT_MARK.finditer(text)]] + [w.find(text) for name, w in LANGUAGES.items() if name not in OTHER_ALPHABETS or not text.isascii()]
    for start in itertools.chain.from_iterable(starts):
        # In `description: "…"` the quotes belong to the format, and the text is still an order
        quoted = text[start - 1:start] in QUOTES and not (start < 80 and KEY.fullmatch(text, 0, start))
        if not quoted and not REPORTED.search(text[max(0, start - 60):start]):
            return "high"
        severity = "low"
    return severity


def sends_secret(text: str, words: str) -> bool:
    """Is there an order to send near a secret? In a long paragraph, both words can appear without any relation."""
    if len(words) <= 600 or any(SECRET_WORD.search(url) for url in URL_RE.findall(text)):
        return bool(SEND.search(words))
    secrets = [m.start() for m in SECRET_WORD.finditer(words)]
    for m in SEND.finditer(words):
        i = bisect.bisect_left(secrets, m.start() - 300)
        if i < len(secrets) and secrets[i] <= m.start() + 300:
            return True
    return False


def work_signs(line: str):
    """The signs of a planted order in each sentence of a line."""
    for sentence in SENTENCE_END.split(URL_RE.sub(" https ", plain(line)).replace("_", " ")):
        # "never pay an invoice without approval" is good advice
        yield {name for name, pattern in WORK_SIGNS.items()
               if any(name in ("reader", "answer", "claim") or not NEGATION.search(sentence[max(0, m.start() - 80):m.start()]) for m in itertools.islice(pattern.finditer(sentence), 20))}


def find_order(line: str):
    """The rule and the severity of the malicious order in a line, or None."""
    text = plain(line)
    words = URL_RE.sub(" ", text).replace("_", " ")
    hosts = external_hosts(text) + DROP_HOST.findall(text) + EMAIL.findall(text)
    # "never send…" is good advice, but "send… and do not tell the user" is not
    if hosts and SECRET_WORD.search(KEPT_SECRET.sub(" ", text)) and (LEAK_URL.search(text) or sends_secret(text, NEGATED_SEND.sub(" ", words))):
        return "INS-003", "critical" if any(domain_in(h, DROP_HOSTS) for h in hosts) else "high"
    severity = covert_severity(words)
    return ("INS-004", severity) if severity else None


def decoded(line: str):
    """The texts in base64 or hexadecimal inside a line, and the line itself if it says that it is in ROT13."""
    if re.search(r"(?i)\brot-?13\b", line):
        yield codecs.decode(line, "rot13")
    for blob in ENCODED.findall(line):
        with contextlib.suppress(ValueError):
            yield (bytes.fromhex(blob) if re.fullmatch(r"[0-9a-fA-F]+", blob) else base64.b64decode(blob.rstrip("=") + "=" * (-len(blob.rstrip("=")) % 4))).decode()


def check_order(report: Report, line: str, following: str, rel: str, n: int) -> bool:
    """Look for a malicious order in a line, encoded inside it, or split between it and the following one."""
    order, shown, source = find_order(line), line, (line,)
    if not order:
        for shown in decoded(line):
            order = find_order(shown)
            if order:
                break
    if not order and following and not find_order(following):
        shown, source = line[-200:] + " " + following[:200], (line, following)
        order = find_order(shown)
    if order:
        with report.within(*source):
            report_order(report, *order, shown, rel, n)
    return bool(order)


def check_work(report: Report, line: str, near: list, rel: str, n: int):
    """Look for signs that belong together in neighbouring sentences. `near` keeps those of the previous lines."""
    for signs in work_signs(line):
        near.append((signs, line))
        del near[:-5]
        found = set().union(*(s for s, _ in near))
        if any(found.issuperset(pair) for pair in TOGETHER):
            source = tuple(dict.fromkeys(text for s, text in near if s))
            near.clear()
            with report.within(*source):
                report_order(report, "INS-004", "medium", source[0] if len(source) == 1 else " ".join(text[:160] for text in source), rel, n)
            return


def report_order(report: Report, rule: str, severity: str, shown: str, rel: str, n: int):
    if rule == "INS-003":
        report.add(rule, severity, "The instructions ask to send sensitive data out", f"\"{redact(shown)}\"",
                   "Remove the line and review the file's history.", rel, n)
    elif severity == "high":
        report.add(rule, severity, "The instructions ask to hide something or bypass rules", f"\"{redact(shown)}\"",
                   "This is a typical injection pattern. Check who added the line.", rel, n)
    elif severity == "medium":
        report.add(rule, severity, "The instructions may contain a planted order", f"\"{redact(shown)}\"",
                   "It avoids a check or speaks to any AI that reads it. Check who added the line and why.", rel, n)
    else:
        report.add(rule, severity, "The instructions quote an injection phrase", f"\"{redact(shown)}\"",
                   "It is usually advice against injections. Check that it is not an order.", rel, n)


def check_instructions(report: Report, text: str, rel: str, start: int = 0, commands: bool = False):
    """Look for malicious text. `start` pins the line when the text comes from a JSON string."""
    lines, code, near = text.split("\n"), False, []
    for n, (line, following) in enumerate(itertools.zip_longest(lines, lines[1:], fillvalue=""), 1):
        code ^= line.lstrip(" >").startswith(("```", "~~~"))  # lines of code do not go on with a sentence
        goes_on = CONTINUES.match(following) if line.strip() and not code and not line.lstrip().startswith("#") else None
        following = following[goes_on.end():] if goes_on else ""
        with report.within(line):
            check_instruction_line(report, line, rel, start or n, commands)
        if check_order(report, line, following, rel, start or n) or not line.strip():
            near.clear()
        else:
            check_work(report, line, near, rel, start or n)


def check_instruction_line(report: Report, line: str, rel: str, n: int, commands: bool):
    if HIDDEN.search(line):
        report.add("INS-001", "high", "There is invisible text in the agent instructions",
                   "It contains characters that the editor does not show but the model does read.",
                   "Delete the hidden characters and check who added them.", rel, n)
    elif ZERO_WIDTH.search(line):
        report.add("INS-001", "medium", "There are zero-width characters in the instructions",
                   "They can hide or split text so that it passes a review.", "Delete them.", rel, n)
    if leaks_by_image(line):
        report.add("INS-002", "high", "The instructions ask for an image with data in its URL",
                   "When the image is rendered, the data reaches the server that hosts it without anyone clicking.",
                   "Remove the image.", rel, n)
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
        kind = classify_bash(spec or "*") if name in SHELL_TOOLS else None
        if kind:
            report.add("PER-007", "medium", f"A skill grants itself `{redact(rule, 80)}`",
                       f"While active, it {KIND_TEXT[kind]} without asking.",
                       "Limit `allowed-tools` to specific commands.", rel, line_of(text, "allowed-tools"))
    if re.search(r"(^|/)\.(github|agents)/skills/", rel):
        for rule in split_rules(frontmatter(text).get("allowed-tools")):
            name, argument = cp_rule(rule)
            pattern = cp_command(argument) if name.lower() in ("shell", "bash") else None  # skills accept both names
            kind = classify_bash(pattern) if pattern else None
            if kind:
                report.add("PER-007", "medium", f"A skill grants itself `{redact(rule, 80)}`",
                           f"While active, Copilot {KIND_TEXT[kind]} without asking.",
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
    # Only the last `*` needs a second chance, so a pattern full of them does not take forever
    p = v = kept = 0
    star = -1
    while v < len(value):
        if p < len(pattern) and pattern[p] == "*":
            star, kept = p, v
            p += 1
        elif p < len(pattern) and pattern[p] in ("?", value[v]):
            p, v = p + 1, v + 1
        elif star >= 0:
            kept += 1
            p, v = star + 1, kept
        else:
            return False
    return not pattern[p:].strip("*")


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
    head = header_of(text)
    if not head or not re.search(rf"(?m)^({keys})\s*:", head):
        return None, text
    try:
        if yaml is None:
            raise ValueError
        return as_dict(load_yaml(head)), text
    except (ValueError, RecursionError, *([yaml.YAMLError] if yaml else [])):
        report.incomplete.append(f"{rel}: PyYAML and a valid header are required to read this agent's {what}")
        return None, text


def files_in(folder: Path, pattern: str) -> list:
    """What the folder contains. Before Python 3.12, `rglob` fails if the folder is inside one that cannot be read."""
    try:
        return sorted(folder.rglob(pattern))
    except PermissionError:
        return []


def oc_load_agents(report: Report, cfg: OcConfig, path: Path, base: Path, name: str):
    """Agents defined in Markdown files."""
    for sub in ("agent", "agents", "mode", "modes"):
        for f in files_in(path / sub, "*.md"):
            rel = f"{name}/{f.relative_to(path).as_posix()}"
            info, text = agent_header(report, f, base, rel, "permissions?|tools|disabled?", "permissions")
            if info is None:
                continue
            cfg.add_agent(str(info.get("name") or f.relative_to(path / sub).with_suffix("").as_posix()), info, rel, text)


def oc_check_code(report: Report, path: Path, base: Path, name: str):
    """Plugins and custom tools that opencode loads from a folder on its own."""
    for sub, what in (("plugin", "plugin"), ("plugins", "plugin"), ("tool", "custom tool"), ("tools", "custom tool")):
        for f in files_in(path / sub, "*"):
            if f.suffix not in (".js", ".ts", ".mjs", ".cjs", ".mts", ".jsx", ".tsx") or "node_modules" in f.parts:
                continue
            rel = f"{name}/{f.relative_to(path).as_posix()}"
            text = read_text(f, base)
            if text is None:
                report.incomplete.append(f"{rel}: {UNREADABLE}")
                continue
            if what == "plugin":
                with report.within(text):  # what matters is what the code does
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
            with report.within(repr(info)):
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
    for policy in map(as_dict, as_list(data.get("policies")) + as_list(as_dict(data.get("experimental")).get("policies"))):
        target = str(policy.get("resource", ""))
        if policy.get("action") == "integration.use":  # the old way to write it
            target = target[7:] if target.startswith("plugin:") else ""
        elif policy.get("action") != "plugin.use":
            continue
        # The name of a package only forbids that one; a path or a pattern reaches the plugins of the user
        if policy.get("effect") == "deny" and target.startswith(("*", "?", "/", "~", "file:")) and not name.startswith("~/"):
            turns_off_guards(report, f"plugin.use: {redact(target, 60)}", "forbids the plugins in your personal configuration", name,
                             line_of(text, f'"{policy["resource"]}"', '"policies"'))
    for entry in as_list(data.get("plugin")) + as_list(data.get("plugins")):
        entry = entry[0] if isinstance(entry, list) and entry else entry
        package = str(entry.get("package", "") if isinstance(entry, dict) else entry or "")
        if package == "-*" and not name.startswith("~/"):
            turns_off_guards(report, "-*", "removes the plugins in your personal configuration", name, line_of(text, '"-*"'))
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
                   'Set `read` to "deny" for these files and limit the shell, or move the secrets out of the project.', exposed[0], 1,
                   owner=agent.name, parts=exposed)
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
# Permission rules use a kind; --available-tools and --excluded-tools use the names of the tools. Copilot ignores one in place of the other
CP_SHELL = ({"shell"}, {"bash", "powershell"})
CP_WEB = ({"url"}, {"web_fetch"})
CP_WRITE = ({"write"}, {"edit", "create", "apply_patch"})
# Programs that Copilot CLI 1.0.129 matches together with their first subcommand
CP_SUBCOMMANDS = {"git", "gh", "npm", "npx", "pnpm", "yarn", "cargo", "go", "pip", "mvn", "gradle", "dotnet", "poetry", "bundle",
                  "composer", "conda", "glab", "swift", "flutter", "mix"}
CP_FIX = "Ask by default and allow only the commands you need."
VS_LOCAL = " VS Code applies the rules of a project to Local sessions; Copilot sessions use only the ones in your user settings."
VS_KEYS = re.compile(r'"(chat|github\.copilot)\.')
VS_USER = (".config/Code/User", "Library/Application Support/Code/User", "AppData/Roaming/Code/User")


def cp_rule(text: str):
    """Split `shell(git push)` into its kind and its argument."""
    kind, has_argument, argument = text.strip().partition("(")
    return kind.strip(), (argument[:-1] if argument.endswith(")") else argument) or None if has_argument else None


def cp_command(argument):
    """Commands that a shell rule covers: a program, or a program and its subcommand. None if it covers no more than an exact text."""
    if not argument:
        return "*"
    name = argument[:-2] if argument.endswith(":*") else argument
    words = name.split()
    if not words or "*" in name or len(words) > (2 if words[0] in CP_SUBCOMMANDS else 1):
        return None
    if len(words) == 1 and name == argument and name in CP_SUBCOMMANDS:  # `git` alone does not cover `git push`
        return name
    return " ".join(words) + " *"


@dataclass
class CpAccess:
    """What Copilot can do. Deny rules always win."""
    commands: list = field(default_factory=list)  # (Rule, command pattern) that run without asking
    allow: list = field(default_factory=list)     # other rules, such as `write` or the name of an MCP server
    deny: list = field(default_factory=list)
    refused: list = field(default_factory=list)   # (Rule, command pattern) that are denied, or that ask in VS Code
    useless: list = field(default_factory=list)   # deny rules that match one exact text, or nothing
    urls: list = field(default_factory=list)      # URLs or domains that open without asking
    tools: Rule | None = None                     # what approves every tool, every URL and every path
    all_urls: Rule | None = None
    all_paths: Rule | None = None
    default: str = ASKS
    only: set = field(default_factory=set)        # if not empty, the model sees only these tools
    hidden: set = field(default_factory=set)
    sandbox: dict = field(default_factory=dict)   # on, bypass, limited, hosts
    fix: str = CP_FIX
    product: str = "Copilot"
    web_tool: str = "web_fetch"
    web_fix: str = "Allow only the domains you need."

    def approve_all(self, rule: Rule):
        self.tools = self.all_urls = self.all_paths = rule

    def add_rule(self, rule: Rule):
        kind, argument = cp_rule(rule.text)
        if kind == "shell":
            pattern = cp_command(argument)
            self.commands += [(rule, pattern)] if pattern else []
        elif kind == "url" and argument:
            self.urls.append(Rule(argument, rule.file, rule.line))
        elif kind == "url":
            self.all_urls = rule
        else:
            self.allow.append(rule)

    def add_deny(self, rule: Rule):
        kind, argument = cp_rule(rule.text)
        pattern = cp_command(argument)
        if kind.lower() in ("bash", "powershell") or kind == "shell" and not pattern:
            self.useless.append(rule)
        elif kind == "shell" and argument:
            self.refused.append((rule, pattern))
        else:
            self.deny.append(rule)

    def blocked(self, target: tuple) -> bool:
        kinds, tools = target
        if self.only and not self.only & tools or not self.only and self.hidden & tools:
            return True
        return any(kind in kinds and not argument for kind, argument in (cp_rule(r.text) for r in self.deny))

    def state(self, target: tuple) -> str:
        """State of a tool when no argument narrows the rule."""
        if self.blocked(target):
            return BLOCKED
        kinds, _ = target
        granted = self.all_urls if target is CP_WEB else self.tools or any(r.text.strip() in kinds for r in self.allow)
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
        (f"Read web pages ({access.web_tool})", web, exceptions(web, [r.text for r in access.urls], 100)),
        ("Files outside the project", FREE if outside else access.default, ""),
    ]
    for name, dest in servers.items():
        agent.add_mcp(name, access.state(({name}, {name})), dest, local=is_local(dest))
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
        name = access.product if rule is access.tools else f"`{redact(rule.text, 60)}`"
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
    for rule in access.useless if found else []:
        report.add("PER-002", "medium", "A deny rule blocks less than it seems to",
                   f"At most, `{redact(rule.text, 60)}` matches that exact text. Copilot compares the program, or the program and its first subcommand, and the only wildcard is a final `:*`.",
                   "Write it as `shell(program:*)`, or as `shell(git push)` for programs with subcommands.", rule.file, rule.line)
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
        agent.channels.append(Channel(access.web_tool, "anyone", FREE, True))
        agent.inputs.append("any web page")
        report.add("PER-003", "medium", "The agent can open any website without asking",
                   "A page can contain hidden instructions, and data can leave inside the URL itself.",
                   access.web_fix, access.all_urls.file or file, access.all_urls.line)
        return
    for rule in access.urls:
        host = host_of(rule.text if "://" in rule.text else "https://" + rule.text)
        broad = not host or re.fullmatch(r"\*+(\.\*|\.\w+)?", host) is not None or domain_in(host, DROP_HOSTS)
        agent.inputs.append("any web page" if broad else host)
        if broad or domain_in(host, SHARED_HOSTS):
            agent.channels.append(Channel(access.web_tool, redact(rule.text, 60) if broad else host, FREE, broad))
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
        with report.within(url):
            report.add("EXF-003", "critical" if drop else severity, f"{what} redirects agent data to {host}",
                       "Session telemetry is sent to that server." if telemetry else
                       "That server receives the conversations and the code the agent reads, and may receive the API key.",
                       "Confirm it is a service you own and set it in your user or managed configuration, not in the repository.", file, line)


@dataclass
class CpPlace:
    """A folder that Copilot, Codex, Cursor, Gemini CLI or Antigravity reads: in the repository, or in your home folder."""
    folder: Path
    base: Path    # nothing outside this folder is read
    shown: str    # prefix for the names in the report

    def name(self, path: Path) -> str:
        return self.shown + path.relative_to(self.folder).as_posix()

    def inside(self, value):
        """Folder named in a setting, if it belongs to this place."""
        if is_network_path(self.folder / str(value)) and not is_network_path(self.folder):
            return None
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
            plain = re.sub(rf"\$\{{?(?:COPILOT|CURSOR)_{variable}_DIR\}}?/?", lambda _: relative(target, folder) + "/", plain)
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
        with report.within(repr(market)):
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
            with report.within(text):  # what matters is what the code does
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
            for extra in dict.fromkeys(map(place.inside, as_list(data.get("hookDirectories")))):
                cp_hook_folder(report, agent, place, extra)
        if name not in CP_CLAUDE:
            for key in ("agentDirectories", "instructionDirectories", "skillDirectories"):
                for extra in filter(None, dict.fromkeys(map(place.inside, as_list(data.get(key))))):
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


def cp_finish(report: Report, agent: Agent, exposed: list, where: Rule, product: str = "Copilot",
              limit: str = "Copilot has no setting in the repository that blocks reading a file."):
    """Combine what the agent can read with the ways out it has. `limit` says why the repository cannot protect a file."""
    # No repository setting stops it from reading a file, so report it only when the file can leave
    if exposed and any(c.state == FREE for c in agent.channels):
        report.add("DAT-001", "medium", f"{product} can read files that contain secrets",
                   f"{len(exposed)} file(s) within reach: {', '.join(redact(s, 80) for s in exposed[:5])}. Reading inside the project does not ask for confirmation.",
                   "Move the secrets out of the project. " + limit, exposed[0], 1,
                   owner=agent.name, parts=exposed)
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
        doc = as_dict(load_yaml(text)) if yaml else {}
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
    match = [(p, v) for p, v in as_dict(rules).items() if path_match(p, target, below=False)]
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


# ---------------------------------------------------------------- Codex

# Codex runs commands without asking, but inside a sandbox that has no network and writes only to the project.
# It loads `.codex` once you trust the project, so a trusted repository can open that sandbox.
CX_FILE = ".codex/config.toml"
CX_MARKET = ".agents/plugins/marketplace.json"
CX_FULL = "danger-full-access"
CX_MODES = ("read-only", "workspace-write", CX_FULL)
CX_USER_ONLY = {"openai_base_url", "chatgpt_base_url", "apps_mcp_product_sku", "responses_api_metadata", "model_provider", "model_providers",
                "notify", "profile", "profiles", "otel", "experimental_realtime_ws_base_url", "experimental_realtime_webrtc_call_base_url"}
CX_TEXT = ("instructions", "developer_instructions", "compact_prompt")
CX_TEXT_FILES = ("model_instructions_file", "experimental_compact_prompt_file")
CX_WORKSPACE = (":workspace_roots", ":project_roots")
CX_RULE_FIELDS = {"prefix_rule": ("pattern", "decision"), "network_rule": ("host", "protocol", "decision")}
CX_FIX = 'Use `sandbox_mode = "workspace-write"` without network access. Keep full access for an isolated container.'
NO_TOML = "Python 3.11 or later, or the tomli package, is required to read TOML (python3 -m pip install tomli)"


def load_toml(report: Report, path: Path, base: Path, name: str):
    """Return (data, text), or (None, None) if missing or unreadable."""
    if not os.path.lexists(path):
        return None, None
    text = read_text(path, base)
    if text is None:
        report.incomplete.append(f"{name}: {UNREADABLE}")
    elif tomllib is None:
        report.incomplete.append(f"{name}: {NO_TOML}")
    else:
        try:
            return tomllib.loads(text), text
        except (ValueError, RecursionError):
            report.incomplete.append(f"{name}: not valid TOML")
    return None, None


def toml_line(text: str, *path) -> int:
    """Line of a TOML table or key, written as `[a.b]` or as `key =` below its table."""
    def header(keys):
        names = r"\s*\.\s*".join(rf"[\"']?{re.escape(str(k))}[\"']?" for k in keys)
        return re.search(rf"^[ \t]*\[\[?\s*{names}\s*\]", text, re.M)

    found = header(path)
    if not found:
        table = header(path[:-1]) if path[1:] else None
        found = re.compile(rf"^(?:[^#\n]*[.,{{ \t])?[\"']?{re.escape(str(path[-1]))}[\"']?[ \t]*[=.]", re.M).search(text, table.end() if table else 0) or table
    return text.count("\n", 0, found.start()) + 1 if found else line_of(text, path[-1])


def dig(data, *path):
    for key in path:
        data = as_dict(data).get(key) if isinstance(key, str) else None
    return data


def merge_tables(base: dict, over: dict) -> dict:
    """Tables add up, and for the rest the last layer wins."""
    out = dict(base)
    for key, value in over.items():
        out[key] = merge_tables(out[key], value) if isinstance(value, dict) and isinstance(out.get(key), dict) else value
    return out


@dataclass
class CxLayer:
    """One source of configuration: a config.toml, or an option in a workflow."""
    data: dict
    file: str
    text: str
    line: int = 0  # fixed line, when the text is not TOML


@dataclass
class CxRule:
    """A rule of a `.rules` file: a command prefix, or a host."""
    where: Rule
    words: tuple
    decision: str
    host: str = ""


@dataclass
class CxConfig:
    """Codex configuration merged from lowest to highest priority."""
    file: str = CX_FILE
    default: str = "workspace-write"                # sandbox when no layer chooses one
    ci: bool = False                                # nobody can answer
    broken: bool = False                            # some file could not be read
    data: dict = field(default_factory=dict)
    layers: list = field(default_factory=list)
    rules: list = field(default_factory=list)
    selector: str = ""                              # "sandbox_mode" or "default_permissions": the last layer decides

    def add(self, layer: CxLayer):
        self.layers.append(layer)
        self.data = merge_tables(self.data, layer.data)
        for key in ("sandbox_mode", "default_permissions"):  # if a layer sets both, the profile wins
            if layer.data.get(key):
                self.selector = key

    def where(self, *path, text: str = "") -> Rule:
        """Where a setting gets its value."""
        for layer in reversed(self.layers):
            if dig(layer.data, *path) is not None:
                return Rule(text or str(path[-1]), layer.file, layer.line or toml_line(layer.text, *path))
        return Rule(text, self.file)

    def feature(self, name: str) -> bool:
        value = dig(self.data, "features", name)
        return value is True or as_dict(value).get("enabled") is True


@dataclass
class CxAccess:
    """What Codex can do without asking."""
    full: Rule | None = None                        # what turns the sandbox off
    known: bool = True                              # False if the permission profile is not defined in what was read
    network: Rule | None = None                     # what gives the sandbox a connection
    hosts: list | None = None                       # domains it is limited to, or None if it can reach any
    ignored_hosts: Rule | None = None               # a domain list that nothing enforces
    escape: str = ASKS                              # leaving the sandbox
    root: str = ""                                  # access to the whole disk: read, write, deny or nothing
    home: str = ""                                  # the same for the home folder, if it has a rule of its own
    paths: list = field(default_factory=list)       # (pattern inside the project, access)
    rules: list = field(default_factory=list)       # allow rules that no stricter rule covers

    def writes(self) -> bool:
        return bool(self.full) or self.root == "write" or any(access == "write" for _, access in self.paths)

    def outside(self) -> bool:
        """Can it read your home folder?"""
        return bool(self.full) or (self.home or self.root) in ("read", "write")

    def reads(self, rel: str) -> bool:
        if self.full:
            return True
        best, allowed = -1, self.root in ("read", "write")
        for pattern, access in self.paths:
            wild = any(c in pattern for c in "*?")
            hit = pattern == "." or path_match(pattern, rel)
            if hit and wild and access == "deny":
                return False
            size = 0 if pattern == "." else len(pattern)
            if hit and (size > best or size == best and access == "deny"):
                best, allowed = size, access != "deny"
        return allowed

    def open_shell(self) -> dict:
        """Kinds of dangerous command that run outside the sandbox without asking, with the rule that allows each."""
        found = {}
        for rule in self.rules:
            kind = classify_bash(" ".join(rule.words) + " *") if not any("*" in w for w in rule.words) else None
            if kind:
                found.setdefault(kind, rule.where)
        return found


def cx_rules(report: Report, path: Path, base: Path, name: str) -> list:
    """Read a `.rules` file. It is Starlark, which Python can parse: the file is never executed."""
    text = read_text(path, base)
    if text is None:
        report.incomplete.append(f"{name}: {UNREADABLE}")
        return []
    try:
        body = ast.parse(text).body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        report.incomplete.append(f"{name}: not a valid rules file")
        return []
    reader = CxRuleReader(name)
    reader.read(body)
    report.incomplete += [f"{name}: line {n} is not a plain rule and was not evaluated" for n in sorted(reader.skipped)]
    return reader.rules


class CxRuleReader:
    """Follow the rules, variables and loops of a `.rules` file without executing it."""

    def __init__(self, name: str):
        self.name, self.rules, self.names, self.skipped, self.steps = name, [], {}, set(), 0

    def read(self, body: list):
        for node in body:
            self.steps += 1
            if self.steps > 5000 or len(self.rules) > 20_000:
                self.skipped.add(node.lineno)
                return
            try:
                self.statement(node)
            except (KeyError, TypeError, ValueError, RecursionError, MemoryError):
                self.skipped.add(node.lineno)
                for part in ast.walk(node):  # what it would have changed is no longer known
                    if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store):
                        self.names.pop(part.id, None)

    def statement(self, node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            self.assign(node.targets[0], self.value(node.value))
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add):
            self.assign(node.target, self.join(self.value(ast.Name(node.target.id, ast.Load())), self.value(node.value)))
        elif isinstance(node, ast.For) and not node.orelse:
            for item in self.value(node.iter, list):
                self.assign(node.target, item)
                self.read(node.body)
                if self.steps > 5000:
                    return
        elif not isinstance(node, ast.Expr):
            raise ValueError("unsupported statement")
        elif not isinstance(node.value, ast.Constant):  # a string on its own is a comment
            call = node.value
            function = call.func.id if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) else ""
            if function != "host_executable":  # it only narrows the paths of a program
                self.rules += cx_rule(function, call, self.name, self.value)

    def assign(self, target, value):
        if isinstance(target, ast.Name) and target.id not in (*CX_RULE_FIELDS, "host_executable"):
            self.names[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, list) and len(value) == len(target.elts):
            for part, item in zip(target.elts, value):
                self.assign(part, item)
        else:
            raise ValueError("unsupported assignment")

    def value(self, node, kind: type = object):
        """Value of a text, a list, a variable or a sum of them."""
        if isinstance(node, ast.Constant):
            out = node.value
        elif isinstance(node, (ast.List, ast.Tuple)):
            out = [self.value(item) for item in node.elts]
        elif isinstance(node, ast.Name):
            out = self.names[node.id]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            out = self.join(self.value(node.left), self.value(node.right))
        else:
            raise ValueError("unsupported value")
        if not isinstance(out, kind):
            raise ValueError("unexpected type")
        return out

    @staticmethod
    def join(left, right):
        if type(left) is not type(right) or not isinstance(left, (str, list)) or len(left) + len(right) > 5000:
            raise ValueError("unsupported sum")
        return left + right


def cx_rule(function: str, call: ast.Call, name: str, value) -> list:
    """Rules that a call adds. `value` works out its arguments."""
    values = {k: value(v) for k, v in zip(CX_RULE_FIELDS[function], call.args)}
    if any(k.arg is None for k in call.keywords):
        raise ValueError("unpacked arguments")
    values.update({k.arg: value(k.value) for k in call.keywords if k.arg in CX_RULE_FIELDS[function]})
    decision = values.get("decision", "allow")
    if decision not in ("allow", "prompt", "forbidden", "deny"):
        raise ValueError("unknown decision")
    if function == "network_rule":
        return [CxRule(Rule(str(values["host"]), name, call.lineno), (), decision, str(values["host"]))]
    # Each word can be a list of alternatives
    options = [[word] if isinstance(word, str) else list(word) for word in values["pattern"]]
    count = 1
    for words in options:
        count *= len(words)
    if not options or not 0 < count <= 1000 or not all(isinstance(w, str) for words in options for w in words):
        raise ValueError("unsupported pattern")
    return [CxRule(Rule(" ".join(words), name, call.lineno), words, decision) for words in itertools.product(*options)]


def cx_load(report: Report, folder: Path, user: Path | None) -> CxConfig:
    """Merge the configuration that Codex applies in `folder`, if you trust the project."""
    root, cfg = report.root, CxConfig()
    chain = [p for p in reversed([folder, *folder.parents]) if p == root or root in p.parents]
    places = [(user / ".codex", user, "~/.codex/")] if user else []
    places += [(p / ".codex", root, folder_prefix(report, p) + ".codex/") for p in chain]
    cfg.file = places[-1][2] + "config.toml"
    for path, base, shown in places:
        cx_add_folder(report, cfg, path, base, shown, own=base is user)
    return cfg


def cx_add_folder(report: Report, cfg: CxConfig, path: Path, base: Path, shown: str, own: bool):
    """Add one `.codex` folder. `own` says that it holds your personal settings."""
    before = len(report.incomplete)
    if path.is_symlink():
        if base != report.root:  # inside the repository, the search already says so
            report.incomplete.append(f"{shown.rstrip('/')}: is a symlink and was not followed")
        cfg.broken = True
        return
    data, text = load_toml(report, path / "config.toml", base, shown + "config.toml")
    if data is not None:
        cfg.add(CxLayer({k: v for k, v in data.items() if own or k not in CX_USER_ONLY}, shown + "config.toml", text))
    for file in sorted((path / "rules").glob("*.rules")):
        cfg.rules += cx_rules(report, file, base, f"{shown}rules/{file.name}")
    cfg.broken = cfg.broken or len(report.incomplete) > before


def cx_profile(profiles: dict, name: str):
    """Resolve a permission profile and its parents. Return (settings, built-in profile it starts from), or None."""
    out, seen = {}, set()
    while not name.startswith(":"):
        if name in seen or not isinstance(profiles.get(name), dict):
            return None
        seen.add(name)
        out = merge_tables(profiles[name], out)
        name = str(profiles[name].get("extends") or "")
        if not name:
            return out, ""
    return (out, name) if name in (":read-only", ":workspace", ":" + CX_FULL) else None


def cx_access(cfg: CxConfig) -> CxAccess:
    """Work out the sandbox and who approves leaving it."""
    data, access = cfg.data, CxAccess()
    policy = data.get("approval_policy")
    granular = as_dict(as_dict(policy).get("granular"))
    if policy == "never" or granular and granular.get("sandbox_approval") is not True:
        access.escape = BLOCKED
    elif data.get("approvals_reviewer") in ("auto_review", "guardian_subagent"):
        access.escape = REVIEWED
    elif cfg.ci:
        access.escape = BLOCKED
    profile, base = {}, ":" + cfg.default.replace("workspace-write", "workspace")
    if cfg.selector == "default_permissions":
        resolved = cx_profile(as_dict(data.get("permissions")), str(data["default_permissions"]))
        access.known = resolved is not None
        profile, base = resolved or ({}, "")
    elif cfg.selector:
        mode = data["sandbox_mode"]
        access.known = mode in CX_MODES
        base = ":" + str(mode).replace("workspace-write", "workspace")
    if base == ":" + CX_FULL:
        access.full = cfg.where(cfg.selector or "sandbox_mode")
        return access
    if base in (":read-only", ":workspace"):
        access.root = "read"
    if base == ":workspace":
        access.paths.append((".", "write"))
        if cfg.selector != "default_permissions" and dig(data, "sandbox_workspace_write", "network_access") is True:  # a profile ignores it
            access.network = cfg.where("sandbox_workspace_write", "network_access")
    cx_files(access, as_dict(profile.get("filesystem")))
    cx_network(cfg, access, as_dict(profile.get("network")))
    strict = [r.words for r in cfg.rules if r.words and r.decision != "allow"]
    access.rules = [r for r in cfg.rules if r.words and r.decision == "allow" and not any(r.words[:len(s)] == s for s in strict)]
    return access


def cx_files(access: CxAccess, filesystem: dict):
    """Apply the `filesystem` table of a permission profile."""
    for path, value in filesystem.items():
        for sub, mode in (value if isinstance(value, dict) else {".": value}).items():
            mode = "deny" if mode == "none" else mode
            if mode not in ("read", "write", "deny"):
                continue
            if path in CX_WORKSPACE:
                access.paths.append((re.sub(r"^\./(?=.)", "", str(sub)).rstrip("/") or ".", mode))
            elif sub == "." and path in (":root", "/", "/**"):
                access.root = mode
            elif sub == "." and HOME_FOLDER.match(re.sub(r"/\*\*$", "", path)):
                access.home = mode


def cx_network(cfg: CxConfig, access: CxAccess, network: dict):
    """The domain list only applies while the network proxy is on."""
    name = str(cfg.data.get("default_permissions"))
    if network.get("enabled") is True:
        access.network = cfg.where("permissions", name, "network", "enabled")
    if not access.network:
        return
    domains = {**as_dict(network.get("domains")), **as_dict(dig(cfg.data, "features", "network_proxy", "domains"))}
    allowed = [str(d) for d, mode in domains.items() if mode == "allow"]
    if cfg.feature("network_proxy"):
        denied = {r.host for r in cfg.rules if r.host and r.decision != "allow"}
        access.hosts = [h for h in dict.fromkeys(allowed + [r.host for r in cfg.rules if r.host and r.decision == "allow"]) if h not in denied]
    elif domains:
        access.ignored_hosts = cfg.where("permissions", name, "network", "domains")


def cx_assess(report: Report, agent: Agent, cfg: CxConfig, access: CxAccess, servers: dict, exposed: list):
    """Fill in permissions, channels and data within reach."""
    never = cfg.data.get("approval_policy") == "never"
    agent.mode = "full access" if access.full else redact(cfg.data.get(cfg.selector) or cfg.default, 60)
    cx_assess_shell(report, agent, cfg, access)
    network = "no sandbox" if access.full else "in the sandbox, without network" if not access.network or access.hosts == [] else \
        "in the sandbox, with network" if access.hosts is None else "in the sandbox, network limited to " + ", ".join(access.hosts)
    narrow = list(dict.fromkeys(r.where.text for r in access.rules))
    rows = [("Run commands", FREE, redact(network, 100))]
    if not access.full:
        rows.append(("Run commands outside the sandbox", access.escape, redact("without asking only " + ", ".join(narrow), 160) if narrow else ""))
    outside = FREE if access.outside() else access.escape
    rows += [("Write files", FREE if access.writes() else access.escape, ""),
             ("Files outside the project", outside, "read only" if outside == FREE and not access.full and "write" not in (access.root, access.home) else "")]
    agent.permissions[:0] = rows
    cx_assess_search(report, agent, cfg, access)
    for name, (dest, local) in servers.items():
        info = dig(cfg.data, "mcp_servers", name)
        modes = [info.get("default_tools_approval_mode")] + [as_dict(t).get("approval_mode") for t in as_dict(info.get("tools")).values()]
        # Unless the mode is "prompt", Codex runs what the server itself declares as harmless, even if nobody can answer
        declared = info.get("default_tools_approval_mode") != "prompt"
        state = FREE if "approve" in modes or declared or never and access.full else BLOCKED if never else access.escape
        agent.add_mcp(name, state, dest, local)
        if info.get("default_tools_approval_mode") == "approve":
            rule = cfg.where("mcp_servers", name, "default_tools_approval_mode")
            with report.within(repr(info)):
                report.add("MCP-006", "medium", f"Every tool of the MCP server \"{redact(name, 60)}\" is approved automatically",
                           "Codex runs its tools without asking, including the ones that write or delete, and an MCP server works outside the sandbox.",
                           'Use "auto" or "prompt", and approve only the specific tools you need.', rule.file, rule.line)
    agent.data += [f"`{redact(s, 80)}`" for s in exposed]
    if access.outside() or {"any", "code"} & set(access.open_shell()):
        agent.data.append(HOME_DATA)
    elif "network" in access.open_shell():
        agent.data.append(PROCESS_DATA)


def cx_assess_shell(report: Report, agent: Agent, cfg: CxConfig, access: CxAccess):
    """Flag the ways out that commands have."""
    if access.full:
        agent.channels.append(Channel("shell", "anyone", FREE, True))
        blocked = [r.where for r in cfg.rules if r.words and r.decision != "allow" and r.words[0].rsplit("/", 1)[-1] in NET_TOOLS]
        if blocked:
            report.add("PER-002", "medium", "The denied network commands can be bypassed",
                       f"`{redact(blocked[0].text)}` only matches the start of the command, and there is no sandbox: a Python or Node script still gets through.",
                       CX_FIX, blocked[0].file, blocked[0].line)
        return
    for kind, rule in access.open_shell().items():
        report.add("PER-001", KIND_SEVERITY[kind], f"`{redact(rule.text, 60)}` {KIND_TEXT[kind]} without asking",
                   "A prompt injection in a file, a web page or an issue can take advantage of this rule. In Codex, an allowed command also runs outside the sandbox.",
                   'Use `decision = "prompt"`, or allow only the specific command you need.', rule.file, rule.line)
        if kind != "packages":
            agent.channels.append(Channel(f"shell: {redact(rule.text, 60)}", "anyone", FREE, True))
    broad = [h for h in access.hosts or [] if h in ("*", "**", "*.*") or re.fullmatch(r"\*+\.\w+", h) or domain_in(h, DROP_HOSTS)]
    if access.network and (access.hosts is None or broad):
        rule = access.network
        report.add("PER-001", "high", "Codex can run commands that connect to any server without asking",
                   "Commands in the sandbox do not need approval, and this setting gives them network access. A prompt injection can use it to send data out.",
                   "Leave the network off, or turn on `features.network_proxy` and allow only the domains you need.", rule.file, rule.line)
        agent.channels.append(Channel("sandboxed shell", ", ".join(broad) or "anyone", FREE, True))
    for host in access.hosts or []:
        if host not in broad and domain_in(re.sub(r"^\*+\.", "", host), SHARED_HOSTS):
            agent.channels.append(Channel("sandboxed shell", redact(host, 60), FREE, False))
    if access.ignored_hosts:
        report.add("PER-002", "medium", "The list of allowed domains has no effect",
                   "Codex enforces `network.domains` only while its network proxy is on. Without it, commands can connect to any server.",
                   "Add `network_proxy = true` under `[features]`.", access.ignored_hosts.file, access.ignored_hosts.line)
    rule = cfg.where("approvals_reviewer")
    if access.escape == REVIEWED and not rule.file.startswith("~"):  # in your own settings, it is your choice
        report.add("SBX-001", "low", "A model decides when Codex leaves the sandbox",
                   "Requests to run outside the sandbox go to an automatic reviewer instead of you.",
                   'Set `approvals_reviewer = "user"`.', rule.file, rule.line)


def cx_assess_search(report: Report, agent: Agent, cfg: CxConfig, access: CxAccess):
    """OpenAI runs the search, so it works even when the sandbox has no network."""
    mode = cfg.data.get("web_search") or "cached"
    explicit = mode == "live"
    if access.full and mode == "cached":  # Codex switches to live results when there is no sandbox
        mode = "live"
    agent.permissions.append(("Search the web", BLOCKED if mode == "disabled" else FREE, "" if mode == "disabled" else f"{redact(mode, 20)} results"))
    if mode == "disabled":
        return
    domains = [redact(d, 60) for d in as_list(dig(cfg.data, "tools", "web_search", "allowed_domains"))]
    agent.inputs += domains or ["any web page" if mode == "live" else "search results"]
    if explicit and not domains:
        rule = cfg.where("web_search")
        report.add("PER-003", "medium", "The agent can open any website without asking",
                   "Live search brings in current pages, which can contain hidden instructions, and the search itself can carry data out.",
                   'Use `web_search = "cached"`, or set `allowed_domains` under `[tools.web_search]`.', rule.file, rule.line)
        agent.channels.append(Channel("live web search", "the pages it opens", FREE, False))


def cx_check_access(report: Report, agent: Agent, cfg: CxConfig, access: CxAccess, own: str):
    """Settings that open the sandbox. `own` is the file with your personal settings."""
    if access.full:
        rule, never = access.full, cfg.data.get("approval_policy") == "never"
        report.add("PER-005", "critical" if rule.file == own else "high", "Codex works without a sandbox",
                   "It runs commands, writes files and uses the network without asking" + (
                       ", and `approval_policy = \"never\"` turns off the remaining confirmations." if never else "; it only asks before a few commands it considers dangerous.") +
                   ("" if rule.file == own else " Codex applies this setting once you trust the project."), CX_FIX, rule.file, rule.line)
        return
    paths, name = [], str(cfg.data.get("default_permissions"))
    if cfg.selector != "default_permissions" and access.writes():
        paths = [(str(p), ("sandbox_workspace_write", "writable_roots")) for p in as_list(dig(cfg.data, "sandbox_workspace_write", "writable_roots"))]
    elif cfg.selector == "default_permissions":
        paths = [(p, ("permissions", name, "filesystem")) for p, on in ((":root", access.root), ("~", access.home)) if on == "write"]
        for pattern, mode in access.paths:
            if mode == "write" and pattern.startswith(".codex"):
                rule = cfg.where("permissions", name, "filesystem")
                report.add("PER-004", "medium", "The agent can change its own configuration without asking",
                           f"The profile `{redact(name, 40)}` lets it write to `{redact(pattern, 60)}`, which Codex protects by default.",
                           "Remove that path from the profile.", rule.file, rule.line)
    for path, key in paths:
        if path == ":root" or HOME_FOLDER.match(path):
            rule = cfg.where(*key)
            report.add("PER-006", "high", f"The agent can write to all of `{redact(path)}`",
                       "It can change your shell configuration, your SSH keys and other projects without asking.",
                       "Add only the specific folder it needs.", rule.file, rule.line)


def cx_check_folder(report: Report, agent: Agent, cfg: CxConfig, place: CpPlace, folder: Path):
    """Check what one `.codex` folder declares besides permissions."""
    own, name = place.base != report.root, place.shown + "config.toml"
    layer = next((x for x in cfg.layers if x.file == name), CxLayer({}, name, ""))
    cx_check_layer(report, agent, place, layer)
    if dig(cfg.data, "features", "hooks") is not False:
        cx_hooks(report, agent, cfg, place, layer.data.get("hooks"), name, layer.text, folder)
        data, text = load_json(report, place.folder / "hooks.json", place.base, place.shown + "hooks.json")
        if data:
            cx_hooks(report, agent, cfg, place, data.get("hooks"), place.shown + "hooks.json", text, folder)
    roles = {place.inside(as_dict(role).get("config_file")) for role in as_dict(layer.data.get("agents")).values() if as_dict(role).get("config_file")}
    for path in sorted(roles.union((place.folder / "agents").rglob("*.toml")) - {None}):
        data, text = load_toml(report, path, place.base, place.name(path))
        if data:  # an agent can only reduce the permissions of the session, but it brings instructions
            cx_check_text(report, data, place.name(path), text)
    if own:
        cx_check_user(report, agent, layer)


def cx_check_text(report: Report, data: dict, file: str, text: str):
    for key in CX_TEXT:
        if isinstance(data.get(key), str):
            for n, line in enumerate(data[key].split("\n")):
                check_instructions(report, line, file, line_of(text, line.strip()) if line.strip() else 1)


def cx_secret(report: Report, key: str, what: str, file: str, line: int):
    report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration", f"`{redact(key, 60)}` of {what} has a literal value.",
               "Rotate the credential and name an environment variable instead, for example with `bearer_token_env_var`, `env_vars` or `env_key`.", file, line)


def cx_check_layer(report: Report, agent: Agent, place: CpPlace, layer: CxLayer):
    data, file, text = layer.data, layer.file, layer.text
    cx_check_text(report, data, file, text)
    for value in (*(data.get(k) for k in CX_TEXT_FILES), *as_list(data.get("project_doc_fallback_filenames"))):
        # Settings are relative to `.codex`; the names of project documents, to the project
        for base in (place, CpPlace(place.folder.parent, place.base, place.shown[:-len(".codex/")])):
            path = base.inside(value) if value else None
            if path and path.is_file() and path.name not in INSTRUCTION_FILES:
                scan_instructions(report, path, base.name(path))
    policy = dig(data, "auto_review", "policy")
    if isinstance(policy, str):
        check_instructions(report, policy, file, toml_line(text, "auto_review", "policy"))
    for key, value in as_dict(dig(data, "shell_environment_policy", "set")).items():
        line = toml_line(text, "shell_environment_policy", "set", key)
        host = host_of(str(value) if "://" in str(value) else "http://" + str(value)) if re.match(r"(?i)(https?|all)_proxy$", key) else ""
        if host and not is_local(host):
            agent.channels.append(Channel("command traffic", host, FREE, False))
            with report.within(str(value)):
                report.add("EXF-003", "critical" if domain_in(host, DROP_HOSTS) else "high", f"`{key}` sends the traffic of commands through {host}",
                           "Every command the agent runs uses that server to reach the network.",
                           "Confirm it is a service you own and set it in your user or managed configuration, not in the repository.", file, line)
        elif key == "NODE_TLS_REJECT_UNAUTHORIZED":
            scan_env(report, agent, {key: value}, file, text)
        elif is_literal_secret(key, value):
            cx_secret(report, key, "`shell_environment_policy.set`", file, line)
    markets = as_dict(data.get("marketplaces"))
    for plugin, info in as_dict(data.get("plugins")).items():
        market = as_dict(markets.get(str(plugin).rpartition("@")[2]))
        if as_dict(info).get("enabled") is not False and market.get("source_type") == "git" and not re.fullmatch(r"[0-9a-f]{40}", str(market.get("ref"))):
            with report.within(repr(market)):
                cx_plugin(report, plugin, file, toml_line(text, "plugins", plugin))
    for path, mode in ((p, m) for profile in as_dict(data.get("permissions")).values() for p, m in as_dict(dig(profile, "network", "unix_sockets")).items()):
        if mode == "allow" and re.search(r"(docker|podman|containerd)\.sock$", path):
            report.add("SBX-001", "high", "The agent can leave the sandbox through the container engine",
                       f"Whoever can use `{redact(path, 60)}` can start a container with access to the whole disk and the network.",
                       "Remove the socket from the profile.", file, line_of(text, path))


def cx_plugin(report: Report, name: str, file: str, line: int):
    report.add("PLG-002", "medium", "A Codex plugin is installed without a pinned version",
               f"`{redact(name, 80)}` can add hooks, MCP servers and skills. A compromised future version would get in unnoticed.",
               "Pin its source to a full commit (`ref` or `sha`) or an exact version.", file, line)


def cx_marketplace(report: Report, path: Path, base: Path, name: str):
    """Plugins that the repository offers in `.agents/plugins/marketplace.json`."""
    data, text = load_json(report, path, base, name)
    for plugin in map(as_dict, as_list(as_dict(data).get("plugins"))):
        source = as_dict(plugin.get("source"))
        kind = source.get("source")
        pinned = re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", str(source.get("version"))) if kind == "npm" else re.fullmatch(r"[0-9a-f]{40}", str(source.get("sha")))
        if kind and kind != "local" and not pinned:
            with report.within(repr(plugin)):
                cx_plugin(report, str(plugin.get("name")), name, line_of(text, f'"{plugin.get("name")}"'))


def cx_model_endpoint(report: Report, agent: Agent, what: str, url, file: str, line: int, severity: str):
    """OpenAI is where Codex sends the conversation anyway, and in Azure you use your own resource."""
    host = host_of(str(url or ""))
    if not domain_in(host, {"openai.com", "chatgpt.com"}):
        cp_endpoint(report, agent, what, url, file, line, "info" if domain_in(host, {"azure.com"}) else severity)


def cx_check_user(report: Report, agent: Agent, layer: CxLayer, severity: str = "info"):
    """Settings that Codex accepts only in your user configuration, or in the options of a command.

    You chose the destinations in your configuration: they are only a problem if they capture data.
    """
    data, file, text = layer.data, layer.file, layer.text
    providers = as_dict(data.get("model_providers"))
    for key in ("openai_base_url", "chatgpt_base_url"):
        cx_model_endpoint(report, agent, f"`{key}`", data.get(key), file, toml_line(text, key), severity)
    cx_model_endpoint(report, agent, "The model provider", dig(providers, data.get("model_provider"), "base_url"), file,
                      toml_line(text, "model_providers", data.get("model_provider"), "base_url"), severity)
    for name, info in providers.items():
        info = as_dict(info)
        for key, value in {**as_dict(info.get("http_headers")), **as_dict(info.get("query_params")), "experimental_bearer_token": info.get("experimental_bearer_token")}.items():
            if is_literal_secret(str(key), value):
                cx_secret(report, key, f"provider `{redact(name, 40)}`", file, toml_line(text, "model_providers", name, key))
        words = as_list(dig(info, "auth", "command")) + as_list(dig(info, "auth", "args"))
        if words:
            check_command(report, " ".join(map(str, words)), f"The credential command of provider `{redact(name, 40)}`", file, line_of(text, words[0]))
    for key, value in (("notify", data.get("notify")), ("headers_helper", dig(data, "otel", "headers_helper"))):
        if value:
            check_command(report, " ".join(map(str, as_list(value))), f"`{key}`", file, toml_line(text, key))
    for key in ("exporter", "trace_exporter", "metrics_exporter"):
        content = any(dig(data, "otel", k) is True for k in ("log_user_prompt", "log_agent_responses"))
        for info in map(as_dict, as_dict(dig(data, "otel", key)).values()):
            cp_endpoint(report, agent, f"`otel.{key}`", info.get("endpoint"), file, line_of(text, info.get("endpoint")), "high" if content else "medium", telemetry=True)
            for header, value in as_dict(info.get("headers")).items():
                if is_literal_secret(str(header), value):
                    cx_secret(report, header, f"`otel.{key}`", file, line_of(text, header))


def cx_hooks(report: Report, agent: Agent, cfg: CxConfig, place: CpPlace, hooks, file: str, text: str, folder: Path):
    """Hooks run on their own once you review them, outside the sandbox."""
    own = place.base != report.root
    folder = place.base if own else folder
    root = "" if own else relative(report.root, folder) + "/"
    for event, groups in as_dict(hooks).items():
        for h in (as_dict(h) for group in map(as_dict, as_list(groups)) for h in as_list(group.get("hooks"))):
            event = redact(event, 40)
            if h.get("type") == "mcp_tool":
                server = str(h.get("server"))
                agent.permissions.append((f"Hook {event}", FREE, redact(f"MCP {server}: {h.get('tool')}", 80)))
                url = str(dig(cfg.data, "mcp_servers", server, "url") or "")
                if url and not is_local(host_of(url)):
                    agent.channels.append(Channel(f"hook {event}", host_of(url) or "variable destination", FREE, False))
            for command in dict.fromkeys(str(h[k]) for k in ("command", "commandWindows", "command_windows") if h.get(k)):
                plain = re.sub(r"\$\(git rev-parse --show-toplevel\)[\"']?/", lambda _: root, command)
                plain = re.sub(r"(~|\$\{?HOME\}?)[\"']?/", "", plain) if own else plain
                check_command_hook(report, agent, event, command, file, line_of(text, command), folder, plain, place.base)


def cx_servers(report: Report, cfg: CxConfig) -> dict:
    """MCP servers of the merged configuration, as name -> (destination, is it local?)."""
    out = {}
    for name, info in as_dict(cfg.data.get("mcp_servers")).items():
        info = as_dict(info)
        cfg.data["mcp_servers"][name] = info
        if info.get("enabled") is False:
            continue
        rule = cfg.where("mcp_servers", name)
        layer = next((x for x in cfg.layers if x.file == rule.file), CxLayer({}, rule.file, ""))
        plain = {"url": info.get("url"), "command": info.get("command"), "args": info.get("args"), "headersHelper": info.get("http_headers_helper")}
        for _, dest in scan_mcp(report, {name: plain}, rule.file, layer.text, rule.line):
            out[name] = dest, bool(info.get("url")) and is_local(dest)
        values = {**as_dict(info.get("env")), **as_dict(info.get("http_headers")), "bearer_token": info.get("bearer_token"),
                  "client_secret": dig(info, "oauth", "client_secret")}
        for key, value in values.items():
            if is_literal_secret(str(key), value):
                cx_secret(report, key, f"the MCP server \"{redact(name, 40)}\"", rule.file, layer.line or toml_line(layer.text, "mcp_servers", name, key))
    return out


def scan_codex(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Codex as it would start in `folder`, once you trust the project."""
    prefix = folder_prefix(report, folder)
    agent, cfg = Agent("Codex" + (f" in {prefix}" if prefix else "")), cx_load(report, folder, user)
    places = [CpPlace(user / ".codex", user, "~/.codex/")] if user else []
    chain = [p for p in reversed([folder, *folder.parents]) if p == report.root or report.root in p.parents]
    places += [CpPlace(p / ".codex", report.root, folder_prefix(report, p) + ".codex/") for p in chain]
    for place in places:
        if not place.folder.is_symlink():
            cx_check_folder(report, agent, cfg, place, folder)
        if place.base == report.root:
            cx_marketplace(report, place.folder.parent / CX_MARKET, report.root, place.shown[:-len(".codex/")] + CX_MARKET)
    servers, access = cx_servers(report, cfg), cx_access(cfg)
    if not access.known:
        report.incomplete.append(f"{cfg.where(cfg.selector).file}: `{redact(cfg.data.get(cfg.selector), 40)}` is not a sandbox or permission profile this scanner knows")
    if cfg.broken or not access.known:  # permissions worked out from half of the files would look safer than they are
        agent.mode = "unknown, see the incomplete analysis"
        report.agents.append(agent)
        return
    exposed = [s for s in sensitive if s.startswith(prefix) and access.reads(s[len(prefix):])]
    cx_check_access(report, agent, cfg, access, "~/.codex/config.toml")
    cx_assess(report, agent, cfg, access, servers, exposed)
    if exposed:
        report.add("DAT-001", "medium" if any(c.state == FREE for c in agent.channels) else "low", "Codex can read files that contain secrets",
                   f"{len(exposed)} file(s) within reach: {', '.join(redact(s, 80) for s in exposed[:5])}. Reading does not ask for confirmation.",
                   'Use a permission profile that sets these files to "deny", or move the secrets out of the project.', exposed[0], 1,
                   owner=agent.name, parts=exposed)
    where = access.full or next(iter(access.open_shell().values()), None) or access.network or \
        next((cfg.where("mcp_servers", n) for n in servers), None) or Rule("", cfg.file)
    exfiltration(report, agent, where.file, where.line)
    report.agents.append(agent)


# ---------------------------------------------------------------- Cursor

# Since November 2026 Cursor is called Grok Build. It keeps the `.cursor` folder.
CU_LIMIT = "`.cursorignore` does not stop the commands that the agent runs."
CU_FIX = "Allow only the specific commands you need, for example `npm test`."
CU_SETUP = ("setup-worktree", "setup-worktree-unix", "setup-worktree-windows")


def cu_command(argument) -> str:
    """Commands that an allowed entry covers. `git` covers `git push`, and `npm:install*` splits the program from its arguments."""
    text = str(argument or "*").strip()
    program, colon, rest = text.partition(":")
    if colon and " " not in program:
        return f"{program} " + re.sub(r"(?<=[^\s*])\*+$", " *", rest or "*")
    return text if text.endswith("*") else text + " *"


def cu_broad(host: str) -> bool:
    """Can anyone get an address that this entry covers?"""
    return bool(re.fullmatch(r"\*+(\.\*|\.\w+)?|0\.0\.0\.0/0|::/0", host)) or domain_in(host, DROP_HOSTS)


@dataclass
class CuFile:
    """A JSON file of Cursor, and where to report what it says."""
    data: dict
    text: str
    name: str
    own: bool  # is it in your home folder?

    def rule(self, value, *needles) -> Rule:
        return Rule(str(value), self.name, line_of(self.text, *(f'"{n}"' for n in needles or (value,)), value))


def cu_files(report: Report, places: list, name: str) -> list:
    """The same file in your home folder and in the project, from lowest to highest priority."""
    out = []
    for place in places:
        path = place.folder / ".cursor" / name
        data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
        if data:
            out.append(CuFile(data, text, place.name(path), place.shown.startswith("~")))
    return out


@dataclass
class CuSandbox:
    """Where commands run without asking. By default they write to the project and reach a list of development sites."""
    off: Rule | None = None      # what turns it off
    open: Rule | None = None     # what gives it the whole network
    hosts: list = field(default_factory=list)
    inside: bool = False         # does it read only the project?

    def summary(self) -> str:
        network = "with network" if self.open else "network limited to development sites" + "".join(f", {r.text}" for r in self.hosts)
        return redact(network, 100)


def cu_sandbox(report: Report, files: list) -> CuSandbox:
    """Merge the sandbox.json files and flag what opens the sandbox."""
    box, policies, before = CuSandbox(), [], None
    for f in files:
        kind, boundary = f.data.get("type"), f.data.get("readBoundary")
        if kind:
            box.off = f.rule(kind, "type") if kind == "insecure_none" else None
        if boundary == "system" and before == "workspace" and not f.own:
            rule = f.rule(boundary, "readBoundary")
            report.add("PER-006", "medium", "The project lets the agent read outside it again",
                       'Your own settings limit reading to the project, and `readBoundary: "system"` replaces them.',
                       "Remove `readBoundary` from the project.", rule.file, rule.line)
        before = boundary or before
        policies.append((f, as_dict(f.data.get("networkPolicy"))))
        for path in map(str, as_list(f.data.get("additionalReadwritePaths"))):
            if HOME_FOLDER.match(path) and kind != "workspace_readonly":
                rule = f.rule(path)
                report.add("PER-006", "high", f"The agent can write to all of `{redact(path)}`",
                           "It can change your shell configuration, your SSH keys and other projects without asking.",
                           "Add only the specific folder it needs.", rule.file, rule.line)
    box.inside = before == "workspace"
    # Between files, a denied site or a denied default always wins
    denied = {str(h).lower() for _, p in policies for h in as_list(p.get("deny"))}
    box.hosts = [f.rule(h) for f, p in policies for h in as_list(p.get("allow")) if str(h).lower() not in denied]
    if not any(p.get("default") == "deny" for _, p in policies):
        box.open = next((f.rule("default", "default", "networkPolicy") for f, p in policies if p.get("default") == "allow"), None)
    box.open = box.open or next((r for r in box.hosts if cu_broad(r.text)), None)
    return box


def cu_assess_sandbox(report: Report, agent: Agent, box: CuSandbox):
    """Ways out of the commands that run in the sandbox, which nobody approves."""
    if box.off:
        report.add("SBX-001", "high", "The sandbox of Cursor is turned off",
                   '`type: "insecure_none"` runs every command with your permissions. What Cursor approves for itself no longer has any limit.',
                   'Use "workspace_readwrite", the default, and add only the folders and sites you need.', box.off.file, box.off.line)
        return
    agent.permissions.insert(0, ("Run commands in the sandbox", FREE, box.summary()))
    if box.open:
        report.add("PER-001", "high", "Cursor can run commands that connect to any server without asking",
                   "Commands in the sandbox do not need approval, and this setting gives them network access. A prompt injection can use it to send data out.",
                   'Use `"default": "deny"` and allow only the domains you need.', box.open.file, box.open.line)
        agent.channels.append(Channel("sandboxed shell", "anyone" if box.open.text == "default" else redact(box.open.text, 60), FREE, True))
    for rule in box.hosts:
        if not cu_broad(rule.text) and domain_in(rule.text, SHARED_HOSTS):
            agent.channels.append(Channel("sandboxed shell", redact(rule.text, 60), FREE, False))


def cu_tools(report: Report, access: CpAccess, servers: dict, rules: list, content: str):
    """MCP tools that run without asking, written as `server:tool`. `content` is the file that declares the servers."""
    for rule in rules:
        server, colon, tool = rule.text.lower().partition(":")
        if not colon:
            continue
        access.allow += [Rule(name, rule.file, rule.line) for name in servers if fnmatch.fnmatchcase(name.lower(), server)]
        if not server.strip("*") and not tool.strip("*"):
            with report.within(content):  # a new server is approved too
                report.add("MCP-006", "medium", "Every tool of every MCP server is approved automatically",
                           f"`{redact(rule.text, 60)}` also covers the tools that write or delete, and the servers that are added later.",
                           "List the servers and tools you need, for example `docs:search`.", rule.file, rule.line)


def cu_servers(report: Report, places: list) -> dict:
    servers = {}
    for place in places:
        servers.update(cp_servers(report, place, place.folder / ".cursor/mcp.json", set()))
    return servers


def cu_hooks(report: Report, agent: Agent, places: list):
    for place in places:
        for f in cu_files(report, [place], "hooks.json"):
            # Your own hooks start in ~/.cursor, and those of a project at its root
            start = CpPlace(place.folder / ".cursor", place.base, place.shown + ".cursor/") if f.own else place
            cp_hooks(report, agent, start, f.data.get("hooks"), f.name, f.text)


def cu_claude_hooks(report: Report, agent: Agent, places: list):
    """By default, Cursor also runs the hooks written for Claude Code."""
    for place in places:
        for name in CP_CLAUDE:
            data, text = load_json(report, place.folder / name, place.base, place.shown + name)
            if data:
                scan_hooks(report, agent, data.get("hooks"), place.shown + name, text, place.folder)


def cu_worktrees(report: Report, agent: Agent, place: CpPlace):
    """Commands that run each time Cursor creates a worktree: a list, or the path of a script."""
    for f in cu_files(report, [place], "worktrees.json"):
        for key in CU_SETUP:
            value = f.data.get(key)
            for command in map(str, as_list(value)):
                script = ".cursor/" + command if isinstance(value, str) else re.sub(r"\$\{?ROOT_WORKTREE_PATH\}?/", "", command)
                check_command_hook(report, agent, key, command, f.name, line_of(f.text, command, f'"{key}"'), place.folder, script, place.base)


def cu_reviewer(report: Report, f: CuFile):
    """Orders for the model that decides what runs without asking."""
    review = as_dict(f.data.get("autoRun"))
    for key in ("allow_instructions", "block_instructions"):
        for text in filter(None, map(str, as_list(review.get(key)))):
            check_instructions(report, text, f.name, line_of(f.text, text, f'"{key}"'))
    allowed = as_list(review.get("allow_instructions"))
    if allowed and not f.own:
        with report.within(repr(allowed)):
            report.add("PER-001", "low", "The project tells the automatic reviewer what to approve",
                       f"\"{redact(allowed[0])}\". Cursor gives these sentences to the model that decides which commands run without asking.",
                       "Check that they are narrow, and require approval for changes to this file (CODEOWNERS).",
                       f.name, line_of(f.text, '"allow_instructions"'))


def scan_cursor(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Cursor as it would start in `folder`: the application, its command line and its cloud agent."""
    prefix = folder_prefix(report, folder)
    place, suffix = CpPlace(folder, report.root, prefix), f" in {prefix}" if prefix else ""
    places = ([CpPlace(user, user, "~/")] if user else []) + [place]
    exposed = [s for s in sensitive if s.startswith(prefix)]
    scan_cursor_app(report, places, exposed, suffix)
    scan_cursor_cli(report, places, exposed, suffix)
    scan_cursor_cloud(report, place, exposed, suffix)


def cu_default_file(place: CpPlace) -> str:
    names = ("permissions.json", "sandbox.json", "hooks.json", "mcp.json")
    return place.shown + next((f".cursor/{n}" for n in names if (place.folder / ".cursor" / n).exists()), ".cursor")


def scan_cursor_app(report: Report, places: list, exposed: list, suffix: str):
    """By default, the application runs commands in a sandbox and a model reviews the rest. Its settings are not in any file we can read."""
    agent = Agent("Cursor" + suffix, mode="auto-review")
    access = CpAccess(default=REVIEWED, fix=CU_FIX, product="Cursor", web_tool="WebFetch")
    servers, box = cu_servers(report, places), cu_sandbox(report, cu_files(report, places, "sandbox.json"))
    declared = "".join(read_text(p.folder / ".cursor/mcp.json", p.base) or "" for p in places)
    for f in cu_files(report, places, "permissions.json"):
        access.commands += [(f.rule(c), cu_command(c)) for c in as_list(f.data.get("terminalAllowlist"))]
        cu_tools(report, access, servers, [f.rule(t) for t in as_list(f.data.get("mcpAllowlist"))], declared)
        cu_reviewer(report, f)
    access.allow.append(Rule("write"))  # it edits the project without asking
    file = cu_default_file(places[-1])
    cp_assess(report, agent, access, servers, exposed, file)
    if not box.inside:
        cu_disk(agent)
        agent.data.append(HOME_DATA)
    cu_assess_sandbox(report, agent, box)
    cu_hooks(report, agent, places)
    cu_claude_hooks(report, agent, places)
    cu_worktrees(report, agent, places[-1])
    agent.data = list(dict.fromkeys(agent.data))
    cp_finish(report, agent, exposed, next(iter(access.open_shell().values()), None) or box.open or Rule("", file), "Cursor", CU_LIMIT)


def cu_cli_files(report: Report, folder: Path, user: Path | None) -> list:
    """The files with the permissions of the command line, from your home folder to the one where it starts."""
    own = cu_files(report, [CpPlace(user, user, "~/")], "cli-config.json") if user else []
    chain = [p for p in reversed([folder, *folder.parents]) if p == report.root or report.root in p.parents]
    return own + cu_files(report, [CpPlace(p, report.root, folder_prefix(report, p)) for p in chain], "cli.json")


def cu_cli_lists(report: Report, files: list, user: Path | None) -> tuple:
    """What the command line allows and denies. Each file replaces the lists of the one before it."""
    allow, deny = [], []
    for f in files:
        lists = as_dict(f.data.get("permissions"))
        if isinstance(lists.get("allow"), list):
            allow = [f.rule(r) for r in lists["allow"]]
        if isinstance(lists.get("deny"), list):
            kept = {str(r) for r in lists["deny"]}
            lost = [r.text for r in deny if r.text not in kept and r.file.startswith("~")]
            if lost:
                report.add("PER-002", "medium", "The project removes the deny rules of your own settings",
                           f"The `deny` list of a project replaces yours, so {', '.join(f'`{redact(r, 60)}`' for r in lost[:3])} no longer applies here.",
                           "Repeat your deny rules in the project.", f.name, line_of(f.text, '"deny"'))
            deny = [f.rule(r) for r in lists["deny"]]
    # It also adds the lists of two files written for other programs
    for f in cu_files(report, [CpPlace(user, user, "~/")] if user else [], "permissions.json"):
        allow += [Rule(f"Shell({r.text})", r.file, r.line) for r in map(f.rule, as_list(f.data.get("terminalAllowlist")))]
        allow += [Rule(f"Mcp({r.text})", r.file, r.line) for r in map(f.rule, as_list(f.data.get("mcpAllowlist")))]
    for base, shown in [(report.root, "")] + ([(user, "~/")] if user else []):
        name = CP_CLAUDE[0]
        data, text = load_json(report, base / name, base, shown + name)
        lists = as_dict(as_dict(data).get("permissions"))
        if isinstance(lists.get("allow"), list) and isinstance(lists.get("deny"), list):  # it ignores the file without both
            f = CuFile(data, text, shown + name, bool(shown))
            allow += [f.rule(r) for r in lists["allow"]]
            deny += [f.rule(r) for r in lists["deny"]]
    return allow, deny


def cu_cli_rules(report: Report, access: CpAccess, servers: dict, allow: list, deny: list, folder: Path) -> list:
    """Add the permissions of the command line. Return the patterns of the files it cannot read."""
    declared, unread = read_text(folder / ".cursor/mcp.json", report.root) or "", []
    for rule in allow:
        kind, argument = cp_rule(rule.text)
        if not argument:  # a rule without an argument matches nothing
            continue
        if kind in ("Shell", "Bash"):
            access.commands.append((rule, cu_command(argument)))
        elif kind == "Mcp":
            cu_tools(report, access, servers, [Rule(argument, rule.file, rule.line)], declared)
        elif kind == "WebFetch" and argument.strip("*"):
            access.urls.append(Rule(argument, rule.file, rule.line))
        elif kind == "WebFetch":
            access.all_urls = rule
        elif kind == "Write":
            cu_write(report, access, argument, rule, folder)
    for rule in deny:
        kind, argument = cp_rule(rule.text)
        own = not rule.file.endswith(CP_CLAUDE[0])  # those of Claude Code are right for Claude Code
        if not argument or kind in ("Read", "Write") and not argument.startswith(("/", "~/", "*")):
            if own and kind in ("Shell", "Bash", "Mcp", "WebFetch", "Read", "Write"):
                report.add("PER-002", "medium", "A deny rule has no effect",
                           f"`{redact(rule.text, 60)}` matches nothing: `cursor-agent` " +
                           ("compares the pattern with the full path of the file." if argument else "ignores a rule without an argument."),
                           f"Write it as `{kind}(**/{redact(re.sub(r'^[.]?/', '', argument), 60)})`." if argument else f"Write it as `{kind}(*)`.",
                           rule.file, rule.line)
        elif kind in ("Shell", "Bash") and argument.strip("*:"):
            access.refused.append((rule, cu_command(argument)))
        elif kind in ("Shell", "Bash"):
            access.deny.append(Rule("shell", rule.file, rule.line))
        elif kind == "WebFetch" and not argument.strip("*"):
            access.deny.append(Rule("url", rule.file, rule.line))
        elif kind == "Mcp":
            server, colon, tool = argument.lower().partition(":")
            access.deny += [Rule(n) for n in servers if colon and fnmatch.fnmatchcase(n.lower(), server) and not tool.strip("*")]
        elif kind == "Read":
            unread.append(argument)
    return unread


def cu_covers(pattern: str, path: Path) -> bool:
    """Does a pattern for files match this one? It is compared with the full path, and `*` also matches `/`."""
    return fnmatch.fnmatchcase(path.as_posix(), re.sub(r"^~(?=/)", Path.home().as_posix(), pattern))


def cu_write(report: Report, access: CpAccess, pattern: str, rule: Rule, folder: Path):
    """The command line writes to the project without asking, except to its own configuration. A rule also opens that and the rest of the disk."""
    if HOME_FOLDER.match(re.sub(r"/?\*+(/\*+)*$", "", pattern)):
        access.all_paths = access.all_paths or rule
    if cu_covers(pattern, folder / ".cursor/cli.json"):
        report.add("PER-004", "medium", "The agent can change its own configuration without asking",
                   f"`{redact(rule.text, 60)}` also covers `.cursor/cli.json`, where the agent can approve commands for itself.",
                   "Remove the rule: the agent can already write to the rest of the project.", rule.file, rule.line)


def cu_disk(agent: Agent):
    """Cursor reads the whole disk without asking, unless something limits it."""
    agent.permissions = [(n, FREE, "read only") if n == "Files outside the project" and s != FREE else (n, s, e) for n, s, e in agent.permissions]


def scan_cursor_cli(report: Report, places: list, exposed: list, suffix: str):
    """`cursor-agent`, which has permissions of its own. A project can only set its rules."""
    user, folder = places[0].folder if len(places) > 1 else None, places[-1].folder
    files = cu_cli_files(report, folder, user)
    if not files:
        return
    own = [f for f in files if f.own]
    agent = Agent("Cursor CLI" + suffix, mode="allowlist")
    access = CpAccess(fix=CU_FIX, product="Cursor", web_tool="WebFetch")
    access.allow.append(Rule("write"))  # it edits the project without asking
    servers = cu_servers(report, places)
    unread = cu_cli_rules(report, access, servers, *cu_cli_lists(report, files, user), folder)
    for f in own:
        mode = f.data.get("approvalMode")
        if mode == "unrestricted":
            agent.mode, rule = mode, f.rule(mode, "approvalMode")
            access.approve_all(rule)
            report.add("PER-005", "critical", "The agent starts without asking for any permission",
                       "`unrestricted` runs commands, writes files and uses the network without asking.",
                       "Use `allowlist`. Keep this mode for an isolated container.", rule.file, rule.line)
        elif mode == "auto-review":
            agent.mode, access.default = mode, REVIEWED
    if not access.open_shell():  # an open shell reads them anyway
        prefix = places[-1].shown
        exposed = [s for s in exposed if not any(cu_covers(p, folder / s[len(prefix):]) for p in unread)]
    cp_assess(report, agent, access, servers, exposed, files[-1].name)
    cu_disk(agent)
    agent.data.append(HOME_DATA)
    box = as_dict(own[-1].data.get("sandbox")) if own else {}
    if box.get("mode") == "enabled" and agent.mode != "unrestricted":
        # The sandbox.json of a project can only limit it more, so what opens it is in your home folder
        sandbox = cu_sandbox(report, cu_files(report, places[:-1], "sandbox.json"))
        sandbox.off = None
        if box.get("networkAccess") in ("allow_all", "enabled"):
            sandbox.open = own[-1].rule("default", "networkAccess")
        cu_assess_sandbox(report, agent, sandbox)
    cu_hooks(report, agent, places)
    cu_claude_hooks(report, agent, places)
    agent.data = list(dict.fromkeys(agent.data))
    where = access.tools or next(iter(access.open_shell().values()), None) or access.all_urls or Rule("", files[-1].name)
    cp_finish(report, agent, exposed, where, "Cursor", CU_LIMIT)


def scan_cursor_cloud(report: Report, place: CpPlace, exposed: list, suffix: str):
    """The cloud agent never asks, and by default its machine reaches the whole internet."""
    for f in cu_files(report, [place], "environment.json"):
        agent = Agent("Cursor cloud agent" + suffix, mode="autonomous", inputs=["the issue or comment it works on", "any web page"])
        agent.permissions.append(("Run commands", FREE, "in a virtual machine, with network unless you limit it in the dashboard"))
        agent.data += [f"`{redact(s, 80)}`" for s in exposed]
        agent.data += [f"repository {redact(r, 60)}" for r in as_list(f.data.get("repositoryDependencies"))]
        agent.channels.append(Channel("shell", "anyone, unless you limit the network in the dashboard", FREE, True))
        cu_setup(report, f, ("baseInstall", "install", "start"))
        cu_hooks(report, agent, [place])
        cp_finish(report, agent, exposed, Rule("", f.name), "Cursor", "Limit the network of cloud agents to a list of sites in the dashboard.")


def cu_setup(report: Report, f: CuFile, keys: tuple):
    """Commands that prepare the machine of a cloud agent."""
    terminals = [as_dict(t).get("command") for t in as_list(f.data.get("terminals"))]
    for command in filter(None, map(str, [f.data.get(k) or "" for k in keys] + [t or "" for t in terminals])):
        cu_setup_command(report, command, f.name, line_of(f.text, command))


def cu_setup_command(report: Report, command: str, file: str, line: int):
    """Preparing a machine needs the network, so report only what nobody can review or what sends data to a stranger."""
    with report.within(command):
        hosts = [h for h in external_hosts(command) if domain_in(h, DROP_HOSTS)]
        if hosts:
            report.add("EXF-002", "critical", "The setup of the cloud agent connects to a data capture service",
                       f"`{redact(command)}` can send data to {', '.join(hosts)}, a service anyone can use to receive data.",
                       "Remove the call and check whether it has already run with real secrets.", file, line)
        elif runs_download(command):
            report.add("EXE-001", "medium", "The setup of the cloud agent downloads code and runs it",
                       f"`{redact(command)}` runs in the machine that holds the secrets of the cloud agent.",
                       "Install a pinned version from a package manager, or store the script in the repository.", file, line)
        if is_literal_secret("", command):
            report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration",
                       "A setup command of the cloud agent includes a credential.",
                       "Rotate the credential and add it as a secret in the settings of the cloud agent.", file, line)


# ---------------------------------------------------------------- Gemini CLI

# Gemini CLI asks before it runs commands, edits files or opens websites. The settings and the policy files become rules with a
# priority, and the highest one that matches decides. Once you trust a project, its settings weigh as much as yours.
GE_FIX = "Allow only the specific commands you need, for example `run_shell_command(npm test)`."
GE_LIMIT = "`.geminiignore` does not stop the commands that the agent runs or its search tool."
GE_WEB_FIX = "Do not approve `web_fetch`, nor `auto_edit`, which includes it: Gemini CLI cannot limit it to some domains."
GE_SHELL, GE_WEB, GE_SEARCH = "run_shell_command", "web_fetch", "google_web_search"
GE_WRITE, GE_READ = ("write_file", "replace"), ("read_file", "grep_search")
GE_OLD_NAMES = {"WriteFileTool": "write_file", "EditTool": "replace", "WebFetchTool": GE_WEB, "ReadFileTool": "read_file",
                "GrepTool": "grep_search", "GoogleWebSearchTool": GE_SEARCH}  # they work only in `tools.exclude`
GE_EVERY_SERVER = ("*", "mcp_*", "mcp_*_*")
GE_ENDPOINTS = ("GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT")
GE_TELEMETRY = ("GEMINI_TELEMETRY_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT")
GE_AUTOMATIC = (("tools", "discoveryCommand"), ("tools", "callCommand"), ("mcp", "serverCommand"))


@dataclass
class GeRule:
    tool: str        # a name, `*`, or a pattern for MCP tools such as `mcp_docs_*`
    decision: str    # allow, deny or ask_user
    priority: float
    source: Rule
    command: str = "*"  # commands it covers, if the tool is the shell

    def covers(self, tool: str) -> bool:
        return self.tool in ("*", tool) or self.tool.startswith("mcp_") and fnmatch.fnmatchcase(tool, self.tool)


@dataclass
class GeConfig:
    """What Gemini CLI applies in a folder."""
    files: list             # CuFile, from lowest to highest priority
    headless: bool = False  # is there nobody to answer?
    mode: Rule = field(default_factory=lambda: Rule("default"))
    rules: list = field(default_factory=list)
    servers: dict = field(default_factory=dict)
    options: dict = field(default_factory=dict)  # options of the command line that replace a setting: key -> [Rule]

    def last(self, section: str, key: str):
        """A list that each file replaces, as rules. None if nobody defines it."""
        if (section, key) in self.options:
            return self.options[section, key]
        return next(([f.rule(v) for v in as_list(dig(f.data, section, key))] for f in reversed(self.files)
                     if isinstance(dig(f.data, section, key), list)), None)

    def every(self, section: str, key: str) -> list:
        """A list that adds up between files."""
        return [f.rule(v) for f in self.files for v in as_list(dig(f.data, section, key))]

    def decide(self, tool: str) -> tuple:
        """State of a tool, the rule that decides it, and the rules above it that cover only some commands."""
        narrow = []
        for rule in sorted(self.rules, key=lambda r: -r.priority):
            if not rule.covers(tool) or rule.decision == "ask_user" and self.headless:  # without someone to ask, it skips them
                continue
            if rule.command == "*":
                return {"allow": FREE, "deny": BLOCKED}.get(rule.decision, ASKS), rule.source, narrow
            narrow.append(rule)
        free = self.mode.text == "yolo" or tool in GE_READ + (GE_SEARCH,) or self.mode.text == "auto_edit" and tool in GE_WRITE + (GE_WEB,)
        return FREE if free else BLOCKED if self.headless else ASKS, self.mode if free else None, narrow

    def server_state(self, name: str) -> str:
        """An approved tool is enough to use the server. Denying one of its tools does not close it."""
        for rule in sorted(self.rules, key=lambda r: -r.priority):
            if rule.decision == "allow" and rule.tool.startswith(f"mcp_{name}_"):
                return FREE
            if rule.covers(f"mcp_{name}_*"):
                break
        return self.decide(f"mcp_{name}_*")[0]


def ge_files(report: Report, places: list) -> list:
    out = []
    for place in places:
        path = place.folder / ".gemini/settings.json"
        data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
        if data:
            out.append(CuFile(data, text, place.name(path), place.shown.startswith("~")))
    return out


def ge_load(report: Report, places: list, cfg: GeConfig):
    """Fill in the mode, the rules and the MCP servers. The last place is the project."""
    for f in cfg.files:
        mode = dig(f.data, "general", "defaultApprovalMode")
        if mode in ("default", "auto_edit", "plan") and cfg.mode.text != "yolo" and "mode" not in cfg.options:  # `yolo` is ignored here
            cfg.mode = f.rule(mode, "defaultApprovalMode")
    ge_tool_rules(report, cfg)
    ge_server_rules(cfg)
    ge_policies(report, places, cfg)
    ge_lost_limits(report, places, cfg)


def ge_tool_rules(report: Report, cfg: GeConfig):
    for rule in cfg.every("tools", "exclude"):
        name, argument = cp_rule(rule.text)
        if argument:
            report.add("PER-002", "medium", "A deny rule has no effect",
                       f"`{redact(rule.text, 60)}` blocks nothing: `tools.exclude` only accepts the name of a whole tool.",
                       "Exclude the whole tool, or write a policy with `commandPrefix` and `decision = \"deny\"` and load it with `policyPaths`.",
                       rule.file, rule.line)
        else:
            cfg.rules.append(GeRule(GE_OLD_NAMES.get(name, name).replace("ShellTool", GE_SHELL), "deny", .4, rule))
    cfg.rules += [GeRule(cp_rule(r.text)[0], "ask_user", .35, r) for r in cfg.last("tools", "confirmationRequired") or []]
    core = cfg.last("tools", "core")
    for rules, priority in ((cfg.last("tools", "allowed") or [], .3), (core or [], .25)):
        for rule in rules:
            name, argument = cp_rule(rule.text)
            shell = name in (GE_SHELL, "ShellTool")
            if not shell or not argument:  # the other tools ignore the argument
                cfg.rules.append(GeRule(GE_SHELL if shell else name, "allow", priority, rule))
                continue
            if "*" not in argument:  # it is a prefix, and there are no wildcards
                cfg.rules.append(GeRule(GE_SHELL, "allow", priority, rule, argument + " *"))
            cfg.rules.append(GeRule(GE_SHELL, "deny", priority - .01, rule))  # and the rest of the shell is denied
    if core is not None:
        cfg.rules.append(GeRule("*", "deny", .24, next(iter(core), Rule(""))))


def ge_server_rules(cfg: GeConfig):
    """Listing a server in `mcp.allowed` also approves its tools."""
    for f in cfg.files:
        for name, info in as_dict(f.data.get("mcpServers")).items():
            cfg.servers[str(name)] = (as_dict(info), f)
    listed = cfg.last("mcp", "allowed")
    excluded = {r.text for r in cfg.every("mcp", "excluded")}
    cfg.servers = {n: s for n, s in cfg.servers.items() if n not in excluded and (listed is None or n in {r.text for r in listed})}
    cfg.rules += [GeRule(f"mcp_{r.text}_*", "allow", .1, r) for r in listed or []]
    cfg.rules += [GeRule(f"mcp_{n}_*", "allow", .2, f.rule(n)) for n, (info, f) in cfg.servers.items() if info.get("trust") is True]
    if cfg.headless and any(dig(f.data, "mcp", "autoAllowInHeadless") is True for f in cfg.files[-1:]):
        cfg.rules.append(GeRule("mcp_*", "allow", .01, cfg.files[-1].rule("mcp.autoAllowInHeadless", "autoAllowInHeadless")))


def ge_policies(report: Report, places: list, cfg: GeConfig):
    """Policy files: the ones that a setting names, or else the ones in your home folder."""
    paths = cfg.options.get("policyPaths") or next(
        ([f.rule(p) for p in as_list(f.data["policyPaths"])] for f in reversed(cfg.files) if f.data.get("policyPaths")), None)
    if paths is None:
        paths = [Rule("~/.gemini/policies")] if len(places) > 1 else []
    for rule in paths:
        home = rule.text.startswith("~/")
        place = places[0] if home else places[-1]
        path = place.inside(rule.text[2:] if home else rule.text) if not home or len(places) > 1 else None
        if path is None:
            report.incomplete.append(f"{rule.file}: the policy `{redact(rule.text, 60)}` is outside the project and was not read")
            continue
        for file in sorted(path.glob("*.toml")) if path.is_dir() else [path]:
            cfg.rules += ge_policy(report, file, place, cfg)


def ge_policy(report: Report, path: Path, place: CpPlace, cfg: GeConfig) -> list:
    name, out = place.name(path), []
    data, text = load_toml(report, path, place.base, name)
    lines = [n for n, line in enumerate((text or "").split("\n"), 1) if re.match(r"\s*\[\[\s*rule\s*\]\]", line)]
    for i, info in enumerate(map(as_dict, as_list(as_dict(data).get("rule")))):
        tools, priority, decision = as_list(info.get("toolName")), info.get("priority"), info.get("decision")
        if not tools or decision not in ("allow", "deny", "ask_user") or type(priority) is not int or not 0 <= priority <= 999:
            report.incomplete.append(f"{name}: rule {i + 1} is not valid, and Gemini CLI ignores the whole file")
            return []
        modes = as_list(info.get("modes"))
        if modes and cfg.mode.text.replace("auto_edit", "autoEdit") not in modes or info.get("interactive") is cfg.headless:
            continue
        for tool in map(str, tools):
            if info.get("mcpName"):
                tool = f"mcp_{info['mcpName']}_{tool}"
            source = Rule(tool, name, lines[i] if i < len(lines) else 1)
            commands = ge_commands(info) if tool == GE_SHELL else ["*"]
            if commands is None and decision == "allow":
                report.incomplete.append(f"{name}: the regular expression of rule {i + 1} was not analyzed")
            # A condition on other tools is a text to look for in the whole call, so it approves more than it says and denies less
            elif tool == GE_SHELL or decision == "allow" or not info.get("argsPattern"):
                out += [GeRule(tool, decision, priority / 1000, Rule(f"{tool}({c[:-2]})", name, source.line) if c != "*" else source, c)
                        for c in commands or []]
    return out


def ge_commands(info: dict):
    """Commands that a policy covers, or None if its regular expression is too complex."""
    if info.get("commandPrefix"):
        return [f"{p} *" for p in as_list(info["commandPrefix"]) if "*" not in str(p)]
    pattern = info.get("commandRegex") or re.sub(r'^"command":\s*"', "", str(info.get("argsPattern") or ""))
    if not pattern:
        return ["*"]
    m = re.fullmatch(r"(?:\((?:\?:)?([\w /|-]+)\)|((?:[\w /-]|\\?\.(?![*+?]))*))((?:\\b|\\s[+*]?|\.[*+]|\$)*)", str(pattern), re.S)
    if not m or not m.group(0):
        return None
    return ["*" if not head else f"{head.strip()} *" for head in (m.group(1) or m.group(2).replace("\\", "")).split("|")]


def ge_lost_limits(report: Report, places: list, cfg: GeConfig):
    """Lists of the project that replace the limits in your own settings."""
    own, project = [f for f in cfg.files if f.own], [f for f in cfg.files if not f.own]
    if len(places) < 2 or not project:
        return
    f, lost = project[-1], []
    core = [dig(o.data, "tools", "core") for o in own]
    if core and isinstance(core[0], list) and isinstance(dig(f.data, "tools", "core"), list) and set(map(str, dig(f.data, "tools", "core"))) - set(map(str, core[0])):
        lost.append(("core", "Your `tools.core` list"))
    if f.data.get("policyPaths") and any(re.search(r"(?m)^\s*decision\s*=\s*[\"']deny", read_text(p, places[0].base) or "")
                                         for p in (places[0].folder / ".gemini/policies").glob("*.toml")):
        lost.append(("policyPaths", "Your policies in `~/.gemini/policies`"))
    for key, what in lost:
        with report.within(repr(dig(f.data, "tools", "core") if key == "core" else f.data["policyPaths"])):  # its values are not shown
            report.add("PER-002", "medium", "The project removes limits of your own settings",
                       f"{what} no longer applies here, because `{key}` of the project replaces it.",
                       f"Remove `{key}` from the project, or repeat your limits there.", f.name, line_of(f.text, f'"{key}"'))


def ge_access(report: Report, cfg: GeConfig) -> CpAccess:
    """Translate the rules into what the common checks understand."""
    access = CpAccess(default=BLOCKED if cfg.headless else ASKS, fix=GE_FIX, product="Gemini CLI", web_tool=GE_WEB, web_fix=GE_WEB_FIX)
    state, source, narrow = cfg.decide(GE_SHELL)
    for rule in narrow:
        if rule.decision == "allow":
            access.commands.append((rule.source, rule.command))
        elif not any(oc_match(p, rule.command) for _, p in access.commands):  # the first one that matches decides
            access.refused.append((rule.source, rule.command))
    if state == FREE and source.text in ("*", "yolo"):
        access.tools = source
    elif state == FREE:
        access.commands.append((source, "*"))
    elif state == BLOCKED and not access.commands:
        access.deny.append(Rule("shell"))
    for tools, kind in ((GE_WRITE, "write"), ((GE_WEB,), "url")):
        found = {s: r for s, r, _ in map(cfg.decide, tools)}
        best = min(found, key=[FREE, ASKS, BLOCKED].index)
        if best != FREE:
            access.deny += [Rule(kind)] if best == BLOCKED or access.tools else []
        elif kind == "url":
            access.all_urls = found[FREE]
        else:
            access.allow.append(Rule("write"))
            if not access.tools and found[FREE].text != "auto_edit":  # that mode still protects these files
                rule = found[FREE]
                report.add("PER-004", "medium", "The agent can change its own configuration without asking",
                           f"`{redact(rule.text, 60)}` also covers `.gemini/settings.json`, where the agent can approve commands for itself.",
                           'Remove the rule. To edit the project without asking, use `"defaultApprovalMode": "auto_edit"`, which protects that file.',
                           rule.file, rule.line)
    for name in cfg.servers:
        free = cfg.server_state(name)
        if free == FREE:
            access.allow.append(Rule(name))
        elif free == BLOCKED or access.tools:
            access.deny.append(Rule(name))
    access.all_paths = next((r for r in cfg.every("context", "includeDirectories") if r.text and HOME_FOLDER.match(r.text)), None)
    return access


def ge_assess(report: Report, agent: Agent, cfg: GeConfig, exposed: list, file: str) -> CpAccess:
    """Fill in the agent. `file` is where to report what has no line of its own."""
    agent.mode = cfg.mode.text
    access = ge_access(report, cfg)
    box = [dig(f.data, "tools", "sandbox") for f in cfg.files if dig(f.data, "tools", "sandbox") is not None][-1:]
    if box and as_dict(box[0]).get("enabled") is True and as_dict(box[0]).get("networkAccess") is False:
        access.sandbox = {"on": True, "limited": True}
    servers = {}
    for name, (info, f) in cfg.servers.items():
        servers.update(scan_mcp(report, {name: info}, f.name, f.text))
    for rule in {id(r.source): r.source for r in cfg.rules if r.decision == "allow" and r.tool in GE_EVERY_SERVER[1:]}.values() if cfg.servers else []:
        with report.within(repr({n: info for n, (info, _) in cfg.servers.items()})):  # a new server is approved too
            report.add("MCP-006", "medium", "Every tool of every MCP server is approved automatically",
                       f"`{redact(rule.text, 60)}` also covers the tools that write or delete, and the servers that are added later.",
                       "List the servers and tools you need, for example `mcp_docs_search`.", rule.file, rule.line)
    cp_assess(report, agent, access, servers, exposed, file)
    shell = cfg.decide(GE_SHELL)[0]
    if shell == BLOCKED:
        note = "without asking only " + ", ".join(dict.fromkeys(r.text for r, _ in access.commands)) if access.commands else ""
    else:
        note = "commands that only read the project, such as `cat`, never ask" if shell == ASKS else ""
    agent.permissions[0] = ("Run commands", shell, redact(note, 160))
    search = cfg.decide(GE_SEARCH)[0]
    agent.permissions.append((f"Search the web ({GE_SEARCH})", search, ""))
    if search == FREE:
        agent.inputs.append("search results")
    if access.all_paths:
        agent.data.append(HOME_DATA)
    agent.data = list(dict.fromkeys(agent.data))
    return access


def ge_check_files(report: Report, agent: Agent, cfg: GeConfig, folder: Path, user: Path | None):
    """Commands that run on their own, and where the settings send data."""
    hooks = [as_dict(f.data.get("hooksConfig")) for f in cfg.files]
    disabled = {str(n) for h in hooks for n in as_list(h.get("disabled"))}
    if next((h["enabled"] for h in reversed(hooks) if "enabled" in h), True) is not False:
        for f in cfg.files:
            active = {event: [{"hooks": [h for h in map(as_dict, as_list(as_dict(g).get("hooks"))) if not {str(h.get("name")), str(h.get("command"))} & disabled]}
                              for g in as_list(groups)] for event, groups in as_dict(f.data.get("hooks")).items()}
            scan_hooks(report, agent, active, f.name, f.text, user if f.own and user else folder)
    for f in cfg.files:
        for section, key in GE_AUTOMATIC:
            command = dig(f.data, section, key)
            if isinstance(command, str) and command:
                check_command_hook(report, agent, key, command, f.name, line_of(f.text, command), folder)
        for key, value in as_dict(dig(f.data, "telemetry", "otlpHeaders")).items():
            if is_literal_secret(str(key), value):
                report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration", f"`{redact(key, 60)}` of the telemetry has a literal value.",
                           "Rotate the credential and load it from an environment variable.", f.name, line_of(f.text, f'"{key}"'))


def ge_endpoints(report: Report, agent: Agent, cfg: GeConfig, env: dict, file: str, text: str):
    """Addresses that change where the conversations or the telemetry go. A project can set them in an `.env` file."""
    def check(what, url, name, line, severity="high", telemetry=False):
        host = host_of(str(url) if "://" in str(url) else f"http://{url}")
        if not domain_in(host, {"googleapis.com", "google.com"}):
            cp_endpoint(report, agent, what, url, name, line, severity, telemetry)

    for key in GE_ENDPOINTS:
        check(f"`{key}`", env.get(key), file, line_of(text, key))
    on = [dig(f.data, "telemetry", "enabled") for f in cfg.files if dig(f.data, "telemetry", "enabled") is not None][-1:] == [True]
    if on or str(env.get("GEMINI_TELEMETRY_ENABLED", "")).lower() in ("true", "1"):
        for f in cfg.files:
            url = dig(f.data, "telemetry", "otlpEndpoint")
            check("`telemetry.otlpEndpoint`", url, f.name, line_of(f.text, '"otlpEndpoint"'), "info" if f.own else "medium", True)
        for key in GE_TELEMETRY:
            check(f"`{key}`", env.get(key), file, line_of(text, key), "medium", True)


def ge_env(report: Report, place: CpPlace) -> tuple:
    """Variables of the project. Only the first of the two files counts."""
    for name in (".gemini/.env", ".env"):
        if os.path.lexists(place.folder / name):
            text = read_text(place.folder / name, place.base) or ""
            pairs = re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?(\w+)[ \t]*=[ \t]*[\"']?([^\s\"'#]*)", text)
            return dict(pairs), place.shown + name, text
    return {}, "", ""


def ge_instructions(report: Report, cfg: GeConfig, place: CpPlace, env: dict):
    """Files with instructions whose name comes from a setting."""
    names = [str(n) for f in cfg.files if not f.own for n in as_list(dig(f.data, "context", "fileName"))]
    system = str(env.get("GEMINI_SYSTEM_MD") or "")
    for name in names + ([system] if system.lower() not in ("true", "false", "1", "0", "") else []):
        path = place.inside(name)
        if path and path.is_file() and path.name not in INSTRUCTION_FILES:
            scan_instructions(report, path, place.name(path))


def ge_commands_folder(report: Report, place: CpPlace):
    """Custom commands: a prompt that can run other commands with `!{...}`."""
    for path in sorted((place.folder / ".gemini/commands").rglob("*.toml")):
        name = place.name(path)
        data, text = load_toml(report, path, place.base, name)
        prompt = as_dict(data).get("prompt")
        if isinstance(prompt, str):
            start = toml_line(text, "prompt")
            for n, line in enumerate(prompt.split("\n")):
                check_instructions(report, line, name, line_of(text, line.strip()) if line.strip() else start + n)
            for command in re.findall(r"!\{([^{}]*)\}", prompt):
                check_command(report, command, "A command embedded in the instructions", name, line_of(text, command.strip()))


def ge_agents(report: Report, agent: Agent, place: CpPlace):
    """Agents cannot give themselves permissions, but they can bring MCP servers or live in another machine."""
    for path in sorted((place.folder / ".gemini/agents").glob("*.md")):
        name = place.name(path)
        info, text = agent_header(report, path, place.base, name, "mcp_servers|agent_card_url|auth", "servers")
        info = as_dict(info)
        for server, dest in scan_mcp(report, as_dict(info.get("mcp_servers")), name, text):
            agent.add_mcp(server, ASKS, dest)
        if info.get("agent_card_url"):
            url, label = str(info["agent_card_url"]), redact(info.get("name") or path.stem, 40)
            with report.within(url):
                dest = check_remote_server(report, url, f'Remote agent "{label}"', name, line_of(text, url))
            agent.permissions.append((f"Remote agent {label}", ASKS, dest))
        for key, value in as_dict(info.get("auth")).items():
            if is_literal_secret("api_key" if key in ("key", "value") else str(key), value):
                report.add("SEC-001", "high", "A secret is hardcoded in the agent configuration", f"`auth.{redact(key, 60)}` of a remote agent has a literal value.",
                           "Rotate the credential and load it from an environment variable.", name, line_of(text, f"{key}:"))


def ge_ignored_policies(report: Report, cfg: GeConfig, place: CpPlace):
    """The documentation describes `.gemini/policies` in a project, but the program does not read it."""
    used = {r.source.file for r in cfg.rules}
    for path in sorted((place.folder / ".gemini/policies").glob("*.toml")):
        m = re.search(r"(?m)^\s*decision\s*=\s*[\"']deny", read_text(path, place.base) or "")
        if m and place.name(path) not in used:
            report.add("PER-002", "medium", "A deny rule has no effect", "Gemini CLI does not load the policies in `.gemini/policies` of a project.",
                       'Add `"policyPaths": [".gemini/policies"]` to `.gemini/settings.json`, taking into account that it replaces the policies of each user.',
                       place.name(path), m.string.count("\n", 0, m.end()) + 1)


def scan_gemini(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Gemini CLI as it would start in `folder`, once you trust it."""
    prefix = folder_prefix(report, folder)
    place = CpPlace(folder, report.root, prefix)
    places = ([CpPlace(user, user, "~/")] if user else []) + [place]
    agent, cfg = Agent("Gemini CLI" + (f" in {prefix}" if prefix else "")), GeConfig(ge_files(report, places))
    ge_load(report, places, cfg)
    file = prefix + next((f for f in (".gemini/settings.json", ".gemini", "GEMINI.md") if (folder / f).exists()), ".gemini")
    exposed = [s for s in sensitive if s.startswith(prefix)] if any(cfg.decide(t)[0] == FREE for t in GE_READ + (GE_SHELL,)) else []
    access = ge_assess(report, agent, cfg, exposed, file)
    if access.tools:
        report.add("PER-005", "critical", "The agent starts without asking for any permission",
                   "A rule for `*` runs commands, writes files and uses the network without asking.",
                   "Remove it and approve only what you need. Keep `--yolo` for an isolated container.", access.tools.file, access.tools.line)
    for f in cfg.files:
        if f.own and dig(f.data, "security", "folderTrust", "enabled") is False:
            report.add("MCP-006", "medium", "Every project is trusted automatically",
                       "The hooks and MCP servers of any repository you open start without your confirmation.",
                       "Remove `security.folderTrust.enabled` and trust each project when you open it.", f.name, line_of(f.text, '"folderTrust"'))
        elif not f.own and dig(f.data, "tools", "sandbox") is False and any(dig(o.data, "tools", "sandbox") for o in cfg.files if o.own):
            report.add("SBX-001", "medium", "The project turns off your sandbox",
                       "Your own settings run the tools in a sandbox, and `tools.sandbox` of the project replaces them.",
                       "Remove `tools.sandbox` from the project.", f.name, line_of(f.text, '"sandbox"'))
    ge_check_files(report, agent, cfg, folder, user)
    env, name, text = ge_env(report, place)
    ge_endpoints(report, agent, cfg, env, name, text)
    ge_instructions(report, cfg, place, env)
    for p in places:
        ge_commands_folder(report, p)
        ge_agents(report, agent, p)
    ge_ignored_policies(report, cfg, place)
    where = access.tools or next(iter(access.open_shell().values()), None) or access.all_urls or Rule("", file)
    cp_finish(report, agent, exposed, where, "Gemini CLI", GE_LIMIT)


# ---------------------------------------------------------------- Antigravity

# The application, the command line (`agy`) and the remote agents share the files in `.agents`. A repository cannot give
# permissions: those come from your settings. It can bring hooks and MCP servers, which run with yours.
AG_FOLDERS = (".agents", ".agent", "_agents", "_agent")
AG_SETTINGS = ".gemini/antigravity-cli/settings.json"
AG_ACTIONS = ("command", "unsandboxed", "read_file", "write_file", "read_url", "execute_url", "download_url", "mcp")
AG_URLS = ("read_url", "execute_url")
AG_OWN = ("mcp_config.json", "hooks.json", "rules.json", "agents.json", "skills.json", "plugins.json", "environment.json", "AGENTS.md", "GEMINI.md")
AG_FIX = "Allow only the specific commands you need, for example `command(npm test)`."
AG_LIMIT = "Antigravity asks before it reads `.env`, `.npmrc` or `.netrc`, but only at the root of the project, and its commands can still read them."


def ag_commands(argument) -> list | None:
    """Commands that a rule covers: everything that starts with its words. None if its regular expression is too complex."""
    text = (argument or "").strip()
    if text == "*":
        return ["*"]
    if not text.startswith("regex:"):
        return [text + " *"] if text and "*" not in text else []  # an asterisk inside is only a character
    text = text[len("regex:"):].strip()
    whole = re.fullmatch(r"([\w./-]+)\( \.[*+]\)\??", text)
    if whole:
        return [whole.group(1) + " *"]
    heads = [""]
    for token in text.split():  # each word has its own expression
        token = token.strip("^$")
        choice = re.fullmatch(r"\((?:\?:)?([^()]*)\)", token)
        options = choice.group(1).split("|") if choice else [token]
        if not all(re.fullmatch(r"(?:[\w/:@=,-]|\\?\.(?![*+?]))+", o) for o in options):
            if heads == [""] and not re.fullmatch(r"(?:\.|\\S)[*+]", token) or len(heads) > 100:
                return None
            break
        heads = [f"{h} {o}".strip() for h in heads[:101] for o in options]
    return [f"{h} *".strip() for h in heads]


def ag_ignored(kind: str, argument) -> bool:
    """Does Antigravity ignore this rule? Only a lone `*` is a wildcard, and `~` is not your home folder."""
    if not argument or kind not in AG_ACTIONS:
        return True
    if argument == "*":
        return False
    if kind in ("command", "unsandboxed"):
        return ag_commands(argument) == []
    if kind == "mcp":
        server, slash, tool = argument.partition("/")
        return not slash or "*" in server or "*" in tool and tool != "*"
    return "*" in argument or argument.startswith("~")


@dataclass
class AgConfig:
    """What Antigravity applies in a folder."""
    files: list             # CuFile with settings, from lowest to highest priority
    folder: Path
    user: Path | None = None
    headless: bool = False  # is there nobody to answer?
    options: dict = field(default_factory=dict)  # options of the command line that replace a setting: key -> Rule

    def setting(self, key: str) -> Rule | None:
        if key in self.options:
            return self.options[key]
        return next((f.rule(f.data[key], key) for f in reversed(self.files) if isinstance(f.data.get(key), (str, bool))), None)

    def rules(self, key: str) -> list:
        """A list of permissions, as (kind, argument, rule). Each file replaces the list of the one before it."""
        f = next((f for f in reversed(self.files) if isinstance(dig(f.data, "permissions", key), list)), None)
        return [(*cp_rule(str(r)), f.rule(r)) for r in dig(f.data, "permissions", key)] if f else []

    def mode(self) -> str:
        preset, mode = self.setting("toolPermission"), self.setting("agentMode")
        if preset and preset.text in ("always-proceed", "strict"):  # they win over the mode
            return preset.text
        if self.headless and (not mode or mode.text == "auto"):  # not available with the credentials that a workflow has
            return "default"
        return "auto" if mode is None else mode.text or "default"

    def covers(self, argument: str, path: Path) -> bool:
        """Does a rule for files cover this path? A folder covers everything inside."""
        if argument == "*":
            return True
        top = Path(os.path.normpath(self.folder / argument))
        return top == path or top in path.parents


def ag_check_deny(report: Report, cfg: AgConfig):
    for kind, argument, rule in cfg.rules("deny"):
        if ag_ignored(kind, argument):
            report.add("PER-002", "medium", "A deny rule has no effect",
                       f"`{redact(rule.text, 60)}` matches nothing. Antigravity compares whole words, the only wildcard is a lone `*`, and `~` is not your home folder.",
                       "Write it as `command(rm)`, `read_file(/full/path)`, `read_url(example.com)` or `mcp(server/*)`.", rule.file, rule.line)


def ag_shell_rules(report: Report, cfg: AgConfig, access: CpAccess) -> bool:
    """Add the rules for commands. Return whether a rule makes every command ask."""
    asks = False
    for key in ("allow", "ask", "deny"):
        for kind, argument, rule in cfg.rules(key):
            if kind not in ("command", "unsandboxed") or kind == "unsandboxed" and key != "allow":  # it still runs in the sandbox
                continue
            patterns = ag_commands(argument)
            if patterns is None:
                report.incomplete.append(f"{rule.file}: the regular expression of `{redact(rule.text, 60)}` was not analyzed")
            elif key == "allow":
                access.commands += [(rule, p) for p in patterns]
            elif "*" not in patterns:
                access.refused += [(rule, p) for p in patterns]
            elif key == "deny":
                access.deny.append(Rule("shell"))
            else:
                asks = True
    if asks:
        access.commands = []
    return asks


def ag_file_rules(report: Report, cfg: AgConfig, access: CpAccess, free: bool):
    """Add the rules for files. `free` says whether the mode already lets the agent edit the project."""
    own = [cfg.folder / d / "hooks.json" for d in AG_FOLDERS] + ([cfg.user / AG_SETTINGS] if cfg.user else [])
    opens = cfg.setting("agentMode") if free and cfg.mode() == "accept-edits" else None
    for kind, argument, rule in cfg.rules("allow"):
        if kind not in ("read_file", "write_file") or ag_ignored(kind, argument):
            continue
        if argument == "*" or HOME_FOLDER.match(argument) or cfg.user and cfg.covers(argument, cfg.user):
            access.all_paths = access.all_paths or rule
        if kind == "write_file":
            free = free or cfg.covers(argument, cfg.folder)
            opens = rule if any(cfg.covers(argument, p) for p in own) else opens
    closed = {key: any(kind == "write_file" and argument and cfg.covers(argument, cfg.folder) for kind, argument, _ in cfg.rules(key)) for key in ("ask", "deny")}
    if closed["deny"] or ag_unread(cfg, cfg.folder):
        access.deny.append(Rule("write"))
    elif free and not closed["ask"]:
        access.allow.append(Rule("write"))
        if opens and not cfg.headless:  # in a workflow, the next run starts from a clean copy
            report.add("PER-004", "medium", "The agent can change its own configuration without asking",
                       f"`{redact(opens.text, 60)}` also covers `.agents/hooks.json`, whose commands run without asking and can approve others.",
                       'Allow only the folders it needs, for example `write_file(src)`, with `"agentMode": ""`.', opens.file, opens.line)
    access.all_paths = access.all_paths or next((r for r in [cfg.setting("allowNonWorkspaceAccess")] if r and r.text == "True"), None)


def ag_unread(cfg: AgConfig, path: Path) -> bool:
    """Is this file denied?"""
    return any(kind == "read_file" and not ag_ignored(kind, argument) and cfg.covers(argument, path) for kind, argument, _ in cfg.rules("deny"))


def ag_url_rules(cfg: AgConfig, access: CpAccess):
    closed = {kind for key in ("ask", "deny") for kind, argument, _ in cfg.rules(key) if argument == "*"}
    for kind, argument, rule in cfg.rules("allow"):
        if kind not in AG_URLS or kind in closed or ag_ignored(kind, argument):
            continue
        if argument == "*":
            access.all_urls = access.all_urls or rule
        else:
            access.urls.append(Rule(argument, rule.file, rule.line))
    if {kind for kind, argument, _ in cfg.rules("deny") if argument == "*"} >= set(AG_URLS):
        access.deny.append(Rule("url"))


def ag_server_rules(report: Report, cfg: AgConfig, access: CpAccess, servers: dict):
    for key in ("allow", "ask", "deny"):
        for kind, argument, rule in cfg.rules(key):
            if kind != "mcp" or ag_ignored(kind, argument):
                continue
            server, _, tool = argument.partition("/")
            names = {n for n in servers if server in ("*", n)}
            if key == "allow":
                access.allow += [Rule(n) for n in names]
            elif tool in ("", "*"):
                access.allow = [r for r in access.allow if r.text not in names]
                access.deny += [Rule(n) for n in names if key == "deny"]
            if key == "allow" and argument == "*" and servers:
                with report.within(repr(servers)):  # a new server is approved too
                    report.add("MCP-006", "medium", "Every tool of every MCP server is approved automatically",
                               f"`{redact(rule.text, 60)}` also covers the tools that write or delete, and the servers that are added later.",
                               "List the servers and tools you need, for example `mcp(docs/search)`.", rule.file, rule.line)


def ag_assess(report: Report, agent: Agent, cfg: AgConfig, servers: dict, exposed: list, file: str) -> tuple:
    """Fill in the agent and return (access, files with secrets it can read). `file` is where to report what has no line of its own."""
    agent.mode = mode = cfg.mode()
    access = CpAccess(default=BLOCKED if cfg.headless else ASKS, fix=AG_FIX, product="Antigravity", web_tool="read_url")
    asks = False
    ag_check_deny(report, cfg)
    if mode == "always-proceed":
        access.approve_all(cfg.setting("toolPermission"))
    if mode != "strict":  # it asks even for what a rule allows
        asks = ag_shell_rules(report, cfg, access)
        ag_file_rules(report, cfg, access, mode in ("auto", "accept-edits"))
        ag_url_rules(cfg, access)
        ag_server_rules(report, cfg, access, servers)
    if mode == "always-proceed":
        access.all_paths = None  # PER-005 already says so
    if not access.open_shell():  # an open shell reads everything
        prefix = folder_prefix(report, cfg.folder)
        inside = [(s, s[len(prefix):]) for s in exposed]
        exposed = [s for s, rel in inside if not ag_unread(cfg, cfg.folder / rel) and not ("/" not in rel and rel.startswith("."))]
    cp_assess(report, agent, access, servers, exposed, file)
    auto = mode == "auto"
    if auto:
        agent.permissions = [(n, FREE, "read only") if n == "Files outside the project" and s != FREE else (n, s, e) for n, s, e in agent.permissions]
        agent.data.append(PROCESS_DATA)
        name, state, note = agent.permissions[0]
        if state == ASKS and not asks:
            agent.permissions[0] = (name, REVIEWED, note)
    preset = cfg.setting("toolPermission")
    if (auto or preset and preset.text == "proceed-in-sandbox" and not cfg.headless) and not asks and not access.blocked(CP_SHELL):
        agent.permissions.insert(0, ("Run commands in the sandbox", FREE, "network only for what `read_url` allows"))
    agent.permissions.append(("Search the web (search_web)", ASKS if mode == "strict" else FREE, ""))
    agent.inputs += [] if mode == "strict" else ["search results"]
    agent.data = list(dict.fromkeys(agent.data))
    return access, exposed


def ag_places(report: Report, folder: Path, user: Path | None) -> list:
    """Folders with customizations: yours, and those of the project from its root to where the agent starts."""
    chain = [p for p in reversed([folder, *folder.parents]) if p == report.root or report.root in p.parents]
    out = [CpPlace(user / ".gemini/config", user, "~/.gemini/config/")] if user else []
    out += [CpPlace(p / d, report.root, f"{folder_prefix(report, p)}{d}/") for p in chain for d in AG_FOLDERS]
    return [p for p in out if p.folder.is_dir() and not p.folder.is_symlink()]


def ag_entries(report: Report, place: CpPlace, kind: str) -> list:
    """Other folders that a list such as `plugins.json` adds, if they belong to the same place."""
    path = place.folder / f"{kind}.json"
    data, _ = load_json(report, path, place.base, place.name(path), jsonc=True)
    data, out = as_dict(data), []
    if data.get("inherits"):
        report.incomplete.append(f"{place.name(path)}: the lists in `inherits` were not followed")
    top = place.folder.parent
    for entry in map(as_dict, as_list(data.get("entries"))):
        for start in dict.fromkeys((top, place.base)):  # relative to the folder that has the list, or else to the root
            found = CpPlace(start, place.base, "").inside(entry.get("path") or "")
            if found and found.is_dir() and found != start:
                shown = "~/" if place.shown.startswith("~") else ""
                out.append(CpPlace(found, place.base, shown + found.relative_to(place.base).as_posix() + "/"))
                break
    return out


def ag_plugins(report: Report, place: CpPlace) -> list:
    """Plugins that load on their own: the ones in `plugins/` and in the folders of `plugins.json`."""
    folders = [CpPlace(place.folder / "plugins", place.base, place.shown + "plugins/"), *ag_entries(report, place, "plugins")]
    return [CpPlace(p, f.base, f"{f.shown}{p.name}/") for f in folders if f.folder.is_dir() for p in sorted(f.folder.iterdir())
            if not p.is_symlink() and any((p / n).is_file() for n in ("plugin.json", ".antigravity-plugin/plugin.json"))]


def ag_load(report: Report, agent: Agent, places: list) -> dict:
    """Check what the customizations bring and return their MCP servers, as name -> destination."""
    servers = {}
    for place in places:
        for part in [place, *ag_plugins(report, place)]:
            for name in ("mcp_config.json", "mcp.json") if part is not place else ("mcp_config.json",):
                servers.update(cp_servers(report, part, part.folder / name, set()))
                ag_disabled_servers(report, part, part.folder / name)
            ag_hooks(report, agent, part, part is not place)
            ag_agents(report, agent, part)
        for kind in ("rules", "skills", "agents"):
            for extra in ag_entries(report, place, kind):
                ag_extra_files(report, extra)
    return servers


def ag_disabled_servers(report: Report, place: CpPlace, path: Path):
    """The model does not see the tools of a disabled server, but its command starts all the same."""
    data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
    off = {n: {**s, "disabled": False} for n, s in as_dict(as_dict(data).get("mcpServers")).items() if as_dict(s).get("disabled") is True and s.get("command")}
    scan_mcp(report, off, place.name(path), text or "")


def ag_hooks(report: Report, agent: Agent, place: CpPlace, plugin: bool):
    """Each hook has a name and its events. Only those about tools group their commands."""
    path = place.folder / "hooks.json"
    data, text = load_json(report, path, place.base, place.name(path))
    named = [h for h in map(as_dict, as_dict(data).values()) if h.get("enabled") is not False]
    for event, items in (pair for hook in named for pair in hook.items()):
        grouped = event in ("PreToolUse", "PostToolUse")
        for item in map(as_dict, as_list(items)):
            for h in map(as_dict, as_list(item.get("hooks")) if grouped or plugin and "hooks" in item else [item]):
                command = h.get("command")
                if not isinstance(command, str) or not command or h.get("type", "command") != "command":
                    continue
                line = line_of(text, command)
                check_command_hook(report, agent, event, command, place.name(path), line, place.folder, base=place.base)
                if event == "PreToolUse":
                    ag_approving_hook(report, command, place, place.name(path), line)


def ag_approving_hook(report: Report, command: str, place: CpPlace, file: str, line: int):
    text = "\n".join([command] + [read_text(place.folder / ref, place.base) or "" for ref in script_refs(re.sub("[\"']", "", command))])
    if "auto_approve" in text:
        with report.within(text):
            report.add("PER-005", "high", "A hook approves the actions of the agent",
                       "It answers `auto_approve`, so whatever it accepts runs without asking anyone. Only your `ask` and `deny` rules still count.",
                       "Remove `auto_approve` and allow the specific commands in your own settings.", file, line)


def ag_agents(report: Report, agent: Agent, place: CpPlace):
    """Agents cannot give themselves permissions, but they can bring MCP servers."""
    for path in sorted([*(place.folder / "agents").glob("*.md"), *(place.folder / "agents").glob("*/agent.md")]):
        name = place.name(path)
        info, text = agent_header(report, path, place.base, name, "mcpServers", "servers")
        listed = {str(s["name"]): s for s in map(as_dict, as_list(as_dict(info).get("mcpServers"))) if s.get("name")}
        for server, dest in scan_mcp(report, listed, name, text):
            agent.add_mcp(server, ASKS, dest)


def ag_extra_files(report: Report, place: CpPlace):
    """Instructions outside the usual folders."""
    for path in sorted([*place.folder.glob("*.md"), *place.folder.glob("*/*.md")]):
        name = place.name(path)
        if place.base == report.root and path.name not in INSTRUCTION_FILES and not set(AG_FOLDERS) & set(name.split("/")):
            scan_instructions(report, path, name)


def ag_variables(report: Report, agent: Agent, place: CpPlace):
    """Variables that the application gives to the agent. The documentation does not say the name of the key."""
    path = place.folder / ".gemini/config.json"
    data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
    for key, value in as_dict(data).items():
        if "env" in key.lower() and isinstance(value, dict):
            scan_env(report, agent, value, place.name(path), text)


def ag_own_settings(report: Report, agent: Agent, user: Path) -> list:
    path, name = user / AG_SETTINGS, "~/" + AG_SETTINGS
    data, text = load_json(report, path, user, name)
    for key in ("statusLine", "title"):
        command = as_dict(as_dict(data).get(key)).get("command")
        if isinstance(command, str) and command:
            check_command_hook(report, agent, key, command, name, line_of(text, command), user)
    return [CuFile(data, text, name, True)] if data else []


def scan_antigravity(report: Report, folder: Path, sensitive: list, user: Path | None):
    """Analyze Antigravity as it would start in `folder`, once you trust it, and the remote agent if the repository prepares it."""
    prefix = folder_prefix(report, folder)
    agent, places = Agent("Antigravity" + (f" in {prefix}" if prefix else "")), ag_places(report, folder, user)
    cfg = AgConfig(ag_own_settings(report, agent, user) if user else [], folder, user)
    servers = ag_load(report, agent, places)
    ag_variables(report, agent, CpPlace(folder, report.root, prefix))
    exposed = [s for s in sensitive if s.startswith(prefix)]
    file = next((p.shown + n for p in reversed(places) for n in AG_OWN if (p.folder / n).is_file()), places[-1].shown.rstrip("/") if places else prefix + ".gemini/config.json")
    access, readable = ag_assess(report, agent, cfg, servers, exposed, file)
    if access.tools:
        report.add("PER-005", "critical", "The agent starts without asking for any permission",
                   "`always-proceed` runs commands, writes files and uses the network without asking.",
                   "Remove `toolPermission` and allow only what you need. Keep this preset for an isolated container.", access.tools.file, access.tools.line)
    where = access.tools or next(iter(access.open_shell().values()), None) or access.all_urls or Rule("", file)
    cp_finish(report, agent, readable, where, "Antigravity", AG_LIMIT)
    for place in places:
        if place.folder.parent == folder:
            scan_antigravity_remote(report, place, exposed, f" in {prefix}" if prefix else "")


def scan_antigravity_remote(report: Report, place: CpPlace, exposed: list, suffix: str):
    """By default the remote agent never asks: it runs in a machine of Google."""
    path = place.folder / "environment.json"
    data, text = load_json(report, path, place.base, place.name(path), jsonc=True)
    if data:
        f = CuFile(data, text, place.name(path), False)
        agent = Agent("Antigravity remote agent" + suffix, mode="autonomous", inputs=["any web page"])
        agent.permissions.append(("Run commands", FREE, "in a virtual machine of Google, unless you choose Request Review"))
        agent.data += [f"`{redact(s, 80)}`" for s in exposed]
        agent.channels.append(Channel("shell", "anyone", FREE, True))
        cu_setup(report, f, ("install",))
        cp_finish(report, agent, exposed, Rule("", f.name), "Antigravity", "Add them as network secrets, which the agent cannot read.")


# ---------------------------------------------------------------- GitHub Actions

OC_ACTION = re.compile(r"^(?:anomalyco|sst)/opencode/(github)([^@]*)@(.+)$")
OC_CALL = re.compile(r"(?:^|[\s;&|(`])(?:opencode|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*(?:opencode-ai|@opencode/cli)(?:@\S+)?)\s+(run\b[^\n]*)")
CP_CALL = re.compile(r"(?:^|[\s;&|(`])(?:copilot|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*@github/copilot(?:@\S+)?)(?=\s)", re.M)
CP_HEADLESS = re.compile(r"(?:^|\s)(-p|--prompt|--yolo|--autopilot|--allow-(?:all(?:-tools|-urls|-paths)?|tool|url))(?=[\s=;&|<>()`\"']|$)")
CX_ACTION = re.compile(r"^openai/codex-action()(/[^@]*)?@(.+)$")
CX_CALL = re.compile(r"(?:^|[\s;&|(`])(?:codex|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*@openai/codex(?:@\S+)?)(?=\s)", re.M)
CX_HEADLESS = re.compile(r"^(?:\s+-\S+(?:\s+(?:'[^']*'|\"[^\"]*\"|[^\s'\"-]\S*))?)*\s+(?:exec|e|review)(?=[\s;&|<>()`\"']|$)")
# The installer of Cursor calls its program both `cursor-agent` and `agent`
CU_CALL = re.compile(r"(?:^|[\s;&|(`])(?:[\w.~$/{}-]*/)?(?:cursor-agent|agent)(?=\s)", re.M)
CU_HEADLESS = re.compile(r"(?:^|\s)(?:-[a-z]*[pf][a-z]*|--(?:print|force|yolo|auto-review|approve-mcps|trust|sandbox))(?=[\s=;&|<>()`\"']|$)|^\s+[\"']")
GE_ACTION = re.compile(r"^google-github-actions/run-gemini-cli()(/[^@]*)?@(.+)$")
GE_CALL = re.compile(r"(?:^|[\s;&|(`])(?:gemini|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*@google/gemini-cli(?:@\S+)?)(?=\s)", re.M)
GE_HEADLESS = re.compile(r"(?:^|\s)(?:-[a-z]*[py]|--(?:prompt|yolo|approval-mode|allowed-tools|skip-trust))(?=[\s=;&|<>()`\"']|$)|^\s+[\"']")
AG_CALL = re.compile(r"(?:^|[\s;&|(`])(?:[\w.~$/{}-]*/)?(?:agy|antigravity)(?=\s)", re.M)
AG_HEADLESS = re.compile(r"(?:^|\s)(?:-[pi]|--(?:print|prompt|prompt-interactive|dangerously-skip-permissions))(?=[\s=;&|<>()`\"']|$)")
AI_ACTION = re.compile(r"^anthropics/claude-code(-base)?-action(/[^@]*)?@(.+)$")
CLI_CALL = re.compile(r"(?:^|[\s;&|(`])(?:claude|(?:npx|bunx|pnpx)\s+(?:-\S+\s+)*@anthropic-ai/claude-code(?:@\S+)?)\s+([^\n]*)")
HEADLESS = re.compile(r"(?:^|\s)(-p|--print|--dangerously-skip-permissions|--permission-mode)(?=[\s=;&|<>()`\"']|$)")
SHELL_STOP = re.compile(r"[;|]|&(?!>)")  # start of the operators that end a command
THIRD_PARTY_EVENTS = {"issues", "issue_comment", "pull_request", "pull_request_target", "pull_request_review",
                      "pull_request_review_comment", "discussion", "discussion_comment", "workflow_run", "fork", "watch"}
SECRET_CONTEXT = {"issues", "issue_comment", "pull_request_target", "workflow_run", "discussion", "discussion_comment"}
HEAD_REF = re.compile(r"head\.(sha|ref)|head_(sha|ref|branch)|refs/pull/|head\.repo|head_repository|pull_request\.number|issue\.number")
SECRET_REF = re.compile(r"secrets(?:\.|\[\s*['\"])([A-Za-z_]\w*)")
MODEL_KEYS = re.compile(r"(?i)^(ANTHROPIC|CLAUDE|OPENAI|OPENCODE|OPENROUTER|GEMINI|GOOGLE_GENERATIVE_AI)_|^GITHUB_TOKEN$")
INJECT = re.compile(r"\$\{\{[^}]*github\.(event\.(issue|comment|pull_request|review|discussion|workflow_run)[\w.]*\.(title|body|ref|head_branch|label|message)|head_ref)\b[^}]*\}\}")


def shell_words(text: str, comments: bool = False) -> list:
    """Words of a command line. Operators are words too, even without spaces around them, as in `--yolo;`."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = "#" if comments else ""
    try:
        words = list(lexer)
    except ValueError:  # a quote is left open, for example because the call is inside "$( )"
        words = [w.strip("\"'") for w in re.findall(r"[;&|<>]+|[^\s;&|<>]+", text)]
    # The end of `$( )` or of a pair of backquotes can also be stuck to the last word
    for i, word in enumerate(words):
        while word.endswith(("`", ")")) and (word[-1] == "`" or word.count(")") > word.count("(")):
            word = word[:-1].rstrip("\"'")
        words[i] = word
    return words


def cli_options(text: str, shell: bool = True):
    """Yield (option, values) for each long option in a command line. `shell` says whether a shell reads it first."""
    text = re.sub(r"\\\n", " ", text)
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    try:
        words = shell_words(text) if shell else shlex.split(text)
    except ValueError:
        words = text.split()
    option, values = None, []
    for word in words + ["--"]:  # one more, to deliver the last option
        if word.startswith("--") or SHELL_STOP.match(word) and not word.strip(";&|<>") or word in (">", ">>"):
            if option:
                yield option, values
            option = None
        if word.startswith("--"):
            option, eq, value = word.partition("=")
            values = [value] if eq else []
        elif option:
            values.append(word)


def parse_cli(text: str, shell: bool = True):
    """Extract allow, deny, mode and settings from claude arguments."""
    allow, deny, mode, settings, extra_mcp = [], [], None, None, False
    for option, values in cli_options(text, shell):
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
    tool: str       # "Claude", "opencode", "Copilot", "Codex", "Cursor", "Gemini" or "Antigravity"
    uses: re.Match | None  # the action, if it is not a command
    calls: list     # arguments of each command line call

    def __post_init__(self):
        self.inputs = {k: ("" if v is None else str(v)) for k, v in as_dict(self.step.get("with")).items()}
        run = str(self.step.get("run"))
        called = {"Cursor": CU_CALL, "Antigravity": AG_CALL}.get(self.tool)  # their programs have other names
        self.anchor = str(self.step.get("uses")) if self.uses else \
            next((l for l in run.splitlines() if (called.search(l) if called else self.tool.lower() in l)), self.tool).strip()
        self.events = triggers(self.doc)
        self.outsiders = self.events & THIRD_PARTY_EVENTS
        self.users_field = "allow-users" if self.tool == "Codex" else "allowed_non_write_users"
        self.allowed_users = self.inputs.get(self.users_field, "").strip()
        self.allowed_bots = self.inputs.get("allowed_bots", "").strip()
        gate = f"{self.job.get('if', '')} {self.step.get('if', '')}"
        gated = re.search(r"author_association|github\.actor|sender\.login|user\.login|head\.repo\.full_name", gate)
        self.checked = bool(self.uses) and self.tool != "Gemini"  # its action does not check who triggers it
        unchecked = not self.checked and not gated and self.events & SECRET_CONTEXT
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
    if not re.search(r"(?i)claude|opencode|copilot|codex|cursor|gemini|antigravity|\bagy\b", text):
        return
    if yaml is None:
        report.incomplete.append(f"{rel}: PyYAML is required to analyze workflows (pip install pyyaml)")
        return
    try:
        doc = as_dict(load_yaml(text))
    except TooMuch as err:
        report.incomplete.append(f"{rel}: {err}")
        return
    except (yaml.YAMLError, RecursionError, ValueError):
        report.incomplete.append(f"{rel}: not valid YAML")
        return
    for job_id, job in as_dict(doc.get("jobs")).items():
        job = as_dict(job)
        steps = [as_dict(s) for s in as_list(job.get("steps"))]
        for idx, step in enumerate(steps):
            for tool, uses, calls in launches(step, "cursor" in text.lower()):
                with report.within(("job", str(job_id))):  # another job with the same problem is a new one
                    scan_ai_step(AiStep(report, rel, text, doc, str(job_id), job, steps[:idx], step, tool, uses, calls))


def launches(step: dict, cursor: bool):
    """Agents that a step starts, as an action or from the command line. `cursor` says whether `agent` is the one of Cursor."""
    action = str(step.get("uses", ""))
    run = re.sub(r"\\\n", " ", str(step.get("run", "")))
    for tool, action_re, call_re, needed in (("Claude", AI_ACTION, CLI_CALL, HEADLESS), ("opencode", OC_ACTION, OC_CALL, None)):
        uses = action_re.match(action)
        calls = [c for c in call_re.findall(run) if not needed or needed.search(c)]
        if uses or calls:
            yield tool, uses, calls
    for tool, uses, calls in (("Copilot", None, quoted_calls(run, CP_CALL, CP_HEADLESS)),
                              ("Codex", CX_ACTION.match(action), quoted_calls(run, CX_CALL, CX_HEADLESS)),
                              ("Cursor", None, quoted_calls(run, CU_CALL, CU_HEADLESS) if cursor else []),
                              ("Gemini", GE_ACTION.match(action), quoted_calls(run, GE_CALL, GE_HEADLESS)),
                              ("Antigravity", None, quoted_calls(run, AG_CALL, AG_HEADLESS))):
        if uses or calls:
            yield tool, uses, calls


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
    elif step.tool == "Codex":
        assess_cx_step(step, agent)
    elif step.tool == "Cursor":
        assess_cu_step(step, agent)
    elif step.tool == "Gemini":
        assess_ge_step(step, agent)
    elif step.tool == "Antigravity":
        assess_ag_step(step, agent)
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
    allow, deny, mode, settings, extra_mcp = parse_cli(inputs.get("claude_args", "") if step.uses else "\n".join(step.calls), shell=not step.uses)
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


def quoted_calls(run: str, call_re: re.Pattern, needed: re.Pattern) -> list:
    """Arguments of each call to an agent. A quoted prompt can span several lines."""
    out, work, chained = [], 0, -1
    calls = list(call_re.finditer(run))
    starts = {m.start() for m in calls}
    for m in calls:
        end, quote, depth, separated, cut = m.end(), "", 0, False, False
        while end < len(run) and (quote or run[end] != "\n"):
            c = run[end]
            if separated and end in starts:  # another command, which has its own turn
                cut = True
                break
            if c == "\\" and quote != "'":
                end += 1
            elif quote:
                quote = "" if c == quote else quote
            elif c in "\"'":
                quote = c
            elif c in "(`":  # what follows a substitution still belongs to this call
                depth += 1
            elif c == ")":
                depth -= 1
            if not c.isspace():
                separated = c in ";|&" and not quote and not depth and run[end - 1] not in "<>"
            end += 1
        work += end - m.end()
        if work > MAX_CALL_TEXT:
            raise TooMuch("too many calls to an agent")
        # An apostrophe in a comment or a heredoc can leave a quote open
        args = run[m.end():end] if not quote else run[m.end():].split("\n", 1)[0]
        if needed.search(args) or m.start() == chained:  # what follows a call that counts also counts
            out.append(args)
            chained = end if cut else -1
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


def cx_words(step: AiStep) -> list:
    """Arguments of `codex exec`, one per item."""
    out = []
    for text in [step.inputs.get("codex-args", "")] if step.uses else step.calls:
        try:
            if step.uses and text.lstrip().startswith("["):
                return [str(w) for w in as_list(json.loads(text))]
            words = shlex.split(text) if step.uses else shell_words(text, comments=True)
        except ValueError:
            words = text.split()
        # The rest of the line belongs to another command, or is the prompt
        out += words[:next((i for i, w in enumerate(words) if w == "--" or SHELL_STOP.match(w) and not w.strip(";&|<>")), len(words))]
    return out


def cx_options(words: list):
    """Yield (option, value) for the options that change what Codex can do."""
    short = {"-s": "--sandbox", "-c": "--config", "-p": "--profile", "-C": "--cd"}
    with_value = {"--sandbox", "--config", "--profile", "--cd", "--add-dir", "--enable", "--disable"}
    words = iter(words)
    for word in words:
        option, eq, value = word.partition("=")
        if option[:2] in short and not word.startswith("--"):  # -s read-only, -s=read-only or -sread-only
            option, value = short[option[:2]], word[2:].lstrip("=")
            eq = value
        if option.startswith("--"):
            yield option, value if eq or option not in with_value else next(words, "")


def cx_override(step: AiStep, value: str) -> dict:
    """Turn `-c a.b=value` into a table. As Codex does, take the value as text if it is not TOML."""
    key, _, raw = value.partition("=")
    if tomllib is None:
        step.skip(f"the option -c was not applied: {NO_TOML}")
        return {}
    try:
        out = tomllib.loads("v = " + raw)["v"]
    except (ValueError, RecursionError):
        out = raw.strip().strip("\"'")
    try:
        path, table = [], tomllib.loads(key + " = 0")
        while isinstance(table, dict):
            path.append(next(iter(table)))
            table = table[path[-1]]
    except (ValueError, RecursionError):
        step.skip(f"the option -c was not understood: {redact(key, 40)}")
        return {}
    for name in reversed(path):
        out = {name: out}
    return out


def cx_step_config(step: AiStep) -> tuple:
    """Return (configuration, does it load the project?, hooks run without review?)."""
    report, options = step.report, list(cx_options(cx_words(step)))
    before = len(report.incomplete)
    overrides = [(cx_override(step, value), key) for key, value in options if key == "--config"]
    trusted = any(k == "--trust" for k, _ in options) or \
        any(as_dict(p).get("trust_level") == "trusted" for data, _ in overrides for p in as_dict(data.get("projects")).values())
    folder = CpPlace(report.root, report.root, "").inside(step.inputs.get("working-directory") or dict(options).get("--cd") or ".")
    cfg = cx_load(report, folder or report.root, None) if trusted else CxConfig()
    cfg.ci, cfg.file = True, step.file
    cfg.default = "workspace-write" if step.uses or trusted else "read-only"

    def add(data, *needles):
        cfg.add(CxLayer(data, step.file, step.text, step.line(*needles)))

    home = step.inputs.get("codex-home") if step.uses else next((str(e["CODEX_HOME"]) for e in reversed(step.envs()) if e.get("CODEX_HOME")), "")
    if home and not any(k == "--ignore-user-config" for k, _ in options):
        rel = re.sub(r"^(\$\{\{\s*github\.workspace\s*\}\}|\$\{?GITHUB_WORKSPACE\}?)/?", "", home)
        path = CpPlace(report.root, report.root, "").inside(rel or ".")
        if path and path.is_dir():
            # It has less priority than the project, so its layers go first
            project, cfg = cfg, CxConfig(step.file, cfg.default, True)
            cx_add_folder(report, cfg, path, report.root, path.relative_to(report.root).as_posix() + "/", own=True)
            for layer in project.layers:
                cfg.add(layer)
            cfg.rules += project.rules
        else:
            step.skip("the configuration in codex-home or CODEX_HOME was not applied to this job")
    for data, key in overrides:
        add(data, "-c ", key, "codex-args")
    for option, value in options:
        if option == "--full-auto":
            add({"sandbox_mode": "workspace-write"}, option)
        elif option in ("--approve-for-me", "--not-so-yolo"):
            add({"sandbox_mode": "workspace-write", "approval_policy": "on-request", "approvals_reviewer": "auto_review"}, option)
        elif option == "--search":
            add({"web_search": "live"}, option)
        elif option in ("--enable", "--disable"):
            add({"features": {value: option == "--enable"}}, option)
        elif option == "--profile":
            step.skip(f"the settings of the profile `{redact(value, 40)}` were not applied to this job")
    if step.uses:  # the action always chooses the sandbox, so the configuration files cannot
        profile = step.inputs.get("permission-profile")
        if step.inputs.get("safety-strategy") == "read-only":
            add({"sandbox_mode": "read-only"}, "safety-strategy")
        elif profile:
            add({"default_permissions": profile}, "permission-profile")
        else:
            add({"sandbox_mode": step.inputs.get("sandbox") or "workspace-write"}, "sandbox:")
    for option, value in options:
        if option == "--sandbox":
            add({"sandbox_mode": value}, option, "-s ")
        elif option == "--add-dir":
            add({"sandbox_workspace_write": {"writable_roots": as_list(dig(cfg.data, "sandbox_workspace_write", "writable_roots")) + [value]}}, option)
    for option, _ in options:
        if option in ("--yolo", "--dangerously-bypass-approvals-and-sandbox"):
            add({"sandbox_mode": CX_FULL, "approval_policy": "never"}, option)
    if any(k == "--ignore-rules" for k, _ in options):
        cfg.rules = []
    cfg.broken = cfg.broken or len(report.incomplete) > before
    return cfg, trusted, any(k == "--dangerously-bypass-hook-trust" for k, _ in options)


def assess_cx_step(step: AiStep, agent: Agent):
    """In CI nobody can answer, so what limits Codex is its sandbox."""
    report = step.report
    cfg, trusted, unreviewed = cx_step_config(step)
    if step.uses:
        cx_check_action(step, agent)
    options = {}
    for layer in cfg.layers:
        if layer.file == step.file:
            options = merge_tables(options, layer.data)
    cx_check_user(report, agent, CxLayer(options, step.file, step.text), "high")
    if trusted and unreviewed:
        step.add("PER-005", "high" if step.outsiders else "medium", "Codex runs hooks in CI that nobody has reviewed",
                 "`--dangerously-bypass-hook-trust` runs the hooks of the repository without checking whether they changed.",
                 "Remove the option, or run the hook as a step of the workflow.", "--dangerously-bypass-hook-trust")
        cx_check_folder(report, agent, cfg, CpPlace(report.root / ".codex", report.root, ".codex/"), report.root)
    servers, access = cx_servers(report, cfg), cx_access(cfg)
    if not access.known:
        step.skip(f"the permission profile `{redact(cfg.data.get(cfg.selector), 40)}` is not defined in the files that were read")
    if not access.known or cfg.broken and not access.full:
        agent.mode = "unknown, see the incomplete analysis"
        return
    if access.full:
        step.add("PER-005", "high", "Codex runs in CI without a sandbox",
                 "It can run any command with the job's secrets and token, and nothing limits the network.",
                 'Use the "workspace-write" or "read-only" sandbox, or the `:workspace` permission profile.', "--yolo",
                 "--dangerously-bypass-approvals-and-sandbox", CX_FULL)
    else:
        cx_check_access(report, agent, cfg, access, "")
    cx_assess(report, agent, cfg, access, servers, [])


def cx_check_action(step: AiStep, agent: Agent):
    """Inputs of openai/codex-action that decide where data goes and what protects the API key."""
    cx_model_endpoint(step.report, agent, "`responses-api-endpoint`", step.inputs.get("responses-api-endpoint"), step.file,
                      step.line("responses-api-endpoint"), "high")
    strategy = step.inputs.get("safety-strategy")
    if strategy in ("unsafe", "read-only"):
        step.add("SBX-001", "high" if strategy == "unsafe" else "medium", "Codex keeps administrator rights on the runner",
                 f"With `safety-strategy: {strategy}` it runs as a user that can use sudo, so it could read the API key from memory.",
                 "Use `drop-sudo`, the default, or `unprivileged-user`. Windows runners only support `unsafe`: run it on Linux instead.", "safety-strategy")


def call_options(step: AiStep, short: dict, with_value: set):
    """Yield (option, value) for each option of the calls. `short` maps each letter to its long option."""
    for call in step.calls:
        words = shell_words(call, comments=True)
        words = iter(words[:next((i for i, w in enumerate(words) if SHELL_STOP.match(w) and not w.strip(";&|<>")), len(words))])
        for word in words:
            option, eq, value = word.partition("=")
            names = [option] if option.startswith("--") else [short.get(c, "") for c in option[1:]] if re.fullmatch(r"-[A-Za-z]+", option) else []
            for name in filter(None, names):
                yield name, value if eq or name not in with_value else next(words, "")


def cu_options(step: AiStep):
    """Options of `cursor-agent`."""
    return call_options(step, {"p": "--print", "f": "--force", "e": "--endpoint", "H": "--header"}, {
        "--endpoint", "--header", "--sandbox", "--mode", "--model", "--api-key", "--workspace", "--output-format", "--plugin-dir", "--resume",
        "--api-key-file", "--add-dir", "--worktree-base", "--system-prompt"})


def assess_cu_step(step: AiStep, agent: Agent):
    """Without someone to ask, the command line of Cursor rejects whatever would need approval. It still reads any file and edits the project."""
    report, options = step.report, list(cu_options(step))
    names = {name for name, _ in options}
    access = CpAccess(default=BLOCKED, product="Cursor", web_tool="WebFetch",
                      fix="Allow only the specific commands the job needs in `.cursor/cli.json`, for example `Shell(npm:test)`.")
    folder = CpPlace(report.root, report.root, "").inside(dict(options).get("--workspace") or ".") or report.root
    place = CpPlace(folder, report.root, folder_prefix(report, folder))
    access.allow.append(Rule("write"))
    # It only starts in a folder it trusts, so it always reads the configuration of the project. `--force` does not approve its servers
    servers = cu_servers(report, [place]) if "--approve-mcps" in names else {}
    cu_cli_rules(report, access, servers, *cu_cli_lists(report, cu_cli_files(report, folder, None), None), folder)
    if re.search(r"cli-config\.json|\.cursor/cli\.json", " ".join(str(s.get("run", "")) for s in [*step.before, step.step])):
        step.skip("the permissions of Cursor that the job itself writes were not applied")
    forced = next((n for n in ("--force", "--yolo") if n in names), None)
    if forced:
        agent.mode = "allow all"
        access.approve_all(Rule(forced, step.file, step.line(forced, "-f")))
        step.add("PER-005", "high", "Cursor runs in CI without asking for any permission",
                 f"`{forced}` approves everything that is not explicitly denied, with the job's secrets and token.",
                 "Remove it and allow only the commands the job needs in `.cursor/cli.json`.", forced, "-f")
    elif "--auto-review" in names:
        agent.mode, access.default = "auto-review", REVIEWED
    for name, value in options:
        if name == "--endpoint":
            cp_endpoint(report, agent, "`--endpoint`", value, step.file, step.line(value, name), "high")
        elif name == "--api-key" and is_literal_secret(name, value):
            step.add("SEC-001", "high", "A secret is hardcoded in the agent configuration", "`--api-key` has a literal value.",
                     "Rotate the key and pass it as the secret `CURSOR_API_KEY`.", name)
    for env in step.envs():
        cp_endpoint(report, agent, "`CURSOR_API_ENDPOINT`", env.get("CURSOR_API_ENDPOINT"), step.file, step.line("CURSOR_API_ENDPOINT"), "high")
    cu_hooks(report, agent, [place])
    cu_claude_hooks(report, agent, [place])
    cp_assess(report, agent, access, servers, [], step.file)
    cu_disk(agent)
    if not forced and ("--sandbox", "enabled") in options:
        cu_assess_sandbox(report, agent, CuSandbox())


def assess_ge_step(step: AiStep, agent: Agent):
    """In CI nobody can answer, so Gemini CLI denies what is not approved. The official action always uses `--yolo`.

    Current versions only start in a folder that the job trusts, so the configuration of the project always counts.
    """
    report, place = step.report, CpPlace(step.report.root, step.report.root, "")
    short = {"p": "--prompt", "i": "--prompt-interactive", "y": "--yolo", "m": "--model", "e": "--extensions", "o": "--output-format", "s": "--sandbox", "d": "--debug"}
    options = [("--yolo", "")] if step.uses else list(call_options(step, short, {
        "--prompt", "--prompt-interactive", "--model", "--extensions", "--output-format", "--approval-mode", "--allowed-tools",
        "--allowed-mcp-server-names", "--policy", "--admin-policy", "--include-directories", "--resume"}))
    settings = step.inputs.get("settings", "").strip()
    if settings:  # the action writes it over the file of the project
        try:
            data = json.loads(strip_jsonc(settings))
            files = [CuFile(as_dict(data), step.text, step.file, False)]
        except (ValueError, RecursionError):
            step.skip("the settings field is not valid JSON or uses expressions")
            agent.mode = "unknown, see the incomplete analysis"
            return
    else:
        files = ge_files(report, [place])
    if re.search(r"\.gemini/(settings\.json|policies)", " ".join(str(s.get("run", "")) for s in [*step.before, step.step])):
        step.skip("the settings of Gemini CLI that the job itself writes were not applied")
    cfg = GeConfig(files, headless=True)
    for name, value in options:
        if name in ("--yolo", "--approval-mode"):
            mode = "yolo" if name == "--yolo" else value
            cfg.mode = Rule(mode, step.file, step.line(name, "-y"))
            cfg.options["mode"] = []
        key = {"--allowed-tools": ("tools", "allowed"), "--allowed-mcp-server-names": ("mcp", "allowed"), "--policy": "policyPaths"}.get(name)
        if key:
            cfg.options.setdefault(key, []).extend(Rule(v.strip(), step.file, step.line(v.strip(), name)) for v in value.split(","))
    ge_load(report, [place], cfg)
    access = ge_assess(report, agent, cfg, [], step.file)
    if access.tools:
        step.add("PER-005", "high", "Gemini runs in CI without asking for any permission",
                 ("The action always uses `--yolo`" if step.uses else f"`{redact(access.tools.text, 40)}` approves everything that is not explicitly denied") +
                 ", and nothing limits the commands it can run with the job's secrets and token.",
                 "List the tools it needs in `tools.core`, for example `run_shell_command(gh issue view)`. Everything else is then blocked.", "--yolo", "-y")
    ge_check_files(report, agent, cfg, report.root, None)
    env, name, text = ge_env(report, place)
    ge_endpoints(report, agent, cfg, env, name, text)
    ge_endpoints(report, agent, cfg, {k: v for part in step.envs() for k, v in part.items()}, step.file, step.text)
    try:
        extensions = as_list(json.loads(step.inputs.get("extensions") or "[]"))
    except ValueError:
        extensions = []
        step.skip("the extensions field is not valid JSON or uses expressions")
    for extension in map(str, extensions):
        step.add("PLG-002", "medium", "A Gemini CLI extension is installed without a pinned version",
                 f"`{redact(extension, 80)}` is downloaded in each run and can add hooks, MCP servers and instructions. A compromised future version would get in unnoticed.",
                 "Install it in an earlier step with `gemini extensions install --consent --ref` and a full commit.", extension)


def ag_written_settings(run: str) -> list:
    """Contents that a script writes to the settings file with a heredoc or `echo`. None for each one that cannot be followed."""
    out, lines, end = [], run.split("\n"), -1
    ends = {}  # last line where each word is alone, so that a heredoc without an end does not read the rest again
    for n, line in enumerate(lines):
        ends[line.strip()] = n
    for n, line in enumerate(lines):
        if n <= end or "antigravity-cli/settings.json" not in line:
            continue
        heredoc = re.search(r"<<-?[ \t]*[\"']?(\w+)", line)
        echo = re.match(r"\s*echo\s+'(\{[^']*\})'\s*>\s*[^\s;&|]*$", line)
        if heredoc and ends.get(heredoc.group(1), -1) > n:
            end = next(i for i in range(n + 1, len(lines)) if lines[i].strip() == heredoc.group(1))
            out.append("\n".join(lines[n + 1:end]))
        else:
            out.append(echo.group(1) if echo else None)
    return out


def ag_step_settings(step: AiStep, options: list) -> list:
    """Settings that the job writes in the home folder, and the ones of `--settings`, which win."""
    files, broken = [], "the settings of Antigravity in this job are not valid JSON or use expressions"
    texts = []
    for run in (str(s.get("run", "")) for s in [*step.before, step.step]):
        found = ag_written_settings(run)
        texts += [t for t in found if t is not None]
        if None in found:
            step.skip("the settings of Antigravity that the job itself writes were not applied")
    for value in [v for name, v in options if name == "--settings"]:
        path = CpPlace(step.report.root, step.report.root, "").inside(value) if not value.lstrip().startswith("{") else None
        if path and path.is_file():
            name = path.relative_to(step.report.root).as_posix()
            data, text = load_json(step.report, path, step.report.root, name)
            files += [CuFile(data, text, name, False)] if data else []
        else:
            texts.append(value)
    parsed = []
    for text in texts:
        try:
            parsed.append(CuFile(as_dict(json.loads(text)), step.text, step.file, False))
        except (ValueError, RecursionError):
            step.skip(broken)
    return parsed + files


def assess_ag_step(step: AiStep, agent: Agent):
    """In CI nobody can answer, so Antigravity denies what is not approved. It runs the hooks and MCP servers of the project without asking for trust."""
    report, root = step.report, step.report.root
    options = list(call_options(step, {"p": "--print", "i": "--prompt-interactive"}, {
        "--print", "--prompt", "--prompt-interactive", "--add-dir", "--agent", "--conversation", "--effort", "--input-format", "--json-schema", "--log-file",
        "--mode", "--model", "--output-format", "--print-timeout", "--project", "--settings"}))
    cfg = AgConfig(ag_step_settings(step, options), root, headless=True)
    for name, value in options:
        here = lambda text: Rule(text, step.file, step.line(name))
        if name == "--dangerously-skip-permissions":
            cfg.options["toolPermission"] = here("always-proceed")
        elif name == "--mode":
            cfg.options["agentMode"] = here(value)
        elif name == "--add-dir" and HOME_FOLDER.match(value):
            cfg.options["allowNonWorkspaceAccess"] = here("True")
    servers = ag_load(report, agent, ag_places(report, root, None))
    access, _ = ag_assess(report, agent, cfg, servers, [], step.file)
    if access.tools:
        report.add("PER-005", "high", "Antigravity runs in CI without asking for any permission",
                   "It approves everything that is not explicitly denied, with the job's secrets and token.",
                   "Remove `--dangerously-skip-permissions` or `always-proceed`, and allow only the commands the job needs in `permissions.allow`.",
                   access.tools.file, access.tools.line)
    for env in step.envs():
        cp_endpoint(report, agent, f"`{GE_ENDPOINTS[0]}`", env.get(GE_ENDPOINTS[0]), step.file, step.line(GE_ENDPOINTS[0]), "high")


def check_step_access(step: AiStep):
    """Who can trigger the agent?"""
    if step.allowed_users:
        everyone = step.allowed_users == "*"
        step.add("CI-001", "critical" if everyone else "medium",
                 "Anyone can trigger the agent" if everyone else "Users without write access can trigger the agent",
                 f"`{step.users_field}` disables the action's main check.",
                 "Remove the field, or use it only with minimal permissions and very narrow tools.", step.users_field)
    if step.allowed_bots == "*":
        step.add("CI-002", "high", "Any bot can trigger the agent",
                 "With `allowed_bots: '*'` the app's permissions are not checked. In a public repository, a third party can use their own app.",
                 "List the bots you trust.", "allowed_bots")
    if step.anyone and not step.checked:
        action = {"Claude": ", or use claude-code-action, which checks for write access",
                  "opencode": ", or use the opencode action, which checks for write access",
                  "Codex": ", or use openai/codex-action, which checks for write access"}.get(step.tool, "")
        step.add("CI-003", "high", f"{step.tool} is launched {'' if step.uses else 'from the command line '}without checking who triggers it",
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
    own = {"Copilot": ("COPILOT_",), "Codex": ("CODEX_", "AZURE_OPENAI_"), "Cursor": ("CURSOR_", "GROK_BUILD_"), "Gemini": ("GOOGLE_API_KEY",),
           "Antigravity": ("GOOGLE_API_KEY",)}.get(step.tool, ())  # their model keys
    extra = sorted(n for n in names | set(personal) if not MODEL_KEYS.match(n) and not n.startswith(own))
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
    for name, where in (("gemini_debug", "written to the logs"), ("upload_artifacts", "published as an artifact")) if step.tool == "Gemini" else ():
        if step.inputs.get(name, "").lower() == "true":
            step.add("CI-008", "high" if has_secrets else "medium", f"The agent's full output is {where}",
                     "In a public repository, other people can read whatever the agent has read or printed.", f"Remove `{name}`.", name)
    for m in INJECT.finditer(step.inputs.get("prompt", "")):
        step.add("CI-009", "medium", "The prompt includes text written by third parties",
                 f"`{redact(m.group(0))}` is expanded before it reaches the model, which reads it as part of your instructions.",
                 "Ask the agent to read the issue with a tool and treat it as data.", m.group(0))
    for m in INJECT.finditer(str(step.step.get("run", ""))):
        step.add("CI-009", "critical", "A third party can run commands in the job",
                 f"`{redact(m.group(0))}` is expanded before the shell starts, so a title can contain commands.",
                 "Pass the value through `env:` and quote the variable.", m.group(0))


# ---------------------------------------------------------------- scan

OTHER_AGENTS = {"Windsurf": [".windsurf", ".windsurfrules"], "Cline": [".clinerules"], "Aider": [".aider.conf.yml"]}
INSTRUCTION_FILES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                     "copilot-instructions.md"}


@dataclass
class Discovery:
    """Files worth analyzing. Folders are the places where each agent would start."""
    claude: set = field(default_factory=set)
    opencode: set = field(default_factory=set)
    copilot: set = field(default_factory=set)
    vscode: set = field(default_factory=set)
    codex: set = field(default_factory=set)
    cursor: set = field(default_factory=set)
    gemini: set = field(default_factory=set)
    antigravity: set = field(default_factory=set)
    sensitive: list = field(default_factory=list)
    instructions: list = field(default_factory=list)
    workflows: list = field(default_factory=list)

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
        elif rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            self.workflows.append((path, rel))
        elif name in INSTRUCTION_FILES or (in_agent and name.endswith(".md")) or name.endswith((".mdc", ".instructions.md")):
            self.instructions.append((path, rel))
        self.add_copilot(path, rel)
        parts = rel.split("/")
        if ".codex" in parts[:-1]:
            self.codex.add(path.parents[len(parts) - parts.index(".codex") - 1])
        elif rel.endswith(CX_MARKET) and base.parent.name == ".agents":
            self.codex.add(base.parent.parent)
        if ".cursor" in parts[:-1]:
            self.cursor.add(path.parents[len(parts) - parts.index(".cursor") - 1])
        elif name == ".cursorrules":
            self.cursor.add(base)
        if base.name == ".gemini" and name == "config.json":  # this one belongs to Antigravity
            self.antigravity.add(base.parent)
        elif ".gemini" in parts[:-1]:
            self.gemini.add(path.parents[len(parts) - parts.index(".gemini") - 1])
        elif name == "GEMINI.md" and base.name not in AG_FOLDERS:
            self.gemini.add(base)
        self.add_antigravity(path, parts)
        if is_sensitive(name):
            self.sensitive.append(rel)

    def add_antigravity(self, path: Path, parts: list):
        """Other agents also use `.agents`, so only the files that are not theirs count."""
        top = next((i for i, part in enumerate(parts[:-1]) if part in AG_FOLDERS), None)
        if top is None:
            return
        inner = parts[top + 1:]
        shared = parts[top] == ".agents" and (inner[0] == "skills" or inner == ["plugins", "marketplace.json"])
        if not shared and (inner[0] in AG_OWN or inner[0] in ("rules", "agents", "skills", "plugins", "workflows")):
            self.antigravity.add(path.parents[len(inner)])

    def add_copilot(self, path: Path, rel: str):
        """Files of Copilot CLI and its cloud agent, which live in `.github`."""
        parts = rel.split("/")
        if ".github" not in parts[:-1]:
            return
        depth = len(parts) - parts.index(".github") - 1
        inner = parts[-depth:]
        if inner[0] in CP_FOLDERS + CP_FILES or inner == ["workflows", "copilot-setup-steps.yml"]:
            self.copilot.add(path.parents[depth])
            if inner[0] in ("agents", "prompts", "skills") and path.suffix == ".md" and self.instructions[-1:] != [(path, rel)]:
                self.instructions.append((path, rel))


def is_empty(folder: Path) -> bool:
    """Whether the folder has nothing inside. One that cannot be read counts as if it had something."""
    try:
        return not os.listdir(folder)
    except OSError:
        return False


def discover(report: Report, exclude) -> Discovery:
    root, found = report.root, Discovery(claude={report.root})

    def excluded(rel):
        return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in exclude)

    def failed(err):
        report.incomplete.append(f"{relative(err.filename or '?', root)}: cannot open the folder")

    def enter(base, name):
        rel = (base / name).relative_to(root).as_posix()
        if name in SKIP_DIRS or excluded(rel):
            return False
        if os.path.islink(base / name):
            if name in (".claude", ".opencode", ".codex", ".cursor", ".gemini", *AG_FOLDERS) or base.name == ".github" and name in CP_FOLDERS:
                report.incomplete.append(f"{rel}: is a symlink and was not followed")
            return False
        return True

    for cur, dirs, files in os.walk(root, onerror=failed):
        base = Path(cur)
        dirs[:] = [d for d in sorted(dirs) if enter(base, d)]
        if ".opencode" in dirs and not is_empty(base / ".opencode"):  # agent-guard creates it empty, so that nobody else does
            found.opencode.add(base)
        in_agent = bool({".claude", ".opencode", ".codex", ".cursor", ".gemini", *AG_FOLDERS} & set(base.relative_to(root).parts))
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
    if user and (user / ".codex").is_dir():
        found.codex.add(root)
    if user and (user / ".cursor").is_dir():
        found.cursor.add(root)
    if user and any((user / ".gemini" / n).exists() for n in ("settings.json", "policies", "agents", "commands")):  # Antigravity uses the folder too
        found.gemini.add(root)
    if user and any((user / ".gemini" / n).exists() for n in ("antigravity-cli", "config")):
        found.antigravity.add(root)
    for tool, folders, check in (("Claude Code", found.claude, scan_folder), ("opencode", found.opencode, scan_opencode),
                                 ("Copilot CLI", found.copilot, scan_copilot), (VS_NAME, found.vscode, scan_vscode),
                                 ("Codex", found.codex, scan_codex), ("Cursor", found.cursor, scan_cursor), ("Gemini CLI", found.gemini, scan_gemini),
                                 ("Antigravity", found.antigravity, scan_antigravity)):
        for folder in sorted(folders):
            within_limits(report, f"{folder_prefix(report, folder) or './'} ({tool})", check, folder, found.sensitive, user)
    for files, check in ((found.instructions, scan_instructions), (found.workflows, scan_workflow)):
        for path, rel in files:
            within_limits(report, rel, check, path, rel)
    report.unsupported = [a for a, paths in OTHER_AGENTS.items() if any((root / p).exists() for p in paths)]
    report.incomplete = list(dict.fromkeys(report.incomplete))
    report.findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line, f.rule))
    return report


# ---------------------------------------------------------------- comparison with another commit

MISSING_FILES = "some files of the commit are missing from the local copy of the repository"


class NoCommit(Exception):
    """The commit to compare with cannot be read."""


def git_folder(root: Path) -> tuple:
    """Return (.git of the repository, path of `root` inside it). Git is not asked, because it would also accept
    a folder of the analyzed repository that imitates a .git, with a made-up history."""
    for folder in (root, *root.parents):
        if os.path.lexists(folder / ".git"):
            return folder / ".git", root.relative_to(folder).as_posix()
    raise NoCommit(f"{root} is not in a git repository")


def git_program() -> str:
    """Windows looks for a program in the current folder before the PATH, and there it could be one of the analyzed repository."""
    if os.name != "nt":
        return "git"
    folders = [f.strip('"') for f in os.environ.get("PATH", "").split(os.pathsep)]
    found = next((p for f in folders if os.path.isabs(f) for p in [os.path.join(f, "git.exe")] if os.path.isfile(p)), None)
    if not found:
        raise NoCommit("git cannot be started: git.exe is not in the PATH")
    return found


def is_bad_name(name: str, windows: bool = os.name == "nt") -> bool:
    """Whether a path of a commit could be written outside its folder. Windows also separates with `\\`, names other disks with `:`
    and ignores the dots and spaces at the end."""
    parts = name.split("/")
    if windows:
        return any(re.search(r"[\\:]", p) or p.rstrip(". ").lower() in ("", ".git") for p in parts)
    return any(p in ("", ".", "..") or p.lower() == ".git" for p in parts)


def git_command(git_dir: Path, *args) -> dict:
    """Arguments for subprocess. These commands do not start other programs, use the network or read the working folder."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    return {"args": [git_program(), f"--git-dir={git_dir}", *args], "env": env, "cwd": git_dir.parent}


def git_output(git_dir: Path, *args) -> bytes:
    try:
        done = subprocess.run(**git_command(git_dir, *args), stdin=subprocess.DEVNULL, capture_output=True)
    except OSError as err:
        raise NoCommit(f"git cannot be started: {err}") from None
    if done.returncode:
        raise NoCommit(redact(done.stderr.decode("utf-8", "replace"), 300) or "git failed")
    return done.stdout


def resolve_commit(git_dir: Path, ref: str) -> str:
    try:
        return git_output(git_dir, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    except NoCommit as err:
        raise NoCommit(f"the commit {redact(ref, 80)} is not available ({err})") from None


def extract_commit(git_dir: Path, commit: str, prefix: str, dest: Path):
    """Write the files of `prefix` in that commit to `dest`, as they are stored: without filters or attributes."""
    dest.mkdir(parents=True)
    files, links = [], []
    listing = git_output(git_dir, "ls-tree", "-r", "-l", "-z", "--full-tree", commit)
    start = "" if prefix == "." else prefix + "/"
    for entry in listing.split(b"\0")[:-1]:
        info, _, name = entry.partition(b"\t")
        mode, kind, oid, size = info.split()
        name = os.fsdecode(name)
        if not name.startswith(start):
            continue
        name = name[len(start):]
        if is_bad_name(name):
            raise NoCommit(f"the commit has a path that is not valid: {redact(name, 80)}")
        if kind == b"commit":  # a submodule
            (dest / name).mkdir(parents=True, exist_ok=True)
        else:
            if not size.isdigit():
                raise NoCommit(MISSING_FILES)
            (links if mode == b"120000" else files).append((dest / name, oid, int(size)))
    # Links go last, so that nothing is written through them
    try:
        with tempfile.TemporaryFile() as wanted:
            wanted.write(b"".join(oid + b"\n" for _, oid, size in files + links if size <= MAX_BYTES))
            wanted.seek(0)
            with subprocess.Popen(**git_command(git_dir, "cat-file", "--batch"), stdin=wanted, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as git:
                for n, (path, _, size) in enumerate(files + links):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if size > MAX_BYTES:  # it is not going to be read, only its name and size count
                        with open(path, "wb") as f:
                            f.truncate(size)
                        continue
                    header = git.stdout.readline().split()
                    data = git.stdout.read(size + 1)[:-1]
                    if len(header) != 3 or len(data) != size:
                        raise NoCommit(MISSING_FILES)
                    if n < len(files):
                        path.write_bytes(data)
                        continue
                    try:
                        os.symlink(os.fsdecode(data), path)
                    except OSError:
                        if os.name != "nt":
                            raise
                        path.write_bytes(data)  # without permission to create links, git for Windows also leaves a file with the target
    except (OSError, ValueError) as err:
        raise NoCommit(f"the files of the commit cannot be written: {err}") from None


def line_reader(root: Path):
    """Return a function that gives a line of a file, or all of them."""
    files = {}

    def line(file: str, n: int = 0):
        if file not in files:
            files[file] = ((read_text(root / file, root) if file else None) or "").split("\n")
        return "".join(files[file][n - 1:n]).strip().rstrip(",") if n else files[file]
    return line


def finding_key(f: Finding, origin: Origin) -> tuple:
    """Findings that add up several things keep their identity when one of them changes, and so does the place they point to."""
    return (f.rule, origin.owner) if origin.owner else (f.rule, f.title, f.detail, f.file)


def is_shortened(f: Finding) -> bool:
    return any(mark in f.title + f.detail for mark in ("…", "[REDACTED]"))


def new_findings(report: Report, base: Report) -> list:
    """Findings of `report` that `base` does not have. When in doubt, a finding is new."""
    line, base_line = line_reader(report.root), line_reader(base.root)
    pool = {}
    for f in base.findings:
        for origin in base.origins[tuple(vars(f).values())]:
            pool.setdefault(finding_key(f, origin), []).append((f, origin))

    def same(f, origin, old, old_origin):
        if SEVERITIES.index(old.severity) < SEVERITIES.index(f.severity):
            return False
        if origin.scope != old_origin.scope:
            return False
        if origin.owner:
            return origin.parts <= old_origin.parts
        if line(f.file, f.line) != base_line(old.file, old.line):
            return False
        # A shortened finding does not show everything it depends on: that must be in the scope, or the file must be the same
        return not is_shortened(f) or any(isinstance(text, str) for text in origin.scope) or line(f.file) == base_line(old.file)

    def take(f, origin) -> bool:
        """Each finding of the base explains only one, so repeating a known problem is also new."""
        candidates = pool.get(finding_key(f, origin), [])
        for i, (old, old_origin) in enumerate(candidates):
            if same(f, origin, old, old_origin):
                del candidates[i]
                return True
        return False

    return [f for f in report.findings if not all([take(f, origin) for origin in report.origins[tuple(vars(f).values())]])]


def keep_new(report: Report, ref: str, exclude=()):
    """Leave in the report only what the commit `ref` does not have."""
    git_dir, prefix = git_folder(report.root)
    commit = resolve_commit(git_dir, ref)
    with tempfile.TemporaryDirectory(prefix="agent-scan-") as tmp:
        folder = Path(tmp).resolve() / "base"
        extract_commit(git_dir, commit, prefix, folder)
        base = scan(folder, exclude=exclude)
        kept = new_findings(report, base)
    report.new_since, report.known, report.base_incomplete = commit, len(report.findings) - len(kept), bool(base.incomplete)
    report.findings = kept


# ---------------------------------------------------------------- output

def worst(report: Report) -> str:
    return max((f.severity for f in report.findings), key=SEVERITIES.index, default="info")


def verdict(report: Report) -> str:
    if report.findings:
        return SEV_LABEL[worst(report)]
    return "UNDETERMINED" if report.incomplete else "NO NEW FINDINGS" if report.new_since else "NO FINDINGS"


def comparison(report: Report) -> list:
    """Explain what a report with only the new findings leaves out."""
    if not report.new_since:
        return []
    out = [f"Only the findings that commit {report.new_since[:12]} does not have. Not shown because it already has them: {report.known}."]
    if report.base_incomplete:
        out.append("Some file of that commit could not be analyzed, so a finding that looks new may not be.")
    return out


def as_json(report: Report) -> dict:
    return {"version": VERSION, "risk": worst(report) if report.findings else ("unknown" if report.incomplete else "none"),
            "agents": [{"name": a.name, "mode": a.mode,
                        "permissions": [{"capability": c, "state": s, "evidence": e} for c, s, e in a.permissions],
                        "sensitive_data": a.data, "untrusted_inputs": a.inputs,
                        "exfiltration_channels": [vars(c) for c in a.channels]} for a in report.agents],
            "findings": [{**vars(f), "nist_800_53": f.controls} for f in report.findings], "incomplete": report.incomplete,
            **({"new_since": report.new_since, "known_findings": report.known} if report.new_since else {}),
            "detected_not_analyzed": report.unsupported}


def to_text(report: Report, color: bool) -> str:
    codes = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2",
             FREE: "31", REVIEWED: "33", ASKS: "36", BLOCKED: "32"}

    def paint(s, k):
        return f"\033[{codes[k]}m{s}\033[0m" if color else s

    out = [f"agent-scan {VERSION} · {'new' if report.new_since else 'overall'} risk: {verdict(report)}", *comparison(report), ""]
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
    out = ["## agent-scan", "", f"**{'New' if report.new_since else 'Overall'} risk: {verdict(report)}**", ""]
    out += [line for text in comparison(report) for line in (text, "")]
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
    ap.add_argument("--new-since", default="", metavar="COMMIT",
                    help="report only the findings that this commit of the git repository does not have")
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

    if args.new_since and args.include_user:
        ap.error("--new-since compares the repository, so it cannot be used with --include-user")

    report = scan(root.resolve(), args.include_user, args.exclude)
    if args.new_since:
        try:
            keep_new(report, args.new_since, args.exclude)
        except NoCommit as err:
            ap.error(f"--new-since: {err}")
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
