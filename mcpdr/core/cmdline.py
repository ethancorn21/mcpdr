from __future__ import annotations

import re

_TOKEN = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|(\S+)")
_EXECUTABLE_SUFFIXES = (".exe", ".cmd", ".bat")
_VERSIONED_PYTHON = re.compile(r"python[0-9][0-9.]*w?|pythonw")

SCRIPT_RUNTIMES = frozenset(
    ("python", "node", "tsx", "ts-node", "uv", "bun", "deno", "bash", "sh", "zsh", "pwsh", "powershell")
)
REGISTRY_RUNNERS = frozenset(("npx", "uvx", "pipx", "bunx", "pnpx"))
CONTAINER_RUNTIMES = frozenset(("docker", "podman", "nerdctl"))
KNOWN_LAUNCHERS = SCRIPT_RUNTIMES | REGISTRY_RUNNERS | CONTAINER_RUNTIMES | {"npm", "pnpm", "yarn", "cmd", "env", "go"}

_SCRIPT_FILE = re.compile(r"\.(?:py|js|ts|mjs|cjs|tsx|sh|ps1)$", re.IGNORECASE)
_LOCAL_PATH = re.compile(r"^\.{1,2}[/\\]|^~[/\\]|^/Users/|^/home/|^[A-Za-z]:[/\\]Users[/\\]", re.IGNORECASE)
_URL = re.compile(r"^[a-z][a-z0-9+.-]+://", re.IGNORECASE)


def split_command_line(text: str) -> list[str]:
    tokens = []
    for quoted, single, bare in _TOKEN.findall(text):
        tokens.append(quoted or single or bare.strip("\"'"))
    return [token for token in tokens if token]


def program_name(token: str) -> str:
    name = re.split(r"[/\\]", token.strip("\"' "))[-1].lower()
    for suffix in _EXECUTABLE_SUFFIXES:
        name = name.removesuffix(suffix)
    return "python" if _VERSIONED_PYTHON.fullmatch(name) else name


def effective_tokens(command: str | None, args: list[str]) -> list[str]:
    tokens = [token for token in [command or "", *args] if token]
    while tokens:
        head = program_name(tokens[0])
        if head == "cmd" and len(tokens) > 2 and tokens[1].lower() in ("/c", "/k"):
            tokens = tokens[2:]
        elif head in ("env", "sudo", "exec"):
            tokens = tokens[1:]
            while tokens and (tokens[0].startswith("-") or re.match(r"[A-Za-z_]\w*=", tokens[0])):
                tokens = tokens[1:]
        else:
            break
        if len(tokens) == 1 and " " in tokens[0]:
            tokens = split_command_line(tokens[0])
    return tokens


def local_script(tokens: list[str]) -> str | None:
    if not tokens or any("@modelcontextprotocol" in token for token in tokens):
        return None
    if _SCRIPT_FILE.search(tokens[0]) and not _URL.match(tokens[0]):
        return tokens[0]
    if program_name(tokens[0]) not in SCRIPT_RUNTIMES:
        return None
    if program_name(tokens[0]) == "uv" and tokens[1:3] == ["tool", "run"]:
        return None
    if program_name(tokens[0]) == "bun" and tokens[1:2] == ["x"]:
        return None
    local = [token for token in tokens[1:] if not _URL.match(token)]
    for token in local:
        if _SCRIPT_FILE.search(token):
            return token
    for token in local:
        if _LOCAL_PATH.search(token.partition("=")[2] if token.startswith("--") and "=" in token else token):
            return token
    return None
