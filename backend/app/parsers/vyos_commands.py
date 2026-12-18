"""Tokenize native and set-form VyOS configuration and identify chains."""
import re
import shlex


Command = tuple[int, str, str, bool]
RuleKey = tuple[str, str, int]
ChainKey = tuple[str, str]


def _unquote(value: str) -> str:
    return value.strip().strip("'").strip('"')


def _tokens(value: str) -> list[str]:
    try:
        return shlex.split(value, posix=True)
    except ValueError:
        return value.split()


def _configuration_commands(config: str) -> list[Command]:
    """Normalize native brace output and ``show configuration commands``."""
    commands: list[Command] = []
    stack: list[list[str]] = []
    for number, raw in enumerate(config.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "//")):
            continue
        if line.startswith("set "):
            commands.append((number, line, raw, False))
            continue
        while line.startswith("}"):
            if stack:
                stack.pop()
            line = line[1:].strip()
        if not line:
            continue
        if line.endswith("{"):
            segment = _tokens(line[:-1].strip())
            if segment:
                stack.append(segment)
                path = [token for part in stack for token in part]
                commands.append((number, "set " + " ".join(path), raw, True))
            continue
        path = [token for part in stack for token in part]
        commands.append((number, "set " + " ".join(path + _tokens(line)), raw, False))
    return commands


def _rule_path(line: str) -> tuple[str, str, int, str, bool] | None:
    custom = re.match(
        r"set firewall (?:(ipv4|ipv6) )?(name|ipv6-name) (\S+) rule (\d+)(?: (.+))?$", line
    )
    if custom:
        family = custom.group(1) or ("ipv6" if custom.group(2) == "ipv6-name" else "ipv4")
        return family, _unquote(custom.group(3)), int(custom.group(4)), custom.group(5) or "", False
    base = re.match(
        r"set firewall (?:(ipv4|ipv6) )?(forward|input|output) filter rule (\d+)(?: (.+))?$", line
    )
    if base:
        return base.group(1) or "ipv4", f"base-{base.group(2)}", int(base.group(3)), base.group(4) or "", True
    return None


def _chain_path(line: str, setting: str) -> tuple[str, str, str] | None:
    custom = re.match(
        rf"set firewall (?:(ipv4|ipv6) )?(name|ipv6-name) (\S+) {setting} (.+)$", line
    )
    if custom:
        family = custom.group(1) or ("ipv6" if custom.group(2) == "ipv6-name" else "ipv4")
        return family, _unquote(custom.group(3)), _unquote(custom.group(4))
    base = re.match(
        rf"set firewall (?:(ipv4|ipv6) )?(forward|input|output) filter {setting} (.+)$", line
    )
    if base:
        return base.group(1) or "ipv4", f"base-{base.group(2)}", _unquote(base.group(3))
    return None
