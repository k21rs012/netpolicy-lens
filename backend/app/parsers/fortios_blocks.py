"""Read FortiOS config/edit blocks while retaining source locations."""
import re
from collections import defaultdict
from dataclasses import dataclass, field

from ..models import ParserWarning


def _values(raw: str) -> list[str]:
    return [a or b for a, b in re.findall(r'"([^"]+)"|(\S+)', raw)]


@dataclass
class Block:
    section: str
    name: str
    line_start: int
    raw_start: str
    line_end: int = 0
    raw_lines: list[str] = field(default_factory=list)
    values: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))


def parse_blocks(lines: list[str], parser_id: str) -> tuple[list[Block], list[ParserWarning]]:
    section = ""
    block: Block | None = None
    stack: list[tuple[str, Block | None]] = []
    blocks: list[Block] = []
    warnings: list[ParserWarning] = []
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if match := re.match(r"config\s+(.+)", line):
            stack.append((section, block))
            section = match.group(1)
            if section != "ipv6" or stack[-1][0] != "system interface":
                block = None
            continue
        if match := re.match(r"edit\s+(.+)", line):
            name = match.group(1).strip('"')
            block = Block(section=section, name=name, line_start=number, line_end=number,
                          raw_start=raw, raw_lines=[raw])
            blocks.append(block)
            continue
        if line == "next":
            if block:
                block.raw_lines.append(raw); block.line_end = number
            block = None
            continue
        if line == "end":
            section, block = stack.pop() if stack else ("", None)
            continue
        if match := re.match(r"set\s+(\S+)\s+(.+)", line):
            if block:
                block.values[match.group(1)] = _values(match.group(2))
                block.raw_lines.append(raw); block.line_end = number
            elif section in {"system global", "system settings"}:
                blocks.append(Block(section=section, name="global", line_start=number, raw_start=raw,
                                    values=defaultdict(list, {match.group(1): _values(match.group(2))})))
            continue
        if line and not line.startswith(("#", "unset", "config", "end")) and section:
            warnings.append(ParserWarning(device="unknown", line=number, config=line,
                reason=f"unsupported statement in {section}", parser=parser_id))
    return blocks, warnings
