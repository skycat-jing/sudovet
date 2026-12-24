"""A line-based parser for sudoers files: aliases, defaults and user specs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Set

TAGS = (
    "NOPASSWD",
    "PASSWD",
    "NOEXEC",
    "EXEC",
    "SETENV",
    "NOSETENV",
    "LOG_INPUT",
    "NOLOG_INPUT",
    "LOG_OUTPUT",
    "NOLOG_OUTPUT",
    "MAIL",
    "NOMAIL",
    "FOLLOW",
    "NOFOLLOW",
    "INTERCEPT",
    "NOINTERCEPT",
)

ALIAS_KINDS = ("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias")

_TAG_PREFIX = re.compile(r"^(" + "|".join(TAGS) + r")\s*:\s*")

# A positive tag removes its negative counterpart and vice versa.
NEGATIONS = {
    "PASSWD": "NOPASSWD",
    "NOPASSWD": "PASSWD",
    "EXEC": "NOEXEC",
    "NOEXEC": "EXEC",
    "SETENV": "NOSETENV",
    "NOSETENV": "SETENV",
    "LOG_INPUT": "NOLOG_INPUT",
    "NOLOG_INPUT": "LOG_INPUT",
    "LOG_OUTPUT": "NOLOG_OUTPUT",
    "NOLOG_OUTPUT": "LOG_OUTPUT",
    "MAIL": "NOMAIL",
    "NOMAIL": "MAIL",
    "FOLLOW": "NOFOLLOW",
    "NOFOLLOW": "FOLLOW",
    "INTERCEPT": "NOINTERCEPT",
    "NOINTERCEPT": "INTERCEPT",
}


@dataclass
class Defaults:
    line: int
    binding: str
    settings: List[str]


@dataclass
class CommandSpec:
    text: str
    tags: Set[str] = field(default_factory=set)


@dataclass
class Spec:
    line: int
    users: List[str]
    hosts: List[str]
    runas: List[str]
    commands: List[CommandSpec]
    raw: str


@dataclass
class Alias:
    line: int
    kind: str
    name: str
    members: List[str]


@dataclass
class ParsedFile:
    defaults: List[Defaults] = field(default_factory=list)
    specs: List[Spec] = field(default_factory=list)
    aliases: List[Alias] = field(default_factory=list)


def _strip_comment(line: str) -> str:
    """Remove a trailing # comment that is not part of a quoted value."""
    quote = None
    for index, char in enumerate(line):
        if quote:
            if char == "\\":
                continue
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char == "#":
            return line[:index]
    return line


def logical_lines(text: str) -> List[tuple]:
    """Join backslash continuations; return (start_line, line) pairs."""
    result: List[tuple] = []
    buffer = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        if buffer:
            buffer += " " + raw.strip()
        else:
            buffer = raw
            start = number
        if buffer.rstrip().endswith("\\"):
            buffer = buffer.rstrip()[:-1]
            continue
        result.append((start, buffer))
        buffer = ""
    if buffer:
        result.append((start, buffer))
    return result


def split_list(value: str) -> List[str]:
    """Split on commas that are outside quotes."""
    items: List[str] = []
    current: List[str] = []
    quote = None
    for char in value:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
            current.append(char)
            continue
        if char == ",":
            items.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return [item for item in items if item]


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def parse_commands(text: str) -> List[CommandSpec]:
    """Parse the command list on the right side of '='."""
    text = text.strip()
    runas: List[str] = []
    if text.startswith("("):
        close = text.find(")")
        if close != -1:
            inner = text[1:close]
            runas = [part.strip() for part in inner.split(":") if part.strip()]
            text = text[close + 1 :].strip()

    commands: List[CommandSpec] = []
    current_tags: Set[str] = set()
    for item in split_list(text):
        item = item.strip()
        while True:
            match = _TAG_PREFIX.match(item)
            if not match:
                break
            tag = match.group(1)
            opposite = NEGATIONS.get(tag)
            if opposite:
                current_tags.discard(opposite)
            current_tags.add(tag)
            item = item[match.end() :].strip()
        if not item:
            continue
        commands.append(CommandSpec(text=item, tags=set(current_tags)))
    return commands


def parse_spec(line: str, number: int) -> Spec:
    left, _, right = line.partition("=")
    if not _:
        return Spec(line=number, users=[], hosts=[], runas=[], commands=[], raw=line)
    tokens = left.split()
    user_tokens: List[str] = []
    index = 0
    while index < len(tokens):
        user_tokens.append(tokens[index])
        index += 1
        if not tokens[index - 1].endswith(","):
            break
    users = split_list(" ".join(user_tokens))
    hosts = split_list(" ".join(tokens[index:]))

    runas: List[str] = []
    body = right.strip()
    if body.startswith("("):
        close = body.find(")")
        if close != -1:
            runas = [part.strip() for part in body[1:close].split(":") if part.strip()]
    return Spec(
        line=number,
        users=users,
        hosts=hosts,
        runas=runas,
        commands=parse_commands(body),
        raw=line,
    )


def parse_defaults(line: str, number: int) -> Defaults:
    rest = line[len("Defaults") :]
    binding = ""
    if rest and rest[0] in ":!@>":
        parts = rest.split(None, 1)
        binding = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
    settings = split_list(rest)
    return Defaults(line=number, binding=binding, settings=settings)


def parse_alias(line: str, number: int) -> Alias:
    kind, _, rest = line.partition(" ")
    if "=" not in rest:
        return Alias(line=number, kind=kind, name="", members=[])
    name, _, members = rest.partition("=")
    return Alias(
        line=number,
        kind=kind,
        name=name.strip(),
        members=split_list(members),
    )


def parse(text: str) -> ParsedFile:
    parsed = ParsedFile()
    for number, raw in logical_lines(text):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line.startswith("#includedir") or line.startswith("#include") or line.startswith("@include"):
            continue
        if line.startswith("Defaults"):
            parsed.defaults.append(parse_defaults(line, number))
            continue
        first = line.split(None, 1)[0]
        if first in ALIAS_KINDS:
            parsed.aliases.append(parse_alias(line, number))
            continue
        parsed.specs.append(parse_spec(line, number))
    return parsed
