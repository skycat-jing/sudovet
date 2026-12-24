"""Rules for sudovet."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from .parser import CommandSpec, ParsedFile, Spec, parse

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "nopasswd-all": "high",
    "sudoedit-unrestricted": "high",
    "wildcard-command": "high",
    "shell-escape": "high",
    "nopasswd-broad": "medium",
    "chmod-chown-wildcard": "medium",
    "defaults-env-reset-off": "medium",
    "defaults-requiretty-off": "low",
    "defaults-lecture-never": "low",
    "defaults-targetpw-optional": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

SHELLS = {
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "ed",
    "vi",
    "vim",
    "nvim",
    "less",
    "more",
    "man",
    "find",
    "tar",
    "socat",
    "nc",
    "ncat",
    "busybox",
    "env",
    "xargs",
    "make",
    "tmux",
    "screen",
    "emacs",
    "nano",
    "pico",
}

PRIVILEGE_CHANGERS = ("chmod", "chown", "chgrp", "setfacl")


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    subject: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
        }


def _finding(rule: str, line: int, message: str, subject: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        subject=subject,
    )


def _command_name(text: str) -> str:
    tokens = text.split()
    if not tokens:
        return ""
    command = tokens[0].strip("\"'").split("=", 1)[0]
    return command.rsplit("/", 1)[-1].lower()


def _is_all(text: str) -> bool:
    return text.strip().strip("\"'") == "ALL"


def _has_wildcard(text: str) -> bool:
    return "*" in text or "?" in text


class Context:
    def __init__(self, parsed: ParsedFile) -> None:
        self.cmnd_aliases: Dict[str, List[str]] = {}
        for alias in parsed.aliases:
            if alias.kind == "Cmnd_Alias":
                self.cmnd_aliases[alias.name] = alias.members

    def expand_commands(self, specs: List[CommandSpec], depth: int = 0) -> List[CommandSpec]:
        result: List[CommandSpec] = []
        for spec in specs:
            name = spec.text.strip()
            if depth < 3 and name in self.cmnd_aliases and not _has_wildcard(name):
                for member in self.cmnd_aliases[name]:
                    result.append(CommandSpec(text=member, tags=set(spec.tags)))
            else:
                result.append(spec)
        return result


def _check_defaults(parsed: ParsedFile, out: List[Finding]) -> None:
    for entry in parsed.defaults:
        for setting in entry.settings:
            if "=" in setting:
                key, value = [part.strip() for part in setting.split("=", 1)]
            else:
                parts = setting.split(None, 1)
                key = parts[0].strip()
                value = parts[1].strip() if len(parts) > 1 else ""
            if key.startswith("!"):
                key, value = key[1:], "off"
            subject = entry.binding or "Defaults"
            if key == "requiretty" and value.lower() == "off":
                out.append(
                    _finding(
                        "defaults-requiretty-off",
                        entry.line,
                        "Defaults requiretty is off; sudo no longer needs a terminal",
                        subject,
                    )
                )
            elif key == "lecture" and value.lower() == "never":
                out.append(
                    _finding(
                        "defaults-lecture-never",
                        entry.line,
                        "Defaults lecture never hides the sudo warning message",
                        subject,
                    )
                )
            elif key == "env_reset" and value.lower() == "off":
                out.append(
                    _finding(
                        "defaults-env-reset-off",
                        entry.line,
                        "Defaults env_reset off lets the caller keep environment variables",
                        subject,
                    )
                )
            elif key == "targetpw" and value.lower() == "optional":
                out.append(
                    _finding(
                        "defaults-targetpw-optional",
                        entry.line,
                        "Defaults targetpw optional makes the password check ambiguous",
                        subject,
                    )
                )


def _check_command(spec: Spec, command: CommandSpec, out: List[Finding]) -> None:
    text = command.text.strip()
    if not text:
        return
    if _is_all(text):
        if "NOPASSWD" in command.tags:
            out.append(
                _finding(
                    "nopasswd-all",
                    spec.line,
                    "passwordless sudo is granted for ALL commands",
                    " ".join(spec.users),
                )
            )
        return

    name = _command_name(text)
    if name == "sudoedit":
        out.append(
            _finding(
                "sudoedit-unrestricted",
                spec.line,
                "sudoedit access should be limited to specific files",
                text,
            )
        )
    if name in SHELLS:
        out.append(
            _finding(
                "shell-escape",
                spec.line,
                f"{name} can run arbitrary commands or read arbitrary files through its arguments",
                text,
            )
        )
    if _has_wildcard(text):
        if name in PRIVILEGE_CHANGERS:
            out.append(
                _finding(
                    "chmod-chown-wildcard",
                    spec.line,
                    f"{name} with a wildcard argument lets the caller change any matching path",
                    text,
                )
            )
        elif name not in SHELLS:
            out.append(
                _finding(
                    "wildcard-command",
                    spec.line,
                    "command contains a wildcard; the argument can be replaced with an option or another path",
                    text,
                )
            )
    if "NOPASSWD" in command.tags and (name in SHELLS or _has_wildcard(text)):
        out.append(
            _finding(
                "nopasswd-broad",
                spec.line,
                "NOPASSWD is granted for a shell or wildcard command",
                text,
            )
        )


def _check_spec(spec: Spec, ctx: Context, out: List[Finding]) -> None:
    if not spec.commands:
        return
    users = " ".join(spec.users)
    expanded = ctx.expand_commands(spec.commands)
    for command in expanded:
        _check_command(spec, command, out)


def analyse_text(text: str) -> List[Finding]:
    parsed = parse(text)
    ctx = Context(parsed)
    out: List[Finding] = []
    _check_defaults(parsed, out)
    for spec in parsed.specs:
        _check_spec(spec, ctx, out)
    return sort_findings(out)


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.line, f.rule))
