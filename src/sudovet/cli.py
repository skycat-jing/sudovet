"""Command line entry point for sudovet."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List

from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_text, sort_findings


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for name in ("sudoers",):
                candidate = os.path.join(target, name)
                if os.path.isfile(candidate):
                    paths.append(candidate)
            conf_d = os.path.join(target, "sudoers.d")
            if os.path.isdir(conf_d):
                for name in sorted(os.listdir(conf_d)):
                    candidate = os.path.join(conf_d, name)
                    if os.path.isfile(candidate) and not name.endswith("~") and "." not in name:
                        paths.append(candidate)
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sudovet",
        description=(
            "Static review of sudoers files: passwordless ALL, wildcard commands, "
            "shell escapes through allowed commands and risky Defaults."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="sudoers files or a directory containing sudoers and sudoers.d (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    paths = expand_targets(args.targets)
    if not paths:
        print("sudovet: no sudoers files found", file=sys.stderr)
        return 2

    findings = []
    scanned = 0
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"sudovet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        findings.extend(analyse_text(text))

    if scanned == 0:
        print("sudovet: no readable files", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, scanned))
    else:
        print(render_text(findings, scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
