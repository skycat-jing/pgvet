"""Command line entry point for pgvet."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Tuple

from .hba import HbaError
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_conf, analyse_hba, sort_findings

HBA_NAMES = {"pg_hba.conf"}
CONF_NAMES = {"postgresql.conf", "postgresql.auto.conf"}


def classify(path: str) -> str:
    name = os.path.basename(path)
    if name in HBA_NAMES or "pg_hba" in name or path.endswith(".hba"):
        return "hba"
    if name in CONF_NAMES or path.endswith(".conf"):
        return "conf"
    return "unknown"


def expand_targets(targets: List[str]) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for target in targets:
        if os.path.isdir(target):
            for name in sorted(os.listdir(target)):
                full = os.path.join(target, name)
                if not os.path.isfile(full):
                    continue
                kind = classify(full)
                if kind != "unknown":
                    pairs.append((full, kind))
            continue
        pairs.append((target, classify(target)))
    unique: List[Tuple[str, str]] = []
    for pair in pairs:
        if pair not in unique:
            unique.append(pair)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pgvet",
        description=(
            "Static review of PostgreSQL pg_hba.conf and postgresql.conf: trust rules, "
            "cleartext passwords, broad grants and disabled SSL."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="pg_hba.conf / postgresql.conf files or a directory (default: current directory)",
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

    targets = expand_targets(args.targets)
    if not targets:
        print("pgvet: no pg_hba.conf or postgresql.conf files found", file=sys.stderr)
        return 2

    findings = []
    scanned = 0
    for path, kind in targets:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"pgvet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        if kind == "hba":
            try:
                file_findings = analyse_hba(text)
            except HbaError as exc:
                print(f"pgvet: {path}: {exc}", file=sys.stderr)
                continue
        elif kind == "conf":
            file_findings = analyse_conf(text)
        else:
            continue
        scanned += 1
        for finding in file_findings:
            finding.source = os.path.basename(path)
            findings.append(finding)

    if scanned == 0:
        print("pgvet: no readable files", file=sys.stderr)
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
