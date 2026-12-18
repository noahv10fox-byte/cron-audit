"""Command line interface for cron-audit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cron_audit import __version__
from cron_audit.analyzer import analyze
from cron_audit.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from cron_audit.parser import (
    ParsedCron,
    looks_like_anacron,
    looks_like_systemd,
    merge,
    parse_anacron,
    parse_systemd,
    parse_text,
)

PROG = "cron-audit"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Audit crontab and anacrontab files for suspicious commands and schedules.",
    )
    parser.add_argument("files", nargs="+", help="Cron or anacron files to audit.")
    parser.add_argument(
        "--system",
        action="store_true",
        help="Parse files in system crontab format with a user field before the command.",
    )
    parser.add_argument(
        "--input-format",
        choices=("auto", "cron", "anacron", "systemd"),
        default="auto",
        help="Input format: cron/crontab, anacrontab, or systemd timer/service (default: auto).",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['entries']} entry(ies), "
        f"{summary['env_vars']} env variable(s), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No suspicious cron patterns found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        examples = f" examples={' | '.join(item['examples'])}" if item["examples"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['rule']} ({item['count']}): "
            f"{item['message']}{examples}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedCron(system=args.system)
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        use_anacron = args.input_format == "anacron" or (
            args.input_format == "auto" and not args.system and looks_like_anacron(text)
        )
        use_systemd = args.input_format == "systemd" or (
            args.input_format == "auto"
            and not args.system
            and not use_anacron
            and looks_like_systemd(text)
        )
        if use_systemd:
            merge(parsed, parse_systemd(text, source=raw_path))
        elif use_anacron:
            merge(parsed, parse_anacron(text, source=raw_path))
        else:
            merge(parsed, parse_text(text, source=raw_path, system=args.system))
    result = analyze(parsed.entries, parsed.env, min_severity=min_severity)
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
