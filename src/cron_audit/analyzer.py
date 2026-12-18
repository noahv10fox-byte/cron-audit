"""Heuristic security checks for cron entries."""

from __future__ import annotations

import re
from typing import Any

from cron_audit.parser import CrontabEntry, EnvSetting

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
DOWNLOAD_EXEC_RE = re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b")
ENCODED_RE = re.compile(
    r"\bbase64\b[^|;-]*(?:-d|--decode)|\bxxd\s+-r\b|\beval\s+|"
    r"\bopenssl\s+enc\b[^|;&]*-d\b|\bperl\s+-e\b|"
    r"printf\s+['\"][^'\"]*\\x[0-9a-fA-F]{2}"
)
REVERSE_SHELL_RE = re.compile(
    r"/dev/(?:tcp|udp)/|(?:^|[\s;&|])(?:nc|ncat|netcat)\b[^|;&]*\s-e\s|"
    r"(?:ba|z|da|k)?sh\s+-i\s+>&|\bsocat\b[^|;&]*\bexec:|\bmkfifo\b"
)
LOG_TAMPER_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:rm|shred|truncate)\b[^|;&]*/var/log|"
    r">\s*/var/log|:\s*>\s*/var/log|\bsed\s+-i\b[^|;&]*/var/log"
)
TEMP_EXEC_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:(?:/(?:usr)?/bin/)?(?:ba|z|da|k)?sh\s+|"
    r"(?:/(?:usr)?/bin/)?python[0-9.]*\s+|(?:/(?:usr)?/bin/)?perl\s+)?"
    r"/(?:tmp|var/tmp|dev/shm)/"
)
SENSITIVE_RE = re.compile(
    r"(/etc/(?:cron|sudoers|passwd|shadow|ld\.so\.preload)|authorized_keys|/root/\.ssh)"
)
WRITE_MARKER_RE = re.compile(r"(?:>>?|\btee\b|\bsed\s+-i\b|\bcp\b|\bmv\b|\bchmod\b|\bchown\b)")
TEMP_MARKERS = ("/tmp", "/var/tmp", "/dev/shm")
DOWNLOAD_TO_TEMP_RE = re.compile(
    r"\b(?:curl|wget)\b[^|;&]*(?:\s-o\s*|-O\s+)[^|;&]*(?:/tmp/|/var/tmp/|/dev/shm/)"
    r"|\b(?:curl|wget)\b[^|;&]*(?:/tmp/|/var/tmp/|/dev/shm/)"
)
HISTORY_TAMPER_RE = re.compile(
    r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|"
    r"\brm\b[^|;&]*(?:\.bash_history|\.zsh_history|\.history)"
)
IMMUTABLE_RE = re.compile(r"\bchattr\s+\+i\b")
UNSAFE_ENV = {"BASH_ENV", "ENV", "LD_LIBRARY_PATH", "LD_PRELOAD", "PYTHONSTARTUP"}


def _entry_example(entry: CrontabEntry) -> str:
    user = f" {entry.user}" if entry.user else ""
    return f"line {entry.line}: {entry.schedule}{user} {entry.command}"


def analyze(
    entries: list[CrontabEntry],
    env: list[EnvSetting] | None = None,
    min_severity: str = "low",
) -> dict[str, Any]:
    """Analyze cron entries and environment settings."""

    env_settings = env or []
    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}

    def hit(rule: str, example: str) -> None:
        counts[rule] = counts.get(rule, 0) + 1
        bucket = examples.setdefault(rule, [])
        if len(bucket) < 3:
            bucket.append(example)

    for entry in entries:
        command = " ".join(entry.command.split())
        if DOWNLOAD_EXEC_RE.search(command):
            hit("download_and_execute", _entry_example(entry))
        if ENCODED_RE.search(command):
            hit("encoded_payload", _entry_example(entry))
        if TEMP_EXEC_RE.search(command):
            hit("temp_script_execution", _entry_example(entry))
        if SENSITIVE_RE.search(command) and WRITE_MARKER_RE.search(command):
            hit("sensitive_path_write", _entry_example(entry))
        if REVERSE_SHELL_RE.search(command):
            hit("reverse_shell", _entry_example(entry))
        if DOWNLOAD_TO_TEMP_RE.search(command):
            hit("download_to_temp", _entry_example(entry))
        if HISTORY_TAMPER_RE.search(command):
            hit("history_tampering", _entry_example(entry))
        if IMMUTABLE_RE.search(command):
            hit("immutable_file_change", _entry_example(entry))
        if LOG_TAMPER_RE.search(command):
            hit("log_tampering", _entry_example(entry))
        if "$IFS" in command or "${IFS}" in command:
            hit("ifs_obfuscation", _entry_example(entry))
        if entry.schedule == "* * * * *":
            hit("every_minute", _entry_example(entry))
        if entry.schedule == "@reboot":
            hit("reboot_entry", _entry_example(entry))
        if entry.is_system and entry.user == "root":
            hit("root_schedule", _entry_example(entry))

    for setting in env_settings:
        name = setting.name.upper()
        upper_value = setting.value.upper()
        risky = name in UNSAFE_ENV and bool(setting.value.strip())
        if name in {"PATH", "PYTHONPATH"} and any(
            token in upper_value for token in ("/TMP", "/VAR/TMP", "/DEV/SHM")
        ):
            risky = True
        if risky:
            hit("untrusted_env", f"line {setting.line}: {setting.name}={setting.value}")
        if name == "PATH" and setting.value.strip():
            parts = setting.value.split(":")
            if any(
                part.strip() in {"", ".", ".."} or not part.strip().startswith("/")
                for part in parts
            ):
                hit("relative_path", f"line {setting.line}: {setting.name}={setting.value}")

    meta = {
        "download_and_execute": ("high", "command downloads content and pipes it to a shell"),
        "encoded_payload": ("high", "command decodes or evaluates inline content"),
        "sensitive_path_write": (
            "high",
            "command writes or changes permissions on a sensitive path",
        ),
        "untrusted_env": ("high", "cron environment changes loader, shell startup or temp PATH"),
        "temp_script_execution": ("high", "command runs a script from a temporary directory"),
        "every_minute": ("medium", "job runs every minute"),
        "reboot_entry": ("low", "job runs at every boot"),
        "root_schedule": ("low", "system cron job runs as root"),
        "reverse_shell": ("high", "command opens a reverse shell or raw TCP channel"),
        "log_tampering": ("high", "command removes, truncates, or edits files under /var/log"),
        "ifs_obfuscation": ("medium", "command uses $IFS to hide argument boundaries"),
        "relative_path": ("medium", "PATH contains an empty, dot, or relative component"),
        "download_to_temp": ("medium", "command downloads a file into a world-writable temp path"),
        "history_tampering": ("medium", "command clears shell history or deletes history files"),
        "immutable_file_change": ("medium", "command makes files immutable with chattr +i"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule, count in counts.items():
        severity, message = meta[rule]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule,
                "severity": severity,
                "count": count,
                "examples": examples[rule],
                "message": message,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] += 1
        by_rule[item["rule"]] = item["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "entries": len(entries),
            "env_vars": len(env_settings),
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
