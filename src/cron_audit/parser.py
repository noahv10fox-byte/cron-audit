"""Parse user and system crontab files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SPECIAL_SCHEDULES = {
    "@annually",
    "@daily",
    "@hourly",
    "@midnight",
    "@monthly",
    "@reboot",
    "@weekly",
    "@yearly",
}
_ENV_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_FIELD_RE = re.compile(r"^[0-9*/,\-]+$")


@dataclass(frozen=True)
class CrontabEntry:
    """One parsed cron job."""

    source: str
    line: int
    schedule: str
    user: str
    command: str
    is_system: bool


@dataclass(frozen=True)
class EnvSetting:
    """One cron environment assignment."""

    source: str
    line: int
    name: str
    value: str


@dataclass
class ParsedCron:
    """Entries, environment settings and malformed lines."""

    entries: list[CrontabEntry] = field(default_factory=list)
    env: list[EnvSetting] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)
    system: bool = False


def _clean_value(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1]
    return value


def _valid_schedule(fields: list[str]) -> bool:
    return len(fields) == 5 and all(_FIELD_RE.match(item) for item in fields)


def parse_text(text: str, source: str = "<stdin>", system: bool = False) -> ParsedCron:
    """Parse a crontab file. In system mode, the sixth field is the user."""

    parsed = ParsedCron(system=system)
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        env_match = _ENV_RE.match(line)
        if env_match is not None:
            parsed.env.append(
                EnvSetting(
                    source=source,
                    line=number,
                    name=env_match.group(1),
                    value=_clean_value(env_match.group(2)),
                )
            )
            continue
        if line.startswith("@"):
            pieces = line.split(None, 1)
            schedule = pieces[0].lower()
            remainder = pieces[1].strip() if len(pieces) > 1 else ""
            if schedule not in SPECIAL_SCHEDULES or not remainder:
                parsed.malformed_lines.append((source, number, line[:200]))
                continue
            if system:
                parts = remainder.split(None, 1)
                if len(parts) < 2 or not parts[1].strip():
                    parsed.malformed_lines.append((source, number, line[:200]))
                    continue
                user, command = parts[0], parts[1].strip()
            else:
                user, command = "", remainder
            parsed.entries.append(
                CrontabEntry(
                    source=source,
                    line=number,
                    schedule=schedule,
                    user=user,
                    command=command,
                    is_system=system,
                )
            )
            continue
        if system:
            pieces = line.split(None, 6)
            if len(pieces) < 7 or not _valid_schedule(pieces[:5]):
                parsed.malformed_lines.append((source, number, line[:200]))
                continue
            schedule = " ".join(pieces[:5])
            user = pieces[5]
            command = pieces[6].strip()
        else:
            pieces = line.split(None, 5)
            if len(pieces) < 6 or not _valid_schedule(pieces[:5]):
                parsed.malformed_lines.append((source, number, line[:200]))
                continue
            schedule = " ".join(pieces[:5])
            user = ""
            command = pieces[5].strip()
        if not command:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        parsed.entries.append(
            CrontabEntry(
                source=source,
                line=number,
                schedule=schedule,
                user=user,
                command=command,
                is_system=system,
            )
        )
    return parsed


def looks_like_anacron(text: str) -> bool:
    """Return True for the typical anacrontab layout: period delay job-id command."""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or _ENV_RE.match(line):
            continue
        parts = line.split()
        if len(parts) < 4:
            return False
        if not (parts[0].isdigit() and parts[1].isdigit()):
            return False
        return not _FIELD_RE.match(parts[2])
    return False


def parse_anacron(text: str, source: str = "<stdin>") -> ParsedCron:
    """Parse an anacrontab file (period delay job-id command)."""

    parsed = ParsedCron(system=True)
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        env_match = _ENV_RE.match(line)
        if env_match is not None:
            parsed.env.append(
                EnvSetting(
                    source=source,
                    line=number,
                    name=env_match.group(1),
                    value=_clean_value(env_match.group(2)),
                )
            )
            continue
        pieces = line.split(None, 3)
        if (
            len(pieces) < 4
            or not pieces[0].isdigit()
            or not pieces[1].isdigit()
            or not pieces[2]
            or not pieces[3].strip()
        ):
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        period, delay, job_id, command = pieces
        parsed.entries.append(
            CrontabEntry(
                source=source,
                line=number,
                schedule=f"anacron:{period}/{delay}/{job_id}",
                user="root",
                command=command.strip(),
                is_system=True,
            )
        )
    return parsed


def looks_like_systemd(text: str) -> bool:
    """Return True when text contains systemd Timer or Service sections."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith(("[Timer]", "[Service]")):
            return True
    return False


def parse_systemd(text: str, source: str = "<stdin>") -> ParsedCron:
    """Parse systemd timer and service unit files for ExecStart and schedules."""

    parsed = ParsedCron(system=True)
    section = ""
    user = ""
    calendar = ""
    on_boot = False
    unit = source.rsplit("/", 1)[-1].removesuffix(".timer").removesuffix(".service")
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        key_lower = key.lower()
        if section == "timer":
            if key_lower in {"oncalendar", "onunitactivesec", "onbootsec"}:
                if key_lower == "onbootsec":
                    on_boot = True
                elif value:
                    calendar = value
            elif key_lower == "unit" and value:
                unit = value.removesuffix(".service")
            continue
        if section == "service":
            if key_lower == "user" and value:
                user = value
            elif key_lower == "execstart" and value:
                command = value.lstrip("-@+!").strip()
                if not command:
                    parsed.malformed_lines.append((source, number, line[:200]))
                    continue
                parsed.entries.append(
                    CrontabEntry(
                        source=source,
                        line=number,
                        schedule="systemd:service",
                        user=user or "root",
                        command=command,
                        is_system=True,
                    )
                )
            continue
    if calendar or on_boot:
        schedule = "@reboot" if on_boot else "systemd:" + calendar
        if calendar and (":00" in calendar or "minutely" in calendar.lower()):
            schedule = "* * * * *"
        parsed.entries.append(
            CrontabEntry(
                source=source,
                line=1,
                schedule=schedule,
                user=user or "root",
                command=f"systemd timer for {unit}",
                is_system=True,
            )
        )
    return parsed


def merge(parsed: ParsedCron, other: ParsedCron) -> None:
    """Append entries, env settings and malformed lines from another file."""

    parsed.entries.extend(other.entries)
    parsed.env.extend(other.env)
    parsed.malformed_lines.extend(other.malformed_lines)
