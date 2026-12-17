# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- Parse user crontab and system crontab formats, special schedules, environment assignments, comments and malformed lines.
- Detect download-and-execute chains, encoded payloads, writes to sensitive paths, untrusted environment settings, temp script execution, every-minute jobs, reboot jobs and root schedules.
- Severity levels with `--min-severity` filtering and `--fail-on-findings` for CI use.
- Text and JSON reports.
- CLI entry point `cron-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/cron-audit/releases/tag/v0.1.0
