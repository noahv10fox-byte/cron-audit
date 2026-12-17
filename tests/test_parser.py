from cron_audit.parser import ParsedCron, merge, parse_text

USER_CRON = """
# user crontab
SHELL=/bin/sh
PATH="/usr/local/bin:/usr/bin"
*/5 * * * * /usr/local/bin/backup.sh --quiet
@reboot /home/alice/start.sh

bad line
@unknown job
"""


def test_parse_user_cron_env_and_special() -> None:
    parsed = parse_text(USER_CRON, source="alice.cron")
    assert [(e.schedule, e.user, e.command) for e in parsed.entries] == [
        ("*/5 * * * *", "", "/usr/local/bin/backup.sh --quiet"),
        ("@reboot", "", "/home/alice/start.sh"),
    ]
    assert [(s.name, s.value, s.line) for s in parsed.env] == [
        ("SHELL", "/bin/sh", 3),
        ("PATH", "/usr/local/bin:/usr/bin", 4),
    ]
    assert parsed.malformed_lines == [
        ("alice.cron", 8, "bad line"),
        ("alice.cron", 9, "@unknown job"),
    ]
    assert parsed.system is False


def test_parse_system_cron_with_user_and_bad_lines() -> None:
    text = "\n".join(
        [
            "0 3 * * * root /usr/local/bin/cleanup",
            "@reboot root /usr/local/bin/init",
            "0 4 * * * backup /usr/local/bin/backup",
            "0 4 * * * root",
            "bogus schedule here root id",
            "@daily",
            "MAILTO=admin@example.test",
        ]
    )
    parsed = parse_text(text, source="crontab", system=True)
    assert [(e.schedule, e.user, e.command) for e in parsed.entries] == [
        ("0 3 * * *", "root", "/usr/local/bin/cleanup"),
        ("@reboot", "root", "/usr/local/bin/init"),
        ("0 4 * * *", "backup", "/usr/local/bin/backup"),
    ]
    assert parsed.env[0].value == "admin@example.test"
    assert len(parsed.malformed_lines) == 3
    assert parsed.system is True


def test_merge_and_quoted_env() -> None:
    target = ParsedCron()
    merge(target, parse_text("FOO='a b'\n* * * * * echo hi\n", source="a"))
    merge(target, parse_text("bad\n", source="b"))
    assert target.env[0].value == "a b"
    assert len(target.entries) == 1
    assert target.malformed_lines == [("b", 1, "bad")]
    assert parse_text("   \n").entries == []
