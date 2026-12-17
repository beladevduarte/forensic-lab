from datetime import UTC, datetime

import pytest

from forensic_analyzer.parsers import AccessLogParser, BashHistoryParser, SyslogParser, WindowsJsonParser, parse_file, parse_offset


def test_bsd_syslog_uses_given_year_and_timezone():
    p = SyslogParser(2026, parse_offset("-03:00"))
    [e] = p.parse(["Nov 28 02:09:52 srv-web-01 sshd[2031]: Accepted password for deploy from 203.0.113.50 port 40299 ssh2\n"], "auth.log")
    assert e.timestamp == datetime(2026, 11, 28, 5, 9, 52, tzinfo=UTC)
    assert (e.kind, e.user, e.ip, e.host, e.ref) == ("login_success", "deploy", "203.0.113.50", "srv-web-01", "auth.log:1")


def test_bsd_syslog_rolls_year_over():
    p = SyslogParser(2026)
    lines = ["Dec 31 23:59:58 h CRON[1]: (root) CMD (x)\n", "Jan  1 00:00:03 h CRON[2]: (root) CMD (x)\n"]
    a, b = p.parse(lines, "syslog")
    assert a.timestamp.year == 2026 and b.timestamp.year == 2027


def test_rfc3339_syslog_keeps_its_own_offset():
    [e] = SyslogParser(2000).parse(["2026-11-28T02:12:05.123456-03:00 srv sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash\n"], "auth.log")
    assert e.timestamp == datetime(2026, 11, 28, 5, 12, 5, 123456, tzinfo=UTC)
    assert e.kind == "sudo" and e.fields["command"] == "/bin/bash" and e.fields["run_as"] == "root"


def test_invalid_user_line_is_not_a_second_failure():
    lines = [
        "Nov 28 02:02:11 h sshd[1]: Invalid user git from 203.0.113.50 port 1\n",
        "Nov 28 02:02:11 h sshd[1]: Failed password for invalid user git from 203.0.113.50 port 1 ssh2\n",
    ]
    kinds = [e.kind for e in SyslogParser(2026).parse(lines, "auth.log")]
    assert kinds == ["invalid_user", "login_failure"]


def test_unknown_lines_are_kept_as_unparsed():
    events = list(SyslogParser(2026).parse(["isto não é syslog\n"], "x.log"))
    assert events[0].kind == "unparsed" and events[0].raw == "isto não é syslog"


def test_access_log_combined():
    line = '203.0.113.50 - - [28/Nov/2026:01:32:40 -0300] "GET /uploads/a.php?cmd=id HTTP/1.1" 200 54 "-" "curl/8.5.0"\n'
    [e] = AccessLogParser().parse([line], "access.log", host="srv-web-01")
    assert e.timestamp == datetime(2026, 11, 28, 4, 32, 40, tzinfo=UTC)
    assert e.fields == {"method": "GET", "path": "/uploads/a.php?cmd=id", "status": 200, "ua": "curl/8.5.0"}


def test_windows_logon_and_group_membership():
    lines = [
        '{"TimeCreated":"2026-11-28T05:21:02.017Z","Id":4624,"MachineName":"FS-01","EventData":{"TargetUserName":"deploy","LogonType":"10","IpAddress":"10.0.5.20"}}\n',
        '{"TimeCreated":"/Date(1795843445229)/","Id":4732,"MachineName":"FS-01","EventData":{"TargetUserName":"Administrators","MemberName":"CN=suporte$,CN=Users,DC=lab","SubjectUserName":"deploy"}}\n',
    ]
    logon, group = WindowsJsonParser().parse(lines, "Security.jsonl")
    assert logon.kind == "login_success" and logon.fields["logon_type"] == 10 and "RDP" in logon.message
    assert group.kind == "group_member_added" and group.user == "suporte$" and group.fields["group"] == "Administrators"
    assert group.timestamp.tzinfo is not None


def test_windows_json_array_export():
    text = '[{"TimeCreated":"2026-11-28T05:31:58Z","Id":1102,"MachineName":"FS-01","EventData":{"SubjectUserName":"deploy"}}]'
    [e] = WindowsJsonParser().parse([text], "Security.json")
    assert e.kind == "log_cleared" and e.user == "deploy" and e.ref == "Security.json:1"


def test_bash_history_needs_timestamps():
    events = list(BashHistoryParser(user="deploy").parse(["#1795842605\n", "id\n", "#1795842617\n", "cat .env\n"], "h"))
    assert [e.message for e in events] == ["id", "cat .env"]
    assert events[0].user == "deploy" and events[0].ref == "h:2"


def test_detects_formats(samples):
    kinds = {p.name: {e.kind for e in parse_file(p, year=2026)} for p in samples.iterdir()}
    assert "web_request" in kinds["access.log"]
    assert "login_failure" in kinds["auth.log"]
    assert "log_cleared" in kinds["FS-01-Security.jsonl"]
    assert kinds["deploy.bash_history"] == {"command"}


def test_history_owner_from_file_name(samples):
    events = parse_file(samples / "deploy.bash_history", year=2026)
    assert {e.user for e in events} == {"deploy"}


def test_bad_offset():
    with pytest.raises(ValueError):
        parse_offset("BRT")
