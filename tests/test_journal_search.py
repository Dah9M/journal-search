import base64
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from journal_search import cisco, linux, windows
from journal_search.cli import main
from journal_search.config import load_hosts
from journal_search.model import Collection, iso_utc, parse_time
from journal_search.search import Query, exit_code, search
from journal_search.ssh import CommandResult, run_command

CONFIG = Path(__file__).resolve().parents[1] / "hosts.example.toml"
HOSTS = load_hosts(CONFIG)
LINUX, WINDOWS, CISCO = HOSTS.values()
START = parse_time("2026-12-08T10:15:30Z")
UNTIL = parse_time("2026-12-08T10:15:33Z")
ARGS = ["--config", str(CONFIG), "--from", iso_utc(START), "--until", iso_utc(UNTIL)]

LINUX_LOG = (
    '{"__REALTIME_TIMESTAMP":"1796724930000000","_HOSTNAME":"linux-actual",'
    '"_SYSTEMD_UNIT":"demo.service","PRIORITY":"4","MESSAGE":"Ethernet link is down",'
    '"MESSAGE_ID":"TEST-CODE","__CURSOR":"s=cursor"}'
)
WINDOWS_LOG = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <System>
    <Provider Name="DemoNetwork"/>
    <EventID>1001</EventID>
    <Level>3</Level>
    <TimeCreated SystemTime="2026-12-08T15:15:31.1234567+05:00"/>
    <EventRecordID>42</EventRecordID>
    <Channel>System</Channel>
    <Computer>win-actual</Computer>
  </System>
</Event>"""
CISCO_LOG = """Syslog logging: enabled
    Trap logging: level informational, 1 message lines logged
%IGNORED-5-HEADER: Outside the local buffer

Log Buffer (4096 bytes):
000123: Dec  8 10:15:32.000 UTC: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1,
  changed state to down
000124: %LINEPROTO-5-UPDOWN: Ethernet line protocol changed state to down
"""


class ParserTests(unittest.TestCase):
    def test_linux_record(self):
        event = linux.parse_linux(LINUX, LINUX_LOG)
        self.assertEqual(event.time, START)
        self.assertEqual((event.level, event.source, event.code), ("Warning", "demo.service", "TEST-CODE"))
        self.assertEqual(event.attributes["hostname"], "linux-actual")
        self.assertEqual(event.attributes["cursor"], "s=cursor")
        self.assertEqual(event.attributes["priority"], "4")
        self.assertEqual(event.as_dict(True)["raw"], LINUX_LOG)

    def test_linux_binary_message_and_unknown_priority(self):
        event = linux.parse_linux(LINUX, '{"PRIORITY":"x","MESSAGE":[65,10,66],"SYSLOG_IDENTIFIER":"app"}')
        self.assertEqual((event.level, event.message, event.source), ("Unknown", "A\nB", "app"))
        self.assertIsNone(event.time)
        self.assertIsNone(event.code)

    def test_windows_record_and_metadata(self):
        event = windows.parse_windows(WINDOWS, WINDOWS_LOG, "Сообщение Ethernet")
        self.assertEqual(iso_utc(event.time), "2026-12-08T10:15:31.123456Z")
        self.assertEqual((event.level, event.source, event.code), ("Warning", "DemoNetwork", "1001"))
        self.assertEqual(event.message, "Сообщение Ethernet")
        self.assertEqual(event.attributes["channel"], "System")
        self.assertEqual(event.attributes["recordId"], "42")
        self.assertEqual(event.attributes["computer"], "win-actual")
        self.assertEqual(event.as_dict(True)["raw"]["xml"], WINDOWS_LOG)

    def test_all_known_levels_and_unknown(self):
        levels = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug", "Unknown")
        for value, name in enumerate(levels):
            with self.subTest(value=value):
                self.assertEqual(linux.parse_linux(LINUX, json.dumps({"PRIORITY": value})).level, name)
                self.assertEqual(cisco.parse_cisco(CISCO, f"%FAC-{value}-CODE: message").level, name)
        for value, name in enumerate(("Unknown", "Critical", "Error", "Warning", "Info", "Verbose")):
            with self.subTest(value=value):
                xml = WINDOWS_LOG.replace("<Level>3</Level>", f"<Level>{value}</Level>")
                self.assertEqual(windows.parse_windows(WINDOWS, xml, None).level, name)

    def test_cisco_buffer_sequence_wrapping_and_undated(self):
        host = replace(CISCO, cisco_year=2026)
        result = cisco.parse_buffer(host, CISCO_LOG)
        self.assertEqual((result.state, result.read), ("ok", 2))
        dated, undated = result.events
        self.assertEqual(iso_utc(dated.time), "2026-12-08T10:15:32Z")
        self.assertEqual(dated.attributes["sequence"], 123)
        self.assertEqual(dated.attributes["timeOriginal"], "Dec  8 10:15:32.000 UTC")
        self.assertIn("\n  changed state to down", dated.message)
        self.assertIsNone(undated.time)
        self.assertEqual(undated.attributes["sequence"], 124)

    def test_cisco_time_uses_only_event_and_explicit_context(self):
        from datetime import timedelta, timezone

        host = replace(CISCO, cisco_year=2026, cisco_zone=timezone(timedelta(hours=5)))
        cases = {
            "Dec 8 15:15:32": "2026-12-08T10:15:32Z",
            "Dec 8 2025 15:15:32 +0500": "2025-12-08T10:15:32Z",
            "2025-12-08T15:15:32+05:00": "2025-12-08T10:15:32Z",
            "Dec 8 15:15:32 UTC 2025": "2025-12-08T15:15:32Z",
            "15:15:32 UTC Tue Dec 8 2026": "2026-12-08T15:15:32Z",
            "00:00:15": None,
            ".Dec 8 15:15:32": None,
            "*Dec 8 15:15:32": None,
            "Feb 30 15:15:32": None,
        }
        for stamp, expected in cases.items():
            with self.subTest(stamp=stamp):
                event = cisco.parse_cisco(host, f"{stamp}: %LINK-3-UPDOWN: message")
                self.assertEqual(iso_utc(event.time) if event.time else None, expected)
                self.assertEqual(event.attributes["timeOriginal"], stamp)
        for stamp in ("Dec 8 10:15:32 UTC", "Dec 8 2026 10:15:32", "Dec 8 2026 10:15:32 MSK"):
            self.assertIsNone(cisco.cisco_time(stamp, CISCO))


class CollectorTests(unittest.TestCase):
    @patch("journal_search.linux.run_command")
    def test_linux_reads_interval_and_keeps_good_records(self, run):
        run.return_value = CommandResult(LINUX_LOG + "\nmalformed\n")
        result = linux.collect(LINUX, START, UNTIL)
        self.assertEqual((result.state, result.read, len(result.events)), ("partial", 2, 1))
        command = run.call_args.args[1]
        self.assertIn("--since='2026-12-08 10:15:30 UTC'", command)
        self.assertIn("--until='2026-12-08 10:15:33 UTC'", command)

    @patch("journal_search.windows.run_command")
    def test_windows_partial_channels_and_empty_results(self, run):
        available = {"type": "channel", "channel": "System", "error": None}
        unavailable = {"type": "channel", "channel": "Application", "error": "Access denied"}
        row = {"type": "event", "channel": "System", "xml": WINDOWS_LOG, "message": "Событие"}
        run.return_value = CommandResult("\n".join(map(json.dumps, (row, available, unavailable))))
        result = windows.collect(WINDOWS, START, UNTIL)
        self.assertEqual((result.state, result.read, len(result.events)), ("partial", 1, 1))
        command = run.call_args.args[1].split()
        self.assertEqual(command[0], "powershell.exe")
        script = base64.b64decode(command[-1]).decode("utf-16-le")
        self.assertIn("Get-WinEvent", script)
        self.assertIn("NoMatchingEventsFound", script)
        run.return_value = CommandResult("\n".join(map(json.dumps, (available, unavailable | {"error": None}))))
        result = windows.collect(WINDOWS, START, UNTIL)
        self.assertEqual((result.state, result.read, result.events), ("ok", 0, []))

    def test_cisco_interactive_commands_and_strict_host_key(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.send_command.side_effect = ["", CISCO_LOG]
        connect = MagicMock(return_value=connection)
        modules = {
            "netmiko": SimpleNamespace(ConnectHandler=connect),
            "netmiko.exceptions": SimpleNamespace(
                ConnectionException=ConnectionError, ReadException=TimeoutError, WriteException=BrokenPipeError,
            ),
            "paramiko": SimpleNamespace(SSHException=OSError),
        }
        with patch.dict(sys.modules, modules):
            result = cisco.collect(CISCO, START, UNTIL)
        self.assertEqual((result.state, result.read), ("ok", 2))
        self.assertEqual([call.args[0] for call in connection.send_command.call_args_list],
                         ["terminal length 0", "show logging"])
        self.assertTrue(connect.call_args.kwargs["ssh_strict"])
        self.assertEqual(connect.call_args.kwargs["alt_key_file"], str(CISCO.known_hosts))

    def test_cisco_command_error_and_empty_buffer(self):
        self.assertEqual(cisco.parse_buffer(CISCO, "% Invalid input detected at '^' marker.").state, "read_error")
        self.assertEqual(cisco.parse_buffer(CISCO, "Log Buffer (4096 bytes):\n").state, "ok")

    @patch("journal_search.ssh.subprocess.run")
    def test_ssh_preserves_full_lines_on_timeout(self, run):
        run.side_effect = subprocess.TimeoutExpired("ssh", 40, output=b"complete\npart")
        result = run_command(replace(LINUX, identity_file=Path("/example/key file")), "journalctl")
        self.assertEqual((result.state, result.output), ("read_error", "complete"))
        args = run.call_args.args[0]
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertIn("/example/key file", args)
        self.assertEqual(run.call_args.kwargs["timeout"], 40)


class SearchTests(unittest.TestCase):
    def test_time_bounds_and_combined_filters(self):
        event = linux.parse_linux(LINUX, LINUX_LOG)
        query = Query(START, UNTIL, frozenset({"Error", "Warning"}), "eThErNeT", "test-code")
        self.assertTrue(query.matches(event))
        self.assertFalse(query.matches(replace(event, time=UNTIL)))
        self.assertFalse(query.matches(replace(event, time=parse_time("2026-12-08T15:15:29+05:00"))))
        self.assertFalse(query.matches(replace(event, level="Info")))
        self.assertFalse(query.matches(replace(event, message=None)))
        self.assertFalse(query.matches(replace(event, code="test-code-extra")))
        self.assertFalse(query.matches(replace(event, time=None)))
        self.assertTrue(replace(query, include_undated=True).matches(replace(event, time=None)))
        self.assertFalse(replace(query, include_undated=True).matches(replace(event, time=None, code=None)))

    def test_sorting_and_undated_last(self):
        event = linux.parse_linux(LINUX, LINUX_LOG)
        with patch.dict("journal_search.search.COLLECTORS", {
            "Linux": lambda *_: Collection([replace(event, time=None), event], 2),
            "Windows": lambda *_: Collection([replace(event, host=WINDOWS)], 1),
        }):
            events, statuses = search([WINDOWS, LINUX], Query(START, UNTIL, include_undated=True))
        self.assertEqual([item.host.name for item in events], [LINUX.name, WINDOWS.name, LINUX.name])
        self.assertIsNone(events[-1].time)
        self.assertEqual(statuses[-1].unknown_time, 1)

    def test_cli_continues_after_connection_error_and_outputs_json(self):
        output = io.StringIO()
        record = linux.parse_linux(LINUX, LINUX_LOG)
        with patch.dict("journal_search.search.COLLECTORS", {
            "Windows": lambda *_: Collection(state="connection_error", errors=["SSH unavailable"]),
            "Linux": lambda *_: Collection([record], 1),
        }), redirect_stdout(output):
            code = main(ARGS + ["--host", "win-01", "--host", "linux-01", "--host", "linux-01", "--json", "--raw"])
        data = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual([item["state"] for item in data["sources"]], ["connection_error", "ok"])
        self.assertEqual(data["events"], [record.as_dict(True)])

    def test_empty_success_and_complete_error(self):
        for state, expected, code in (("ok", "no_matches", 0), ("read_error", "read_error", 2)):
            with self.subTest(state=state), patch.dict("journal_search.search.COLLECTORS", {
                "Linux": lambda *_: Collection(state=state),
            }):
                events, statuses = search([LINUX], Query(START, UNTIL))
                self.assertEqual(events, [])
                self.assertEqual(statuses[0].state, expected)
                self.assertEqual(exit_code(statuses), code)

    @patch("journal_search.cli.search")
    def test_bad_period_rejected_before_ssh(self, collect):
        for start, until in ((iso_utc(UNTIL), iso_utc(START)), ("2026-12-08T10:00:00", iso_utc(UNTIL))):
            with self.subTest(start=start, until=until), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(["--from", start, "--until", until])
        collect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
