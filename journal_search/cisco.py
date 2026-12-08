import re
from datetime import datetime

from .config import parse_offset
from .model import SYSLOG, UTC, Collection, Event, Host, severity

MONTHS = dict(zip("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), range(1, 13)))
CISCO_RECORD = re.compile(
    r"(?:(?P<prefix>[^%]+):\s*)?%(?P<facility>[A-Z0-9_]+)-"
    r"(?P<level>\d+)-(?P<code>[A-Z0-9_]+):[ \t]*(?P<message>.*)",
    re.DOTALL,
)
SEQUENCE = re.compile(r"^(?P<number>\d+)(?::(?:\s+|$)|$)")
CLOCK = r"\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
STAMP = re.compile(
    rf"(?P<month>[A-Z][a-z]{{2}})\s+(?P<day>\d{{1,2}})\s+"
    rf"(?:(?P<year_before>\d{{4}})\s+)?(?P<clock>{CLOCK})"
    r"(?:\s+(?P<zone>UTC|GMT|Z|[+-]\d{2}:?\d{2}|[A-Za-z][A-Za-z0-9_-]*))?"
    r"(?:\s+(?P<year_after>\d{4}))?"
)
CLOCK_FIRST = re.compile(
    rf"(?P<clock>{CLOCK})\s+(?P<zone>\S+)\s+(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+"
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<year>\d{4})"
)
ISO_STAMP = re.compile(rf"\d{{4}}-\d{{2}}-\d{{2}}[T ]{CLOCK}(?:Z|[+-]\d{{2}}:?\d{{2}})?")
BUFFER = re.compile(r"^Log Buffer(?:\s*\([^)]*\))?\s*:\s*$", re.IGNORECASE)
FOOTER = re.compile(r"^\s*(?:Log Buffer is empty|\d+ messages? (?:logged|dropped))\b", re.IGNORECASE)
CLI_ERROR = re.compile(
    r"^\s*%\s*(?:Invalid input|Incomplete command|Ambiguous command|"
    r"(?:Command )?Authorization failed|Permission denied|Unrecognized command)", re.IGNORECASE | re.MULTILINE,
)
MORE = re.compile(r"--More--", re.IGNORECASE)


def cisco_time(stamp: str | None, host: Host) -> datetime | None:
    if not stamp or stamp.startswith(("*", ".")):
        return None
    value = stamp.strip()
    if clock_first := CLOCK_FIRST.fullmatch(value):
        value = "{month} {day} {year} {clock} {zone}".format(**clock_first.groupdict())
    try:
        if ISO_STAMP.fullmatch(value):
            time = datetime.fromisoformat(value)
            zone = time.tzinfo or host.cisco_zone
        else:
            parts = STAMP.fullmatch(value)
            if not parts:
                return None
            year = parts["year_before"] or parts["year_after"] or host.cisco_year
            if year is None:
                return None
            time = datetime.fromisoformat(
                f"{int(year):04d}-{MONTHS[parts['month']]:02d}-{int(parts['day']):02d}T{parts['clock']}"
            )
            clock_zone = parts["zone"]
            if clock_zone in ("UTC", "GMT", "Z"):
                zone = UTC
            elif clock_zone and clock_zone.startswith(("+", "-")):
                if len(clock_zone) == 5:
                    clock_zone = clock_zone[:3] + ":" + clock_zone[3:]
                zone = parse_offset(clock_zone)
            else:
                zone = host.cisco_zone
        return time.replace(tzinfo=zone).astimezone(UTC) if zone is not None else None
    except (ValueError, KeyError, OverflowError):
        return None


def parse_cisco(host: Host, raw: str) -> Event:
    match = CISCO_RECORD.fullmatch(raw.strip())
    if not match:
        raise ValueError("Не распознано сообщение Cisco")
    stamp = match["prefix"]
    sequence = SEQUENCE.match(stamp) if stamp else None
    if sequence:
        stamp = stamp[sequence.end():].strip() or None
    number = int(sequence["number"]) if sequence else None
    level = int(match["level"])
    return Event(
        host, cisco_time(stamp, host), severity(level, SYSLOG), match["facility"], match["code"], match["message"],
        {"severity": level, "timeOriginal": stamp, "sequence": number}, raw,
    )


def parse_buffer(host: Host, output: str) -> Collection:
    collection = Collection()
    if CLI_ERROR.search(output):
        collection.errors.append("Cisco CLI отклонил команду show logging")
    if MORE.search(output):
        collection.errors.append("Вывод show logging остановился на странице")
        output = MORE.split(output, maxsplit=1)[0].rpartition("\n")[0]
    in_buffer = False
    current = []
    for line in output.splitlines():
        if BUFFER.fullmatch(line.strip()):
            in_buffer = True
            continue
        if not in_buffer:
            continue
        if CISCO_RECORD.fullmatch(line.strip()):
            if current:
                collection.events.append(parse_cisco(host, "\n".join(current)))
            current = [line]
        elif FOOTER.match(line) or CLI_ERROR.match(line):
            if current:
                collection.events.append(parse_cisco(host, "\n".join(current)))
                current = []
        elif current and line.strip():
            current.append(line)
    if current:
        collection.events.append(parse_cisco(host, "\n".join(current)))
    if not in_buffer and not collection.errors:
        collection.errors.append("В show logging не найден локальный буфер Log Buffer")
    collection.read = len(collection.events)
    return collection.finish()


def collect(host: Host, _start: datetime, _until: datetime) -> Collection:
    try:
        from netmiko import ConnectHandler
        from netmiko.exceptions import ConnectionException, ReadException, WriteException
        from paramiko import SSHException
    except ImportError as exc:
        return Collection(state="connection_error", errors=[str(exc)])

    try:
        connection = ConnectHandler(
            device_type="cisco_ios", host=host.address, port=host.port, username=host.user,
            ssh_strict=True, alt_host_keys=True, alt_key_file=str(host.known_hosts),
            use_keys=host.identity_file is not None, allow_agent=host.identity_file is None,
            key_file=str(host.identity_file) if host.identity_file else None,
            conn_timeout=host.connect_timeout, auth_timeout=host.connect_timeout,
            banner_timeout=host.connect_timeout, blocking_timeout=host.read_timeout,
            read_timeout_override=host.read_timeout,
        )
    except (ReadException, WriteException) as exc:
        return Collection(state="read_error", errors=[f"Подготовка Cisco CLI: {exc}"])
    except (ConnectionException, OSError, EOFError, SSHException, ValueError) as exc:
        return Collection(state="connection_error", errors=[str(exc)])
    try:
        with connection:
            pager_output = connection.send_command("terminal length 0")
            if CLI_ERROR.search(pager_output):
                return Collection(state="read_error", errors=["Cisco CLI отклонил terminal length 0"])
            return parse_buffer(host, connection.send_command("show logging"))
    except (ReadException, WriteException, OSError, EOFError, SSHException) as exc:
        return Collection(state="read_error", errors=[str(exc)])
