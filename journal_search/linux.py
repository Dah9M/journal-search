import json
from datetime import datetime, timedelta

from .model import EPOCH, SYSLOG, Collection, Event, Host, iso_utc, severity
from .ssh import run_command


def journal_text(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        if all(type(item) is int and 0 <= item <= 255 for item in value):
            return bytes(value).decode("utf-8", errors="replace")
        if value:
            return journal_text(value[0])
    return None


def parse_linux(host: Host, raw: str) -> Event:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Ожидался JSON-объект journalctl")
    stamp = data.get("__REALTIME_TIMESTAMP")
    time = EPOCH + timedelta(microseconds=int(stamp)) if stamp is not None else None
    priority = data.get("PRIORITY")
    return Event(
        host, time, severity(journal_text(priority) if isinstance(priority, list) else priority, SYSLOG),
        journal_text(data.get("_SYSTEMD_UNIT")) or journal_text(data.get("SYSLOG_IDENTIFIER")),
        journal_text(data.get("MESSAGE_ID")), journal_text(data.get("MESSAGE")),
        {"priority": priority, "timeOriginal": stamp, "hostname": journal_text(data.get("_HOSTNAME")),
         "cursor": journal_text(data.get("__CURSOR"))}, raw,
    )


def collect(host: Host, start: datetime, until: datetime) -> Collection:
    start_arg = iso_utc(start).removesuffix("Z").replace("T", " ")
    until_arg = iso_utc(until).removesuffix("Z").replace("T", " ")
    result = run_command(
        host, f"LC_ALL=C journalctl --no-pager --all --output=json "
        f"--since='{start_arg} UTC' --until='{until_arg} UTC'",
    )
    collection = Collection()
    if result.state == "connection_error":
        collection.state = result.state
    if result.error:
        collection.errors.append(result.error)
    if result.stderr:
        collection.errors.append(result.stderr)
    for line in result.output.split("\n"):
        if not line.strip():
            continue
        collection.read += 1
        try:
            collection.events.append(parse_linux(host, line))
        except (ValueError, TypeError, OverflowError) as exc:
            collection.errors.append(f"Запись journalctl {collection.read}: {exc}")
    return collection.finish()
