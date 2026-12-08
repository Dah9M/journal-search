import base64
import json
from datetime import datetime
from xml.etree import ElementTree

from .model import WINDOWS, Collection, Event, Host, iso_utc, parse_time, severity
from .ssh import run_command

NS = {"ev": "http://schemas.microsoft.com/win/2004/08/events"}

SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$config = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CONFIG__')))
$from = [DateTimeOffset]::Parse($config.from, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
$until = [DateTimeOffset]::Parse($config.until, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime

function Emit($row) {
    [Console]::WriteLine((ConvertTo-Json -InputObject $row -Compress))
}

foreach ($channel in $config.channels) {
    $channelError = $null
    try {
        Get-WinEvent -FilterHashtable @{LogName=$channel; StartTime=$from; EndTime=$until} -ErrorAction Stop |
            ForEach-Object {
                $xml = $null
                $message = $null
                $recordError = $null
                try {
                    $xml = $_.ToXml()
                    $message = $_.Message
                } catch {
                    $recordError = $_.Exception.Message
                }
                Emit @{type='event'; channel=$channel; xml=$xml; message=$message; error=$recordError}
            }
    } catch {
        if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'NoMatchingEventsFound') {
            $channelError = $_.Exception.Message
        }
    }
    Emit @{type='channel'; channel=$channel; error=$channelError}
}
"""


def parse_windows(host: Host, raw: str, message: str | None) -> Event:
    system = ElementTree.fromstring(raw).find("ev:System", NS)
    if system is None:
        raise ValueError("Отсутствует элемент System")
    clock = system.find("ev:TimeCreated", NS)
    provider = system.find("ev:Provider", NS)
    timestamp = clock.get("SystemTime") if clock is not None else None
    level = system.findtext("ev:Level", namespaces=NS)
    return Event(
        host, parse_time(timestamp) if timestamp else None, severity(level, WINDOWS),
        provider.get("Name") if provider is not None else None,
        system.findtext("ev:EventID", namespaces=NS), message,
        {"level": level, "timeOriginal": timestamp, "channel": system.findtext("ev:Channel", namespaces=NS),
         "recordId": system.findtext("ev:EventRecordID", namespaces=NS),
         "computer": system.findtext("ev:Computer", namespaces=NS)},
        {"xml": raw, "message": message},
    )


def powershell_command(host: Host, start: datetime, until: datetime) -> str:
    config = json.dumps({"from": iso_utc(start), "until": iso_utc(until), "channels": host.channels})
    encoded_config = base64.b64encode(config.encode("utf-8")).decode("ascii")
    script = SCRIPT.replace("__CONFIG__", encoded_config)
    encoded_script = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded_script}"


def collect(host: Host, start: datetime, until: datetime) -> Collection:
    result = run_command(host, powershell_command(host, start, until))
    collection = Collection()
    if result.error:
        collection.errors.append(result.error)
    if result.state == "connection_error":
        collection.state = result.state
        return collection

    completed = set()
    accessible = set()
    for line in result.output.split("\n"):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            channel = row["channel"]
            if channel not in host.channels:
                raise ValueError("Неожиданный канал")
            if row.get("error"):
                collection.errors.append(f"{channel}: {row['error']}")
            if row["type"] == "channel":
                completed.add(channel)
                if not row.get("error"):
                    accessible.add(channel)
            elif row["type"] == "event":
                collection.read += 1
                collection.events.append(parse_windows(host, row["xml"], row["message"]))
            else:
                raise ValueError("Неизвестный тип строки PowerShell")
        except (ValueError, KeyError, TypeError, OverflowError, ElementTree.ParseError) as exc:
            collection.errors.append(f"Вывод PowerShell: {exc}")
    for channel in host.channels:
        if channel not in completed:
            collection.errors.append(f"{channel}: чтение канала не завершено")
    return collection.finish(usable=bool(accessible))
