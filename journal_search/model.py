from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
SYSLOG = dict(enumerate(("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug")))
WINDOWS = {1: "Critical", 2: "Error", 3: "Warning", 4: "Info", 5: "Verbose"}
LEVELS = (*SYSLOG.values(), "Verbose", "Unknown")
State = Literal["ok", "no_matches", "connection_error", "read_error", "partial"]


def parse_time(value: str) -> datetime:
    time = datetime.fromisoformat(value)
    if "T" not in value or time.utcoffset() is None:
        raise ValueError("Требуется ISO 8601 с часовым поясом")
    return time.astimezone(UTC)


def iso_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def severity(value: object, mapping: dict[int, str]) -> str:
    try:
        return mapping.get(int(str(value)), "Unknown")
    except ValueError:
        return "Unknown"


@dataclass(frozen=True)
class Host:
    name: str
    address: str
    platform: str
    user: str
    known_hosts: Path
    port: int = 22
    identity_file: Path | None = None
    connect_timeout: int = 10
    read_timeout: int = 30
    channels: tuple[str, ...] = ("System", "Application")
    cisco_year: int | None = None
    cisco_zone: timezone | None = None


@dataclass(frozen=True)
class Event:
    host: Host
    time: datetime | None
    level: str
    source: str | None
    code: str | None
    message: str | None
    attributes: dict
    raw: object

    def as_dict(self, show_raw: bool) -> dict:
        data = {
            "nodeId": self.host.name,
            "address": self.host.address,
            "platform": self.host.platform,
            "timeUtc": iso_utc(self.time) if self.time else None,
            "severity": self.level,
            "source": self.source,
            "eventCode": self.code,
            "message": self.message,
            "attributes": self.attributes,
        }
        if show_raw:
            data["raw"] = self.raw
        return data


@dataclass
class Collection:
    events: list[Event] = field(default_factory=list)
    read: int = 0
    state: State = "ok"
    errors: list[str] = field(default_factory=list)

    def finish(self, *, usable: bool = False) -> "Collection":
        if self.errors and self.state == "ok":
            self.state = "partial" if self.events or usable else "read_error"
        return self
