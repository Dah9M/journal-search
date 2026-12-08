from dataclasses import dataclass
from datetime import datetime

from . import cisco, linux, windows
from .model import EPOCH, Event, Host, State

COLLECTORS = {"Linux": linux.collect, "Windows": windows.collect, "Cisco IOS XE": cisco.collect}


@dataclass(frozen=True)
class Query:
    start: datetime
    until: datetime
    levels: frozenset[str] = frozenset()
    keyword: str = ""
    code: str | None = None
    include_undated: bool = False

    def matches(self, event: Event) -> bool:
        if event.time is None:
            if not self.include_undated:
                return False
        elif not self.start <= event.time < self.until:
            return False
        return (
            (not self.levels or event.level in self.levels)
            and (not self.keyword or self.keyword.casefold() in (event.message or "").casefold())
            and (self.code is None or (event.code is not None and self.code.casefold() == event.code.casefold()))
        )


@dataclass(frozen=True)
class SourceStatus:
    host: Host
    state: State
    read: int
    matches: int
    unknown_time: int
    errors: list[str]

    def as_dict(self) -> dict:
        return {
            "nodeId": self.host.name, "address": self.host.address, "platform": self.host.platform,
            "state": self.state, "read": self.read, "matches": self.matches,
            "unknownTime": self.unknown_time, "errors": self.errors,
        }


def search(hosts: list[Host], query: Query) -> tuple[list[Event], list[SourceStatus]]:
    events = []
    statuses = []
    for host in hosts:
        collection = COLLECTORS[host.platform](host, query.start, query.until)
        matches = [event for event in collection.events if query.matches(event)]
        events.extend(matches)
        state = "no_matches" if collection.state == "ok" and not matches else collection.state
        statuses.append(SourceStatus(
            host, state, collection.read, len(matches),
            sum(event.time is None for event in collection.events), collection.errors,
        ))
    events.sort(key=lambda event: (event.time is None, event.time or EPOCH, event.host.name))
    return events, statuses


def exit_code(statuses: list[SourceStatus]) -> int:
    states = {status.state for status in statuses}
    if states <= {"ok", "no_matches"}:
        return 0
    if states & {"ok", "no_matches", "partial"}:
        return 1
    return 2
