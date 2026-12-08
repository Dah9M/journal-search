import argparse
import json
from datetime import datetime
from pathlib import Path

from .config import load_hosts
from .model import LEVELS, Event, iso_utc, parse_time
from .search import Query, SourceStatus, exit_code, search


def timestamp(value: str) -> datetime:
    try:
        return parse_time(value)
    except (ValueError, OverflowError) as exc:
        raise argparse.ArgumentTypeError("ожидается ISO 8601 с часовым поясом, например 2026-12-08T10:00:00Z") from exc


def cell(value: str | None) -> str:
    if value is None:
        return "—"
    value = value.replace("\r\n", "\n").replace("\n", " ↵ ").replace("\t", " ")
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in value)


def print_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    widths = [max(map(len, column)) for column in zip(headers, *rows)]
    print(" | ".join(value.ljust(width) for value, width in zip(headers, widths)))
    print("-+-".join("-" * width for width in widths))
    for row in rows:
        print(" | ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip())


def print_result(events: list[Event], statuses: list[SourceStatus], show_raw: bool) -> None:
    if events:
        rows = [(
            iso_utc(event.time) if event.time else "—", cell(event.host.name), event.level,
            cell(event.source), cell(event.code), cell(event.message),
        ) for event in events]
        print_table(("Время UTC", "Узел", "Уровень", "Источник", "Код", "Сообщение"), rows)
    else:
        print("Совпадений нет.")
    print()
    print_table(
        ("Узел", "Адрес", "Статус", "Прочитано", "Совпадений", "Без времени"),
        [(cell(status.host.name), cell(status.host.address), status.state, str(status.read),
          str(status.matches), str(status.unknown_time)) for status in statuses],
    )
    for status in statuses:
        for error in status.errors:
            print(f"{cell(status.host.name)} — {cell(error)}")
    if show_raw:
        for index, event in enumerate(events, 1):
            print(f"\nИсходная запись {index} ({cell(event.host.name)})")
            print(json.dumps(event.raw, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Поиск событий Linux, Windows и Cisco IOS XE по SSH")
    parser.add_argument("--config", type=Path, default=Path("hosts.toml"), help="файл TOML (по умолчанию hosts.toml)")
    parser.add_argument("--host", action="append", help="ID узла, можно повторять")
    parser.add_argument("--from", dest="start", type=timestamp, required=True, help="начало интервала включительно")
    parser.add_argument("--until", type=timestamp, required=True, help="конец интервала исключительно")
    parser.add_argument("--level", action="append", choices=LEVELS, help="уровень, можно повторять")
    parser.add_argument("--keyword", default="", help="подстрока в тексте сообщения без учёта регистра")
    parser.add_argument("--code", help="точный код события без учёта регистра")
    parser.add_argument("--include-undated", action="store_true", help="добавить записи без времени в конец")
    parser.add_argument("--raw", action="store_true", help="добавить исходные записи")
    parser.add_argument("--json", action="store_true", help="вывести один объект JSON")
    args = parser.parse_args(argv)
    if args.start >= args.until:
        parser.error("--until должен быть позже --from")
    try:
        hosts = load_hosts(args.config)
    except (OSError, ValueError) as exc:
        parser.error(f"{args.config}: {exc}")
    names = list(dict.fromkeys(args.host or hosts))
    if unknown := [name for name in names if name not in hosts]:
        parser.error(f"неизвестные узлы: {', '.join(unknown)}")
    query = Query(args.start, args.until, frozenset(args.level or []), args.keyword, args.code, args.include_undated)
    events, statuses = search([hosts[name] for name in names], query)
    if args.json:
        print(json.dumps({"events": [event.as_dict(args.raw) for event in events],
                          "sources": [status.as_dict() for status in statuses]}, ensure_ascii=False, indent=2))
    else:
        print_result(events, statuses, args.raw)
    return exit_code(statuses)
