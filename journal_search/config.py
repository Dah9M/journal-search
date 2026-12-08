import re
import tomllib
from datetime import timedelta, timezone
from pathlib import Path

from .model import Host

PLATFORMS = {"linux": "Linux", "windows": "Windows", "cisco": "Cisco IOS XE"}
SSH_FIELDS = {"port", "identity_file", "known_hosts", "connect_timeout", "read_timeout"}
PLATFORM_FIELDS = {"linux": set(), "windows": {"channels"}, "cisco": {"year", "timezone"}}


def string(value, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or any(ord(char) < 32 for char in value):
        raise ValueError(f"{label} должно быть непустой строкой без управляющих символов")
    return value


def integer(value, label: str, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{label} должно быть целым числом от 1 до {maximum}")
    return value


def parse_offset(value: str) -> timezone:
    if value in ("UTC", "Z"):
        return timezone.utc
    if not re.fullmatch(r"[+-](?:[01]\d|2[0-3]):[0-5]\d", value):
        raise ValueError("Часовой пояс должен быть UTC или смещением вида +05:00")
    minutes = int(value[1:3]) * 60 + int(value[4:6])
    return timezone(timedelta(minutes=minutes if value[0] == "+" else -minutes))


def load_hosts(path: Path) -> dict[str, Host]:
    with path.open("rb") as file:
        data = tomllib.load(file)
    defaults = data.get("ssh", {})
    entries = data.get("hosts")
    if set(data) - {"ssh", "hosts"} or not isinstance(defaults, dict) or set(defaults) - SSH_FIELDS:
        raise ValueError("Допустимы таблицы [ssh] и [[hosts]] с поддерживаемыми параметрами")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Укажите хотя бы один узел в [[hosts]]")

    def local_path(value, label: str) -> Path:
        return path.parent / Path(string(value, label)).expanduser()

    hosts = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Каждый элемент hosts должен быть таблицей")
        name = string(entry.get("id"), "id")
        try:
            platform = string(entry.get("platform"), "platform").lower()
            if platform not in PLATFORMS:
                raise ValueError("platform должен быть linux, windows или cisco")
            allowed = {"id", "platform", "address", "user"} | SSH_FIELDS | PLATFORM_FIELDS[platform]
            if extra := set(entry) - allowed:
                raise ValueError(f"неизвестные параметры: {', '.join(sorted(extra))}")
            if name in hosts:
                raise ValueError("повторяющийся ID")
            options = defaults | entry
            address = string(options.get("address"), "address")
            user = string(options.get("user"), "user")
            if not re.fullmatch(r"[\w.:%-]+", address) or address.startswith("-") or user.startswith("-"):
                raise ValueError("недопустимый адрес или пользователь SSH")
            channels = options.get("channels", ["System", "Application"])
            if not isinstance(channels, list) or not channels:
                raise ValueError("channels должен быть непустым массивом строк")
            hosts[name] = Host(
                name=name, address=address, platform=PLATFORMS[platform], user=user,
                known_hosts=local_path(options.get("known_hosts", "~/.ssh/known_hosts"), "known_hosts"),
                port=integer(options.get("port", 22), "port", 65535),
                identity_file=local_path(options["identity_file"], "identity_file") if "identity_file" in options else None,
                connect_timeout=integer(options.get("connect_timeout", 10), "connect_timeout", 86400),
                read_timeout=integer(options.get("read_timeout", 30), "read_timeout", 86400),
                channels=tuple(dict.fromkeys(string(channel, "канал") for channel in channels)),
                cisco_year=integer(options["year"], "year", 9999) if "year" in options else None,
                cisco_zone=parse_offset(string(options["timezone"], "timezone")) if "timezone" in options else None,
            )
        except (ValueError, RuntimeError) as exc:
            raise ValueError(f"Узел {name}: {exc}") from exc
    return hosts
