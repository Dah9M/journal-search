import subprocess
from dataclasses import dataclass

from .model import Host, State


@dataclass(frozen=True)
class CommandResult:
    output: str
    error: str | None = None
    state: State = "ok"
    stderr: str = ""


def run_command(host: Host, command: str) -> CommandResult:
    args = [
        "ssh", "-F", "/dev/null", "-T", "-n",
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=none", "-o", f'UserKnownHostsFile="{host.known_hosts}"',
        "-o", "UpdateHostKeys=no", "-o", "PreferredAuthentications=publickey",
        "-o", f"ConnectTimeout={host.connect_timeout}",
        "-p", str(host.port), "-l", host.user,
    ]
    if host.identity_file:
        args += ["-o", "IdentitiesOnly=yes", "-i", str(host.identity_file)]
    try:
        result = subprocess.run(
            [*args, "--", host.address, command], capture_output=True,
            timeout=host.connect_timeout + host.read_timeout,
        )
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"").decode("utf-8", errors="replace")
        # A terminated process can leave an incomplete last line.
        return CommandResult(output.rpartition("\n")[0], "Истёк таймаут SSH-команды", "read_error")
    except OSError as exc:
        return CommandResult("", str(exc), "connection_error")
    output = result.stdout.decode("utf-8-sig", errors="replace")
    if result.returncode:
        error = result.stderr.decode("utf-8", errors="replace").strip()
        state = "connection_error" if result.returncode == 255 and not output else "read_error"
        return CommandResult(output, error or f"Код SSH-команды {result.returncode}", state)
    return CommandResult(output, stderr=result.stderr.decode("utf-8", errors="replace").strip())
