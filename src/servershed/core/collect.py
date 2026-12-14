"""Run the read-only probe on hosts over the system ssh binary."""
from __future__ import annotations

import asyncio
import os
import re
import shlex
import tempfile
import time
from dataclasses import dataclass, field
from importlib.resources import files

from .inventory import Asset



def build_probe() -> str:
    """One script for one ssh session: the head (kv, has, probe_version), each topic's
    probe.sh in its own subshell (a failing topic can't cut off the rest), probe_done."""
    from .checks import TOPICS          # late: checks imports this module
    base = files("servershed.core.checks")
    parts = [base.joinpath("probe_head.sh").read_text()]
    for topic in TOPICS:
        snippet = base.joinpath(topic, "probe.sh")
        if snippet.is_file():
            parts.append(f"(\n{snippet.read_text().rstrip()}\n)\n")
    parts.append("kv probe_done 1\n")
    return "\n".join(parts)

SSH_OPTS = [
    "-T",                         # no tty: probe is piped on stdin
    "-o", "BatchMode=yes",        # never prompt for passwords
    "-o", "ConnectTimeout=10",
    "-o", "ServerAliveInterval=5",
    "-o", "ServerAliveCountMax=2",
]


def docroots(asset: Asset) -> list[str]:
    return asset.docroots


@dataclass
class ProbeResult:
    asset: str
    ok: bool
    facts: dict[str, list[str]] = field(default_factory=dict)
    error: str | None = None
    raw: str = ""
    seconds: float = 0.0

    def get(self, key: str, default: str | None = None) -> str | None:
        v = self.facts.get(key)
        return v[0] if v else default

    def all(self, key: str) -> list[str]:
        return self.facts.get(key, [])


def parse(raw: str) -> dict[str, list[str]]:
    facts: dict[str, list[str]] = {}
    for line in raw.splitlines():
        key, sep, value = line.partition("=")
        if sep and key and key.replace("_", "").isalnum():
            facts.setdefault(key, []).append(value.strip())
    return facts


_OFFERED = re.compile(r"Authentications that can continue: (\S+)")


def offered_methods(ssh_log: str) -> str | None:
    """sshd's first answer at login, from `ssh -v`: the methods it accepts for this user
    from this address ("publickey", "publickey,password"), its effective config including
    Match blocks and files only root can read."""
    m = _OFFERED.search(ssh_log)
    return m.group(1) if m else None


async def probe(asset: Asset, timeout: float = 90) -> ProbeResult:
    if not asset.probes:
        return ProbeResult(asset.name, ok=False, error="probe disabled")
    start = time.monotonic()
    fd, log = tempfile.mkstemp(prefix="servershed-ssh-", suffix=".log")
    os.close(fd)
    try:
        return await _probe(asset, timeout, start, log)
    finally:
        os.unlink(log)


async def _probe(asset: Asset, timeout: float, start: float, log: str) -> ProbeResult:
    # -v -E: ssh's debug lines go to the log file (for the offered auth methods), so
    # stderr keeps only real errors
    proc = await asyncio.create_subprocess_exec(
        "ssh", *SSH_OPTS, "-v", "-E", log, asset.ssh, "sh", "-s", "--",
        *(shlex.quote(d) for d in docroots(asset)),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(build_probe().encode()), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return ProbeResult(asset.name, ok=False, error=f"timeout after {timeout:.0f}s",
                           seconds=time.monotonic() - start)
    raw = out.decode(errors="replace")
    with open(log, errors="replace") as f:
        ssh_log = f.read()
    offered = offered_methods(ssh_log)
    if offered and "probe_done=" in raw:
        raw += f"ssh_auth_offered={offered}\n"      # seen by ssh on this side, not the probe
    facts = parse(raw)
    done = "probe_done" in facts
    error = None
    if proc.returncode != 0 or not done:
        # with -E, ssh writes its own errors to the log too: its last non-debug line
        said = [l for l in ssh_log.splitlines() if l.strip() and not l.startswith("debug")]
        error = (err.decode(errors="replace").strip().splitlines() or said or
                 [f"ssh exit {proc.returncode}"])[-1]
    return ProbeResult(asset.name, ok=done, facts=facts, error=error, raw=raw,
                       seconds=time.monotonic() - start)


async def probe_all(assets: list[Asset], limit: int = 8) -> list[ProbeResult]:
    sem = asyncio.Semaphore(limit)

    async def one(a: Asset) -> ProbeResult:
        async with sem:
            return await probe(a)

    return await asyncio.gather(*(one(a) for a in assets))
