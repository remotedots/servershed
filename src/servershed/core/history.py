"""Every probe and site check, kept in SQLite. Storage only: it knows results, not what they
mean or how they're shown.

A probe is stored as its raw output and parsed again when read, so facts a later version
understands better come out better for old probes too. Methods raise sqlite3.Error or OSError;
the caller decides what a broken history means (the TUI goes on without it)."""
from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .collect import ProbeResult, parse
from .sites import Site
from .state import state_dir

KEEP = timedelta(days=365)
VERSION = 1
SCHEMA = """
CREATE TABLE probes (asset TEXT NOT NULL, at REAL NOT NULL, ok INTEGER NOT NULL,
                     error TEXT, seconds REAL NOT NULL, raw TEXT NOT NULL);
CREATE INDEX probes_asset_at ON probes (asset, at);
CREATE TABLE sites (host TEXT NOT NULL, at REAL NOT NULL, data TEXT NOT NULL);
CREATE INDEX sites_host_at ON sites (host, at);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _time(at: float) -> datetime:
    return datetime.fromtimestamp(at, timezone.utc)


PROBE = "at, ok, error, seconds, raw"


def _probe(asset: str, row: tuple) -> ProbeResult:
    at, ok, error, seconds, raw = row
    return ProbeResult(asset, bool(ok), parse(raw), error, raw, seconds, _time(at))


def _dump(site: Site) -> str:
    d = asdict(site)
    del d["host"], d["at"]              # columns of their own
    if site.cert_expires:
        d["cert_expires"] = site.cert_expires.isoformat()
    return json.dumps(d)


def _load(host: str, at: float, data: str) -> Site:
    d = json.loads(data)
    if d.get("cert_expires"):
        d["cert_expires"] = datetime.fromisoformat(d["cert_expires"])
    return Site(host, at=_time(at), **d)


class History:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or state_dir() / "history.sqlite"
        self._conn: sqlite3.Connection | None = None

    def _db(self) -> sqlite3.Connection:
        """Opened on first use: created if needed (readable only by the user), old rows dropped."""
        if self._conn is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
            conn = sqlite3.connect(self.path)
            try:
                version = conn.execute("PRAGMA user_version").fetchone()[0]
                if version > VERSION:
                    raise sqlite3.DatabaseError("made by a newer servershed")
                if version == 0:
                    conn.executescript(f"BEGIN; {SCHEMA} PRAGMA user_version = {VERSION}; COMMIT;")
                with conn:
                    for table in ("probes", "sites"):
                        conn.execute(f"DELETE FROM {table} WHERE at < ?",
                                     ((_now() - KEEP).timestamp(),))
            except BaseException:
                conn.close()
                raise
            self._conn = conn
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ---------- probes ----------
    def save_probe(self, r: ProbeResult) -> None:
        with self._db() as db:
            db.execute("INSERT INTO probes VALUES (?, ?, ?, ?, ?, ?)",
                       (r.asset, (r.at or _now()).timestamp(), r.ok, r.error, r.seconds, r.raw))

    def last_probe(self, asset: str, ok_only: bool = False) -> ProbeResult | None:
        """The asset's newest probe, or its newest successful one."""
        row = self._db().execute(
            f"SELECT {PROBE} FROM probes WHERE asset = ? AND ok >= ? "
            "ORDER BY at DESC LIMIT 1", (asset, int(ok_only))).fetchone()
        return _probe(asset, row) if row else None

    def probes_since(self, asset: str, since: datetime) -> list[ProbeResult]:
        """The asset's successful probes since then, oldest first, plus the last one before
        (what the first of them can be compared with)."""
        rows = self._db().execute(
            f"SELECT {PROBE} FROM probes WHERE asset = :asset AND ok AND at >= coalesce("
            "(SELECT max(at) FROM probes WHERE asset = :asset AND ok AND at < :since), :since) "
            "ORDER BY at", {"asset": asset, "since": since.timestamp()})
        return [_probe(asset, row) for row in rows]

    # ---------- site checks ----------
    def save_sites(self, checked: list[Site]) -> None:
        with self._db() as db:
            db.executemany("INSERT INTO sites VALUES (?, ?, ?)",
                           [(s.host, (s.at or _now()).timestamp(), _dump(s)) for s in checked])

    def last_sites(self, hosts: list[str]) -> list[Site]:
        """The newest check of each of these hosts (those that have one)."""
        rows = (self._db().execute("SELECT host, at, data FROM sites WHERE host = ? "
                                   "ORDER BY at DESC LIMIT 1", (h,)).fetchone() for h in hosts)
        return [_load(*row) for row in rows if row]
