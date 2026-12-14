"""Inventory model: loads and validates inventory.yaml."""
from __future__ import annotations

import re
from enum import Enum
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, field_validator, model_validator


class Kind(str, Enum):
    vps = "vps"
    shared = "shared"
    external = "external"


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    kind: Kind
    ssh: str | None = None          # ~/.ssh/config Host alias
    probe: bool = True
    provider: str | None = None
    docroot: str | list[str] | None = None   # one web root, or a list (several sites per account)
    php: str | None = None          # web PHP as set in the provider panel ("8.4"); ssh can't see it
    updates: Literal["auto", "manual"] = "auto"   # manual: updated by hand on purpose (no ▲ for
                                                  # missing unattended-upgrades, only i)
    ignore: list[str] = []          # rule ids not to run for this asset (plus the global ones)
    notes: str | None = None
    sites: list[str] = []

    @field_validator("php", mode="before")
    @classmethod
    def _php_quoted(cls, v):
        if isinstance(v, (int, float)):     # YAML 8.10 would read as 8.1
            raise ValueError(f'quote the PHP branch: php: "{v}"')
        return v

    @model_validator(mode="after")
    def _check(self) -> "Asset":
        if self.kind is Kind.external:
            self.probe = False
        if self.php is not None and not re.fullmatch(r"\d+\.\d+", str(self.php)):
            raise ValueError(f"{self.name}: php must be a branch like \"8.4\" (quoted), got {self.php!r}")
        if self.probe and not self.ssh:
            raise ValueError(f"{self.name}: probe is on but no 'ssh' alias given")
        return self

    @property
    def docroots(self) -> list[str]:
        if self.docroot is None:
            return []
        return [self.docroot] if isinstance(self.docroot, str) else list(self.docroot)

    @property
    def probes(self) -> bool:
        return self.probe and self.ssh is not None


class Client(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    assets: list[Asset] = []


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ignore: list[str] = []          # rule ids not to run for any asset
    clients: list[Client] = []

    def assets(self) -> list[tuple[Client, Asset]]:
        return [(c, a) for c in self.clients for a in c.assets]

    @model_validator(mode="after")
    def _unique(self) -> "Inventory":
        seen: set[str] = set()
        for _, a in self.assets():
            if a.name in seen:
                raise ValueError(f"duplicate asset name: {a.name}")
            seen.add(a.name)
            a.ignore = list(dict.fromkeys([*self.ignore, *a.ignore]))   # global first, no doubles
        return self


def load(path: str | Path) -> Inventory:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return Inventory.model_validate(data)
