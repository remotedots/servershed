"""The inventory's docroots: one that doesn't exist on the host."""
from __future__ import annotations

import shlex
from pathlib import PurePosixPath

from .. import Context, Finding, rule


@rule("docroot")
def docroot_missing(ctx: Context) -> list[Finding]:
    """A docroot from the inventory that isn't on the host: a wrong path, or a site that
    moved or was removed. Its WordPress / Drupal can't be checked until it's fixed (▲).
    The command lists the parent folder, to see what is there instead."""
    out = []
    for path in ctx.all("docroot_missing"):
        parent = str(PurePosixPath(path).parent)
        out.append(Finding(
            "docroot", "warn", f"docroot missing: {path}",
            "in the inventory but not on the host, so its site isn't checked",
            f"ls -la {shlex.quote(parent)}",
            "fix the docroot in inventory.yaml, or find where the site moved"))
    return out
