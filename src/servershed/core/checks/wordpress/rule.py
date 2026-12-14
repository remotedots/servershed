"""WordPress versions against api.wordpress.org (cached a day, core/latest.py)."""
from __future__ import annotations

import shlex

from .. import Context, Finding, rule
from ..common import path_versions
from ... import latest


@rule("wordpress")
def wordpress_versions(ctx: Context) -> list[Finding]:
    """Each WordPress install against api.wordpress.org (cached a day, core/latest.py).
    Behind within its branch: the newer one is a security / maintenance release (▲).
    Branch without updates any more: no security fixes (■). Older branch that is fully
    patched: still gets fixes, a newer major exists (i)."""
    data = (ctx.latest or {}).get("wordpress")
    if not data or not data.get("latest"):
        return []
    newest, branches = data["latest"], data["branches"]
    out = []
    for path, ver in path_versions(ctx, "wordpress"):
        b = latest.branch(ver)
        top = branches.get(b)
        cd = f"cd {shlex.quote(path)} && "
        if top is None:
            if latest.vkey(ver) >= latest.vkey(newest):
                continue                # newer than the service knows (pre-release)
            out.append(Finding(
                "wordpress", "fail", f"WordPress {ver} gets no security fixes",
                f"{path}: the {b} branch is no longer maintained; {newest} is current",
                cd + "wp core update && wp core update-db",
                f"update to {newest} (backup first; check theme and plugins)"))
        elif latest.vkey(ver) < latest.vkey(top):
            out.append(Finding(
                "wordpress", "warn", f"WordPress {ver} → {top}",
                f"{path}: {top} is the security and maintenance release of {b}",
                cd + "wp core update --minor && wp core update-db",
                "update in wp-admin or with WP-CLI"))
        elif b != latest.branch(newest):
            out.append(Finding(
                "wordpress", "info", f"WordPress {newest} available",
                f"{path}: {ver} is patched, {b} still gets security fixes",
                cd + "wp core update && wp core update-db",
                "update when convenient (backup first; check theme and plugins)"))
    return out
