"""WordPress and Drupal versions against their update services (cached, core/latest.py)."""
from __future__ import annotations

import re
import shlex
from datetime import date

from .. import Context, Facts, Finding, rule
from ..common import ago
from ... import latest


DRUPAL_SOON = 60    # Drupal ends a minor branch every six months: a shorter warning


def _cms_sites(r: Facts, key: str) -> list[tuple[str, str]]:
    """'wordpress' / 'drupal' facts "<path> <version>" -> (path, version)."""
    out = []
    for line in r.all(key):
        path, _, ver = line.rpartition(" ")
        if path and ver:
            out.append((path, ver))
    return out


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
    for path, ver in _cms_sites(ctx, "wordpress"):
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


@rule("drupal")
def drupal_versions(ctx: Context) -> list[Finding]:
    """Each Drupal install against updates.drupal.org (cached a day, core/latest.py).
    Drupal marks releases with known vulnerabilities "Insecure" (■); a branch outside
    the supported ones, or past its end date (endoflife.date), gets no fixes (■); a
    branch ending within DRUPAL_SOON days is (▲); a newer bug-fix release is (i).
    The command assumes the usual composer layout (docroot <project>/web)."""
    cached = ctx.latest or {}
    data = cached.get("drupal")
    if not data or not data.get("supported"):
        return []
    supported, tops = data["supported"], data["branch_latest"]
    ends = cached.get("drupal_eol") or {}
    today = ctx.today
    insecure = set(data.get("insecure", []))
    out = []
    for path, ver in _cms_sites(ctx, "drupal"):
        if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
            continue
        b = latest.branch(ver)
        top = tops.get(b, ver)
        cmd = None
        if path.rstrip("/").endswith("/web"):
            project = path.rstrip("/")[:-len("/web")]
            cmd = (f"cd {shlex.quote(project)} && composer update 'drupal/core-*' "
                   f"--with-all-dependencies && vendor/bin/drush updatedb")
        if b not in supported:
            same = [s for s in supported if s.split(".")[0] == b.split(".")[0]]
            target = tops.get(max(same or supported, key=latest.vkey) if same
                              else min(supported, key=latest.vkey), "a supported release")
            out.append(Finding(
                "drupal", "fail", f"Drupal {ver}: branch {b} is no longer supported",
                f"{path}: no security fixes; supported branches are {', '.join(supported)}",
                cmd if same else None,
                f"update to {target}" + ("" if same else " (a major upgrade)")))
        elif ver in insecure:
            out.append(Finding(
                "drupal", "fail", f"Drupal {ver} is marked insecure",
                f"{path}: known security issues, fixed in {top}", cmd,
                f"update to {top} (composer), then run the database updates"))
        elif b in ends and (date.fromisoformat(ends[b]) - today).days <= DRUPAL_SOON:
            end = date.fromisoformat(ends[b])
            major = int(b.split(".")[0])
            later = sorted((s for s in supported if latest.vkey(s) > latest.vkey(b)
                            and not (s in ends and date.fromisoformat(ends[s]) <= end)),
                           key=latest.vkey)
            same = [s for s in later if int(s.split(".")[0]) == major]
            if same:
                action, step_cmd = f"update to {tops.get(same[0], same[0])}", cmd
            elif later:
                action = f"upgrade to Drupal {later[0].split('.')[0]} (a major upgrade)"
                step_cmd = None
            else:
                action, step_cmd = "upgrade to a supported Drupal release", None
            past = today >= end
            out.append(Finding(
                "drupal", "fail" if past else "warn",
                f"Drupal {b} support {'ended' if past else 'ends'} {end}",
                f"{path}: security support {'ended' if past else 'ends'} {end} "
                f"({ago(end, today)})", step_cmd, action))
        elif latest.vkey(ver) < latest.vkey(top):
            out.append(Finding(
                "drupal", "info", f"Drupal {top} available",
                f"{path}: bug-fix release of {b}", cmd, "update when convenient"))
    return out
