"""Sites (the inventory's and those found in nginx, core/known.py): HTTPS, certificate and
DNS checked from this machine (core/sites.py), and what appeared in or left nginx."""
from __future__ import annotations

import ipaddress
import shlex

from .. import Context, Finding, rule
from ... import known
from ...inventory import Kind
from ...sites import ascii_host

CERT_SOON = 20      # Let's Encrypt renews at 30 days left: under 20, renewal is failing


@rule("site", without_probe=True)
def site_reachable(ctx: Context) -> list[Finding]:
    """Each site from outside: no DNS, no HTTPS answer or a certificate that
    doesn't verify (■); server error 5xx, certificate expiring (▲). Any kind of asset."""
    out = []
    for host, s in ctx.sites.items():
        name = shlex.quote(ascii_host(host))
        if s.dns_error:
            out.append(Finding(
                "site", "fail", f"{host} doesn't resolve", s.dns_error,
                f"dig +short {name} A {name} AAAA",
                "check the domain's DNS records and that the domain is still registered"))
        elif s.https_error:
            cert = s.https_error.startswith("certificate")
            out.append(Finding(
                "site", "fail",
                f"{host}: certificate not valid" if cert else f"{host} doesn't answer over HTTPS",
                s.https_error,
                f"echo | openssl s_client -connect {name}:443 -servername {name} 2>/dev/null "
                f"| openssl x509 -noout -dates -subject -ext subjectAltName"
                if cert else f"curl -sSI https://{name}/",
                "renew or reissue the certificate" if cert else "check the web server"))
        else:
            if s.status is not None and s.status >= 500:
                out.append(Finding(
                    "site", "warn", f"{host} answers {s.status}", "server error on HEAD /",
                    f"curl -sSI https://{name}/", "check the site's error log"))
            if s.cert_expires is not None:
                days = (s.cert_expires.date() - ctx.today).days
                if days < CERT_SOON:
                    out.append(Finding(
                        "site", "warn", f"{host}: certificate expires in {days} days",
                        f"valid until {s.cert_expires.date()}; automatic renewal is usually "
                        f"done by now", "sudo certbot renew --dry-run",
                        "check why renewal fails (certbot / the provider's panel)"))
    return out


def _public(addrs: list[str]) -> set[str]:
    """Probed "addr/len [flags]" → addresses that the internet can reach."""
    out = set()
    for a in addrs:
        ip = ipaddress.ip_address(a.split()[0].split("/")[0])
        if ip.is_global:
            out.add(str(ip))
    return out


@rule("site-dns", kinds={Kind.vps})
def site_dns(ctx: Context) -> list[Finding]:
    """A / AAAA of a site against the VPS's own addresses (▲ when they point
    elsewhere: the November IPv6 incident). Skipped for a family the VPS has no public
    address in (NAT: home server, cloud VM), since then DNS can't match by design, and for
    a site in `ignore:` as "site-dns:<site>" (e.g. another server in front of this one)."""
    v4, v6 = _public(ctx.all("ipv4")), _public(ctx.all("ipv6"))
    out = []
    for host, s in ctx.sites.items():
        if s.dns_error or f"site-dns:{host}" in ctx.asset.ignore:
            continue
        wrong = ([a for a in s.a if v4 and a not in v4] +
                 [a for a in s.aaaa if v6 and a not in v6] +
                 [a for a in s.aaaa if not v6 and v4])           # AAAA, host has no IPv6
        if wrong:
            name = shlex.quote(ascii_host(host))
            out.append(Finding(
                "site-dns", "warn", f"{host} points elsewhere",
                f"DNS has {', '.join(wrong)}, not an address of this server",
                f"dig +short {name} A {name} AAAA",
                "fix the DNS record, or move the site to the asset that serves it"))
    return out


@rule("site-gone", kinds={Kind.vps}, needs={"nginx_checked"})
def site_gone(ctx: Context) -> list[Finding]:
    """A saved site (core/known.py) that nginx no longer has (▲), until it's back or its
    line is deleted from the file."""
    served = {known.key(h) for h in known.hostnames(ctx.all("nginx_name"))}
    return [Finding(
        "site-gone", "warn", f"{host} is no longer in nginx",
        "it was in this server's nginx config before",
        f"grep -rlF {shlex.quote(ascii_host(host))} /etc/nginx/",
        f"re-enable it, or if it was removed on purpose, delete its line from {known.path()}")
        for host in ctx.known_sites if known.key(host) not in served]


@rule("site-new", kinds={Kind.vps}, needs={"nginx_checked"})
def site_new(ctx: Context) -> list[Finding]:
    """Sites that showed up in nginx with the last refresh (i): saved and checked from now on."""
    if not ctx.new_sites:
        return []
    n = len(ctx.new_sites)
    return [Finding("site-new", "info", "new site" if n == 1 else f"{n} new sites",
                    f"{', '.join(ctx.new_sites)}: found in nginx, checked from now on")]
