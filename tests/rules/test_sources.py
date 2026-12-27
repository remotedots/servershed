"""Package sources: which ones automatic updates cover (checks/updates/sources.py)."""
import os
import subprocess
from pathlib import Path

from support import VPS, base, mk

from servershed.core.checks import evaluate
from servershed.core.collect import parse

DEBIAN = ["origin=Debian,codename=${distro_codename},label=Debian",
          "origin=Debian,codename=${distro_codename}-security,label=Debian-Security"]
MAIN = "v=12.9,o=Debian,a=stable,n=bookworm,l=Debian,c=main,site=deb.debian.org"
SEC = "v=12,o=Debian,a=stable-security,n=bookworm-security,l=Debian-Security,c=main,site=security.debian.org"
UPD = "v=12-updates,o=Debian,a=stable-updates,n=bookworm-updates,l=Debian,c=main,site=deb.debian.org"
OTHER = "o=Example Tools,a=bookworm,n=bookworm,c=main,site=apt.example"


def host(updates=(), froms=(), origins=DEBIAN, **facts):
    sec = sum(u.endswith(" security") for u in updates)
    head = dict(os_id="debian", os_codename="bookworm", uu_installed="1", uu_periodic="1",
                uu_timer="enabled", apt_upgradable=str(len(updates)), apt_security=str(sec)) | facts
    lines = [f"apt_update={u}" for u in updates] + [f"apt_from={f}" for f in froms]
    lines += [f"uu_origin={o}" for o in origins]
    return mk(base(**head) + "".join(f"{l}\n" for l in lines))


def finding(r):
    [f] = [f for f in evaluate(VPS, r) if f.rule.startswith("apt")]
    return f


def test_update_from_another_source():
    f = finding(host(["tool 1.0 1.1"], [f"tool {OTHER}"]))
    assert f.reason == ("tool 1.0 → 1.1; not marked as a security update; "
                        "not installed automatically (Example Tools)")
    f = finding(host(["tool 1.0 1.1"], [f"tool {OTHER}"], uu_periodic="0"))
    assert "automatically" not in f.reason


def test_the_hosts_own_setting_decides():
    for allowed in ("site=apt.example", "origin=Example*", "o=Example Tools,a=${distro_codename}"):
        f = finding(host(["tool 1.0 1.1"], [f"tool {OTHER}"], origins=[*DEBIAN, allowed]))
        assert "automatically" not in f.reason, allowed


def test_ubuntus_own_updates_source():
    ubuntu = dict(os_id="ubuntu", os_codename="noble",
                  origins=["origin=${distro_id},archive=${distro_codename}-security"])
    f = finding(host(["tz 1 2"], ["tz o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main"], **ubuntu))
    assert f.reason == "tz 1 → 2; not a security update; not installed automatically (noble-updates)"
    both = ["tz o=Ubuntu,a=noble-updates,n=noble", "tz o=Ubuntu,a=noble-security,n=noble"]
    assert "automatically" not in finding(host(["tz 1 2"], both, **ubuntu)).reason


def test_automatic_update_gets_no_note_also_when_in_two_sources():
    f = finding(host(["curl 7 8"], [f"curl {UPD}", f"curl {MAIN}"]))
    assert f.reason == "curl 7 → 8; not a security update"


def test_mixed_updates_are_counted_by_source():
    f = finding(host(["curl 7 8", "tool 1 2", "lib 1 2", "tz 1 2"],
                     [f"curl {MAIN}", f"tool {OTHER}", f"lib {OTHER}", f"tz {UPD}"]))
    assert f.reason == ("curl, tool, lib, tz; none marked as a security update; not installed "
                        "automatically: 2 from Example Tools, 1 from bookworm-updates")


def test_security_update_that_needs_a_person_is_not_called_automatic():
    timing = dict(apt_lists_age_s="3600", uu_run_age_s="18000")     # the next run comes first
    r = host(["ssl 1 2 security"], [f"ssl {SEC}"], **timing)
    assert finding(r).severity == "info" and "the next one installs them" in finding(r).reason
    r = host(["ssl 1 2 security"], [f"ssl {SEC}"], origins=DEBIAN[:1], **timing)
    assert finding(r).severity == "warn"
    assert finding(r).reason.endswith("not installed automatically (bookworm-security)")


POLICY = """Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 https://apt.example/deb bookworm/main amd64 Packages
     release o=Example Tools,a=bookworm,n=bookworm,c=main,b=amd64
     origin apt.example
 500 http://deb.debian.org/debian bookworm/main arm64 Packages
     release v=12.9,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=arm64
     origin deb.debian.org
 500 http://deb.debian.org/debian bookworm/main amd64 Packages
     release v=12.9,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64
     origin deb.debian.org
Pinned packages:
     php -> 1.0 with priority 900
"""
PACKAGE = """tool:
  Installed: 1.0
  Candidate: 1.1
  Version table:
     1.1 500
        500 https://apt.example/deb bookworm/main amd64 Packages
 *** 1.0 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
"""


def test_probe_joins_sources_and_pending_packages(tmp_path):
    def fake(name, body):
        (tmp_path / name).write_text("#!/bin/sh\n" + body)
        (tmp_path / name).chmod(0o755)
    fake("apt-get", "echo 'Inst tool [1.0] (1.1 bookworm [amd64])'\n")
    fake("apt-cache", f"if [ $# = 1 ]; then cat <<'X'\n{POLICY}X\nelse cat <<'X'\n{PACKAGE}X\nfi\n")
    fake("dpkg-query", "echo ii\n")
    fake("apt-config", """cat <<'X'
Unattended-Upgrade::Origins-Pattern "";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename},label=Debian";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
X
""")
    checks = Path(__file__).parents[2] / "src/servershed/core/checks"
    out = subprocess.run(
        ["sh", "-s"], capture_output=True, text=True,
        input=(checks / "probe_head.sh").read_text() + (checks / "updates/probe.sh").read_text(),
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}).stdout
    facts = parse(out)
    tools = "o=Example Tools,a=bookworm,n=bookworm,c=main,site=apt.example"
    assert facts["apt_from"] == [f"tool {tools}"]
    assert facts["uu_origin"] == ["origin=Debian,codename=${distro_codename},label=Debian",
                                  "origin=${distro_id},archive=${distro_codename}-security"]
