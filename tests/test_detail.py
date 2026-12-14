"""Detail pane: fact colours come from findings (tui/detail.py)."""
from support import FIX, VPS, base, mk

from servershed.core.checks import evaluate
from servershed.tui.detail import _fact_styles


def test_fact_colour_comes_from_findings():
    from servershed.tui.detail import _fact_styles
    raw = (FIX / "example-vps.txt").read_text()
    styles = _fact_styles(evaluate(VPS, mk(raw)))
    assert "kernel" not in styles               # deliberate GRUB pin: only info
    assert styles["systemd"] == "yellow"        # failed unit
    assert "os" not in styles                   # Debian 12 on LTS is only info
    assert "disk" not in styles                 # no disk rule yet: plain


def test_apt_security_colours_updates_row():
    from servershed.tui.detail import _fact_styles
    styles = _fact_styles(evaluate(VPS, mk(base(apt_upgradable="5", apt_security="2"))))
    assert styles == {"updates": "yellow"}
    assert _fact_styles(evaluate(VPS, mk(base(apt_upgradable="5", apt_security="0")))) == {}
