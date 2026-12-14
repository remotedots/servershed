"""probe.sh output: parsing, fixtures, the sshd config reader."""
import subprocess
from pathlib import Path

from support import FIX

from servershed.core.collect import parse


def test_fixtures_parse_and_complete():
    # committed synthetic fixtures + real ones in fixtures/local/ (git-ignored) if present
    files = sorted(FIX.glob("*.txt")) + sorted((FIX / "local").glob("*.txt"))
    assert files
    for f in files:
        facts = parse(f.read_text())
        assert facts.get("probe_done") == ["1"], f.name
        # unit names only, never wrapped description fragments
        for u in facts.get("unit_failed", []):
            assert " " not in u and "." in u, (f.name, u)
        # each php binary listed once
        bins = facts.get("php_bin", [])
        assert len(bins) == len(set(bins)), f.name


def test_parse_ignores_noise():
    assert parse("a=1\na=2\n  junk line\n=x\nkey with space=y\n") == {"a": ["1", "2"]}


def _sshd_awk(root: Path) -> str:
    """The probe's sshd awk program, pointed at a test directory instead of /etc/ssh."""
    src = (Path(__file__).parents[1] / "src/servershed/core/probe.sh").read_text()
    start = src.index("  awk '\n    function rd(")
    body = src[start + len("  awk '\n"):src.index("' 2>/dev/null", start)]
    return body.replace("/etc/ssh/", f"{root}/")


def test_probe_sshd_parser_include_first_value_unreadable_and_match(tmp_path):
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    (tmp_path / "sshd_config").write_text(
        "Include sshd_config.d/*.conf\nPasswordAuthentication yes\n"
        "KbdInteractiveAuthentication no\nMatch User bob\n  PermitRootLogin yes\n")
    (d / "10-a.conf").write_text("  passwordauthentication=no # keys only\n")
    secret = d / "50-b.conf"
    secret.write_text("PermitRootLogin prohibit-password\n")
    secret.chmod(0)
    try:
        out = subprocess.run(["awk", _sshd_awk(tmp_path)], capture_output=True, text=True,
                             check=True).stdout
    finally:
        secret.chmod(0o600)
    facts = parse(out)
    assert facts["sshd_password"] == ["no"]              # the include came first
    assert facts["sshd_kbd"] == ["no unsure"]            # after the unreadable file
    assert facts["sshd_match"] == ["1"] and "sshd_root" not in facts   # Match: skipped
    assert facts["sshd_unreadable"] == [str(secret)]
