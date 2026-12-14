"""Kernels: pending reboot, GRUB pin (checks/kernel)."""
from support import FIX, SHARED, VPS, base, mk

from servershed.core.checks import evaluate
from servershed.core.checks.kernel.rule import kernel_split, newer_kernels


def test_kernel_versions_compare_numerically():
    assert kernel_split("6.1.0-56-cloud-amd64") == ((6, 1, 0, 56), "-cloud-amd64")
    r = mk(base(kernel="6.1.0-9-amd64") + "kernel_installed=6.1.0-10-amd64\n"
           "kernel_installed=6.1.0-11-cloud-amd64\nkernel_installed=6.1.0-8-amd64\n")
    assert newer_kernels(r) == ["6.1.0-10-amd64"]      # other flavors and older ones ignored


def test_reboot_pending_to_newest_kernel_without_pin():
    r = mk(base(kernel="6.1.0-54-amd64") + "kernel_installed=6.1.0-54-amd64\n"
           "kernel_installed=6.1.0-56-amd64\n")
    [f] = evaluate(VPS, r)
    assert f.reason == "running 6.1.0-54-amd64, 6.1.0-56-amd64 installed; up 1 day"
    assert f.cmd == "sudo systemctl reboot" and f.action == "reboot into 6.1.0-56-amd64"


PIN = "Advanced options for Debian GNU/Linux>Debian GNU/Linux, with Linux {}"


def pinned(running, pin, *installed):
    r = mk(base(kernel=running, grub_default=PIN.format(pin)) +
           "".join(f"kernel_installed={k}\n" for k in installed))
    return evaluate(VPS, r)


def test_pin_with_newer_kernel_offers_one_shot_test_not_reboot_pending():
    r = mk((FIX / "example-vps.txt").read_text())   # running -54, pinned -54, -56 installed
    found = evaluate(VPS, r)
    assert not [f for f in found if f.rule == "reboot-pending"]
    [f] = [f for f in found if f.rule == "grub-pin"]
    assert f.severity == "info" and f.title == "GRUB pinned to 6.1.0-54-amd64"
    assert f.cmd == ("sudo grub-reboot 'Advanced options for Debian GNU/Linux>"
                     "Debian GNU/Linux, with Linux 6.1.0-56-amd64' && sudo systemctl reboot")
    assert f.action == ("to test it: reboots now into 6.1.0-56-amd64 once; "
                        "reboot again to return to 6.1.0-54-amd64")


def test_pin_newer_than_running_is_reboot_pending():
    [f] = pinned("6.1.0-54-amd64", "6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64")
    assert f.rule == "reboot-pending" and f.cmd == "sudo systemctl reboot"
    assert f.reason.startswith("running 6.1.0-54-amd64, GRUB pinned to 6.1.0-56-amd64")


def test_pin_to_removed_kernel_warns():
    [f] = pinned("6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64")
    assert (f.rule, f.severity, f.cmd) == ("grub-pin", "warn", "sudoedit /etc/default/grub")


def test_running_newer_than_pin_says_next_reboot_goes_back():
    [f] = pinned("6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64")
    assert (f.rule, f.severity) == ("grub-pin", "info")
    assert f.reason == "the next reboot goes back to 6.1.0-54-amd64"


def test_pin_on_newest_installed_or_no_kernel_list_is_quiet():
    assert pinned("6.1.0-56-amd64", "6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64") == []
    assert pinned("6.1.0-54-amd64", "6.1.0-54-amd64") == []


def test_reboot_required_flag_plain_reboot():
    [f] = evaluate(VPS, mk(base(reboot_required="1")))
    assert f.reason == "reboot-required flag set; up 1 day"
    assert f.cmd == "sudo systemctl reboot"


def test_no_reboot_when_current_or_shared():
    assert evaluate(VPS, mk(base() + "kernel_installed=6.1.0-56-amd64\n")) == []
    assert evaluate(SHARED, mk(base(reboot_required="1"))) == []
    assert evaluate(VPS, None) == []
