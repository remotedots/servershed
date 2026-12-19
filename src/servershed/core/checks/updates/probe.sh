# probe: updates (pending apt updates, unattended-upgrades).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# pending package updates (simulation, works without root)
if has apt-get; then
  up=$(LC_ALL=C timeout 30 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst ')
  kv apt_upgradable "$up"
  sec=$(LC_ALL=C timeout 30 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst ' | grep -ci security)
  kv apt_security "$sec"
fi

# Root-only views are out: only what any user can read.

# unattended-upgrades: package, apt's switch, the timer that runs it, kernel cleanup, holds
if has dpkg-query && has apt-config; then
  case "$(dpkg-query -W -f '${db:Status-Abbrev}' unattended-upgrades 2>/dev/null)" in
    ii*) kv uu_installed 1 ;;
    *) kv uu_installed 0 ;;
  esac
  apt-config dump 2>/dev/null | sed -n \
    -e 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/uu_periodic=\1/p' \
    -e 's/^Unattended-Upgrade::Remove-Unused-Kernel-Packages "\(.*\)";$/uu_remove_kernels=\1/p'
  has systemctl && kv uu_timer "$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)"
  has apt-mark && apt-mark showhold 2>/dev/null | sed 's/^/apt_hold=/'
  # seconds since the last package-list refresh and the last automatic run (world-readable,
  # host clock, so no skew): lists newer than the run = the next run has not seen these
  # updates yet. Ubuntu stamps a refresh; Debian doesn't, but lists/partial changes on each.
  now=$(date +%s)
  t=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null ||
      stat -c %Y /var/lib/apt/lists/partial 2>/dev/null) && kv apt_lists_age_s $((now - t))
  t=$(stat -c %Y /var/lib/apt/periodic/unattended-upgrades-stamp 2>/dev/null) &&
    kv uu_run_age_s $((now - t))
fi
