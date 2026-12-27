# probe: updates (pending apt updates, unattended-upgrades).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# pending package updates (simulation, works without root), one line each:
#   apt_update=<package> <installed version> <new version> [security]
# from "Inst nginx [1.22.1-9] (1.22.1-10 Debian-Security:12/stable-security [amd64])".
# --with-new-pkgs as `apt upgrade` does: without it, updates that bring a new package (every
# new kernel) are kept back and go unseen. Those new packages themselves aren't updates.
# apt failing or timing out gives no facts at all, not "up to date"
if has apt-get && inst=$(LC_ALL=C timeout 30 apt-get -s -o Debug::NoLocking=1 --with-new-pkgs upgrade 2>/dev/null); then
  printf '%s\n' "$inst" | awk '
    $1 == "Inst" && $3 ~ /^\[/ {
      old = substr($3, 2, length($3) - 2)
      new = $4; gsub(/[()]/, "", new)
      from = ""; for (k = 5; k <= NF; k++) from = from " " tolower($k)
      s = from ~ /security/; up++; sec += s
      print "apt_update=" $2 " " old " " new (s ? " security" : "")
    }
    END { print "apt_upgradable=" up + 0; print "apt_security=" sec + 0 }'
fi

# where pending updates come from, one line per source that has the new version:
#   apt_from=<package> <the source's release line, plus its site>
# "apt-cache policy" lists the sources with their release lines, "apt-cache policy <package>"
# the versions with their sources; both name a source alike ("https://... noble/main amd64 Packages")
pending=$(printf '%s\n' "${inst:-}" | awk '$1 == "Inst" && $3 ~ /^\[/ { print $2 }')
if [ -n "$pending" ] && has apt-cache; then
  { LC_ALL=C apt-cache policy; echo "=== packages"; LC_ALL=C apt-cache policy $pending; } 2>/dev/null |
    awk '
      function src(  i, s) { s = $2; for (i = 3; i <= NF; i++) s = s " " $i; return s }
      $0 == "=== packages" { packages = 1; next }
      !packages && $1 ~ /^-?[0-9]+$/ { key = (NF > 2) ? src() : ""; next }
      !packages && $1 == "release" && key != "" {
        sub(/^ *release /, ""); sub(/,b=[^,]*/, ""); of[key] = $0; next }
      !packages && $1 == "origin" && (key in of) { of[key] = of[key] ",site=" $2; next }
      packages && /^[^ ]/ { pkg = $1; sub(/:$/, "", pkg); next }
      packages && $1 == "Candidate:" { want = $2; next }
      packages && ($1 == "***" || NF == 2) { version = ($1 == "***") ? $2 : $1; next }
      packages && version == want && $1 ~ /^-?[0-9]+$/ && (src() in of) {
        line = pkg " " of[src()]; if (!(line in seen)) { seen[line]; print "apt_from=" line } }'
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
    -e 's/^Unattended-Upgrade::Origins-Pattern::[^ ]* "\(.*\)";$/uu_origin=\1/p' \
    -e 's/^Unattended-Upgrade::Allowed-Origins::[^ ]* "\(.*\):\(.*\)";$/uu_origin=origin=\1,archive=\2/p' \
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
