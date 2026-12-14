# probe: ssh (sshd password / root login settings).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# Root-only views are out: only what any user can read.

# sshd: its config in sshd's own reading order (Include expanded where it stands; the
# first value of a keyword wins). Values after an unreadable file get " unsure": that
# file may set them first. Match blocks are conditional: the rest of that file is skipped.
if [ -r /etc/ssh/sshd_config ]; then
  kv sshd_checked 1
  awk '
    function rd(file,   line, n, w, i, j, k, pat, cmd, g, list, m) {
      if ((getline line < file) < 0) { print "sshd_unreadable=" file; unsure = 1; return }
      do {
        sub(/#.*/, "", line); sub(/^[ \t]+/, "", line)
        n = split(line, w, /[ \t=]+/)
        if (n < 2) continue
        k = tolower(w[1])
        if (k == "match") { print "sshd_match=1"; break }
        if (k == "include") {
          for (i = 2; i <= n; i++) {
            pat = w[i]; if (pat !~ /^\//) pat = "/etc/ssh/" pat
            cmd = "for f in " pat "; do [ -e \"$f\" ] && echo \"$f\"; done"
            m = 0; while ((cmd | getline g) > 0) list[++m] = g
            close(cmd)
            for (j = 1; j <= m; j++) rd(list[j])
          }
          continue
        }
        if (k == "challengeresponseauthentication") k = "kbdinteractiveauthentication"
        key = (k == "passwordauthentication") ? "sshd_password" : \
              (k == "kbdinteractiveauthentication") ? "sshd_kbd" : \
              (k == "permitrootlogin") ? "sshd_root" : ""
        if (key != "" && !(key in seen)) {
          seen[key] = 1
          print key "=" tolower(w[2]) (unsure ? " unsure" : "")
        }
      } while ((getline line < file) > 0)
      close(file)
    }
    BEGIN { rd("/etc/ssh/sshd_config") }' 2>/dev/null
fi
