# servershed probe: read-only, no sudo, POSIX sh. Assembled by core/collect.py from
# this head and core/checks/<topic>/probe.sh, each topic in its own subshell; run as
# ssh -T host sh -s -- [docroot...]. Output: one "key=value" per line, repeated keys form
# lists. Never prints secrets. Best-effort: a missing tool just means a missing key.

kv() { printf '%s=%s\n' "$1" "$(printf '%s' "$2" | tr '\n\r' '  ')"; }
has() { command -v "$1" >/dev/null 2>&1; }

kv probe_version 4
