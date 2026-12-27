# servershed

Local, read-only overview of VPSes and shared-hosting accounts. TUI first (Textual), CLI later.

![servershed design mockup: client and site tree on the left, findings with suggested commands on the right, an SSH session in a tmux pane below](docs/mockup.png)

*Design mockup with fictional data: this is where servershed is heading, not what it looks like today.
The `p` paste of a finding's command into the ssh pane is not built yet.*

    python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
    .venv/bin/servershed                 # TUI: r refresh, R refresh all, s ssh, v raw facts, q quit
                                         # in its own tmux session (if tmux is installed): s opens
                                         # ssh in a pane below; a second start re-attaches
    .venv/bin/servershed --no-tmux       # same, in this terminal (s: ssh full screen)
    ln -s "$PWD/.venv/bin/servershed" ~/.local/bin/servershed
                                         # then `servershed [probe|lint]` from any directory; from
                                         # a source checkout the repo's inventory.yaml comes last
    .venv/bin/servershed --dev           # same, app.tcss reloads live on save
    .venv/bin/watchfiles --filter servershed.devtools.CodeFilter '.venv/bin/servershed --dev' src
                                         # restart on .py/.sh saves; app.tcss stays live
    .venv/bin/servershed lint                 # validate inventory.yaml
    .venv/bin/servershed probe [asset...]     # run the read-only probe, print raw facts
    .venv/bin/servershed probe --save tests/fixtures/local   # real output, git-ignored

Grey header or selection bar inside tmux: tmux isn't passing full colour through. Add
`set -as terminal-features ',xterm*:RGB'` to `~/.tmux.conf` and restart tmux.

Rule: the tool never changes a host. The probe is POSIX sh, no sudo, piped over the
system `ssh` (uses ~/.ssh/config). Assets with `kind: external` / `probe: false` are never ssh'd.

Sites are checked from your machine at startup and on refresh: a DNS lookup and one HTTPS
`HEAD /` each, for the certificate and the answer. On a VPS with nginx they come from its
`server_name` lines; `sites:` in the inventory is for everything else (shared hosting, external
assets, other web servers). Sites found in nginx are saved in `~/.local/state/servershed/sites.yaml`,
so one that disappears from nginx gets a warning. Removed it on purpose? Delete its line there.

Results are kept for a year in `~/.local/state/servershed/history.sqlite` (readable only by you),
so the TUI starts with the last ones, their marks dim until the refresh is through. An unreachable
server still shows its last known details. Below the findings: what changed in the last 7 days
(reboots, kernel, PHP, WordPress, Drupal and package updates so far). Deleting the file only loses the history.

The only other network access: once a day the TUI asks api.wordpress.org,
updates.drupal.org and endoflife.date for the current WordPress and Drupal releases
and Drupal's end-of-support dates (public data only,
nothing about your hosts is sent), cached in `~/.cache/servershed/latest.json`.
Offline, the last cached answer is used.

Inventory lookup: `-i PATH`, then `$SERVERSHED_INVENTORY`, then `./inventory.yaml`,
then `~/.config/servershed/inventory.yaml`.

Sensitive data stays out of git: `inventory.yaml`, `tests/fixtures/local/`, any `*.sqlite`
history and `.servershed/` cache are ignored. Start from `inventory.example.yaml`.

## License

Apache-2.0, see `LICENSE`.

## Leak guard

A pre-commit and commit-msg hook block commits that contain real estate data. Enable once per clone:

    git config core.hooksPath .githooks

Terms come from your git-ignored `inventory.yaml` (names, ssh aliases and what `ssh -G` resolves them
to, sites, docroots), the saved sites (see above) and `.servershed/denylist` (git-ignored, one term per line). Terms that also
appear in `inventory.example.yaml` are skipped. Check with `.venv/bin/python scripts/leak_guard.py terms`.
