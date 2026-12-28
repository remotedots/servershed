# Development

    git clone https://github.com/remotedots/servershed && cd servershed
    python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
    git config core.hooksPath .githooks       # leak guard, see below
    .venv/bin/pytest

To run your checkout from any directory:

    ln -s "$PWD/.venv/bin/servershed" ~/.local/bin/servershed

From a source checkout, the repo's own `inventory.yaml` (git-ignored) is the last place
servershed looks for an inventory.

## Live reload

    .venv/bin/servershed --dev                # app.tcss reloads on save
    .venv/bin/watchfiles --filter servershed.devtools.CodeFilter '.venv/bin/servershed --dev' src
                                              # also restarts on .py/.sh saves

## Checks

Each topic has a folder in `src/servershed/core/checks/` with a `probe.sh` (what to read on the
server), a `rule.py` (what to make of it), or both. Its tests are in `tests/rules/`.

The probe never changes a host: POSIX sh, no sudo, read-only.

To save real probe output for local tests (git-ignored):

    .venv/bin/servershed probe --save tests/fixtures/local

## Screenshot

`docs/screenshot.png` is the real app with fictional servers. Make it again after UI changes
(needs chromium):

    .venv/bin/python scripts/screenshot.py

## Leak guard

`inventory.yaml`, `tests/fixtures/local/`, any `*.sqlite` history and `.servershed/` are
git-ignored. On top of that, a pre-commit and a commit-msg hook block commits that contain data
about your real servers.

Terms come from your `inventory.yaml` (names, ssh aliases and what `ssh -G` resolves them to,
sites, docroots), the saved sites (`~/.local/state/servershed/sites.yaml`) and
`.servershed/denylist` (one term per line). Terms that also appear in `inventory.example.yaml`
are skipped. To see how many are active:

    .venv/bin/python scripts/leak_guard.py terms
