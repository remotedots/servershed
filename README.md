# servershed

All the servers, shared-hosting accounts and websites you look after, in one terminal window:
what's outdated or broken, and the command to fix it.

![servershed: clients and their servers on the left; on the right one server's details, its findings with suggested commands, and what changed in the last 7 days](docs/screenshot.png)

*The real app, with fictional servers.*

- **Grouped by client.** VPSes, shared hosting and sites hosted elsewhere, side by side.
- **Nothing to install on the servers.** It uses your own `ssh` and `~/.ssh/config`.
- **Read-only.** It never changes a server. It suggests commands; you decide whether to run them.
- **Local.** No account and no cloud service. Your data stays on your machine.

It's for freelancers and small agencies who look after a mix of servers for several clients. It
checks when you open it or refresh; it doesn't run in the background or send alerts.

## What it checks

- **System:** pending updates, reboots and end of support (Debian and Ubuntu), failed services
- **Security:** automatic updates, SSH password login, firewall, Docker ports that bypass ufw
- **Software:** end of support for PHP, WordPress and Drupal versions, Docker containers
- **Sites:** DNS, HTTPS and certificates

It also shows what changed in the last 7 days: reboots, and kernel, PHP, WordPress, Drupal and
package updates.

## Install

You need Python 3.11 or newer, [pipx](https://pipx.pypa.io), and servers you can log in to with an
SSH key without typing a password. With tmux installed, `s` opens SSH in a pane below the app.

    pipx install git+https://github.com/remotedots/servershed

Then list your servers, starting from the example:

    mkdir -p ~/.config/servershed
    curl -o ~/.config/servershed/inventory.yaml https://raw.githubusercontent.com/remotedots/servershed/main/inventory.example.yaml

Edit that file. This is enough for one server:

```yaml
clients:
  - name: Studio Kade
    assets:
      - name: kade-web
        kind: vps          # or: shared, external (never logged in to)
        ssh: kade-web      # a host from your ~/.ssh/config
```

Sites on a VPS with nginx are found automatically. List the others under `sites:`. The
[example inventory](inventory.example.yaml) shows every option.

## Use

    servershed                       # start
    servershed --no-tmux             # start without its own tmux session
    servershed lint                  # check the inventory for mistakes
    servershed probe [name...]       # print the raw facts instead

| Key | |
|---|---|
| `↑` `↓` | choose a server |
| `Tab` / `Esc` | go to the findings / back |
| `c` | copy the selected finding's command |
| `s` | open SSH to the server |
| `r` / `R` | refresh this one / all |
| `v` | show the raw facts |
| `q` | quit |

The marks: `●` ok, `▲` warning, `■` needs action now, `✖` unreachable, `○` not logged in to.

**Header or selection bar grey inside tmux?** Add `set -as terminal-features ',xterm*:RGB'` to
`~/.tmux.conf` and restart tmux.

## What it connects to

- **Your servers**, over SSH: a small shell script that only reads, without sudo. Assets marked
  `kind: external` or `probe: false` are never logged in to.
- **Your sites**, from your machine: a DNS lookup and one HTTPS request each.
- **api.wordpress.org, updates.drupal.org and endoflife.date**, once a day, for current versions
  and end-of-support dates. Nothing about your servers is sent.

## Where it keeps things

| | |
|---|---|
| `~/.config/servershed/inventory.yaml` | your servers. `-i FILE`, `$SERVERSHED_INVENTORY` and `./inventory.yaml` come first |
| `~/.local/state/servershed/history.sqlite` | results of the last year, readable only by you. Safe to delete: you only lose the history |
| `~/.local/state/servershed/sites.yaml` | sites found in nginx. You get a warning when one disappears; if you removed it on purpose, delete its line |
| `~/.cache/servershed/latest.json` | the current versions, also used when you're offline |

## Development

See [docs/development.md](docs/development.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
