"""servershed entry point.

  servershed                 start the TUI (same as `servershed tui`), in its own tmux
                             session when tmux is installed (--no-tmux: in this terminal)
  servershed probe [asset]   print raw probe facts
  servershed lint            validate the inventory
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from . import launch
from .core import collect, inventory


def source_checkout() -> Path | None:
    """The repo when servershed runs from a source checkout (src/servershed/ under a
    folder with pyproject.toml), else None (a normal pip install)."""
    repo = Path(__file__).resolve().parents[2]
    return repo if (repo / "pyproject.toml").is_file() and (repo / "src").is_dir() else None


def default_inventory() -> Path:
    """$SERVERSHED_INVENTORY, ./inventory.yaml, ~/.config/servershed/inventory.yaml, and
    last, from a source checkout, the repo's inventory.yaml (so it starts from any folder)."""
    env = os.environ.get("SERVERSHED_INVENTORY")
    if env:
        return Path(env)
    here = Path.cwd() / "inventory.yaml"
    if here.exists():
        return here
    xdg = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    config = xdg / "servershed" / "inventory.yaml"
    repo = source_checkout()
    if not config.exists() and repo and (repo / "inventory.yaml").is_file():
        return repo / "inventory.yaml"
    return config


def load_inventory(path) -> inventory.Inventory:
    """inventory.load plus what the model can't know: that every ignored id is a rule."""
    from .core.checks import REGISTRY, unknown_ignores
    inv = inventory.load(path)
    bad = unknown_ignores([*inv.ignore, *(i for _, a in inv.assets() for i in a.ignore)])
    if bad:
        known = ", ".join(r.id for r in REGISTRY)
        raise ValueError(f"{path}: ignore names unknown rule(s): {', '.join(dict.fromkeys(bad))}"
                         f" (known: {known})")
    return inv


def cmd_probe(args: argparse.Namespace) -> int:
    inv = load_inventory(args.inventory)
    pairs = inv.assets()
    if args.assets:
        wanted = set(args.assets)
        pairs = [(c, a) for c, a in pairs if a.name in wanted]
        missing = wanted - {a.name for _, a in pairs}
        if missing:
            print(f"unknown asset(s): {', '.join(sorted(missing))}", file=sys.stderr)
            return 2
    targets = [a for _, a in pairs if a.probes]
    skipped = [a for _, a in pairs if not a.probes]

    results = asyncio.run(collect.probe_all(targets))
    if args.save:
        out = Path(args.save)
        out.mkdir(parents=True, exist_ok=True)
        for r in results:
            if r.raw:
                (out / f"{r.asset}.txt").write_text(r.raw)

    for r in results:
        state = "ok" if r.ok else f"FAIL ({r.error})"
        print(f"\n== {r.asset}  [{state}, {r.seconds:.1f}s]")
        for key, values in r.facts.items():
            for v in values:
                print(f"  {key:18} {v}")
    for a in skipped:
        print(f"\n== {a.name}  [no ssh probe: {a.kind.value}]")
    return 0 if all(r.ok for r in results) else 1


def cmd_tui(args: argparse.Namespace) -> int:
    dev, no_tmux = getattr(args, "dev", False), getattr(args, "no_tmux", False)
    path = Path(args.inventory)
    inv = load_inventory(path)          # errors show here, before tmux takes the terminal
    if launch.wants_tmux(no_tmux):
        launch.start(path, dev)         # replaces this process
    from .core.history import History
    from .tui.app import ServershedApp
    app = ServershedApp(inv, dev=dev, history=History())
    app.run()
    return app.return_code or 0


TUI_FLAGS = [
    ("--dev", "reload app.tcss live while the TUI runs (Python changes still need a restart)"),
    ("--no-tmux", "run in this terminal instead of servershed's own tmux session"),
]


def add_tui_flags(parser: argparse.ArgumentParser, sub: bool) -> None:
    """The same flags before and after `tui` (servershed --dev / servershed tui --dev)."""
    extra = {"default": argparse.SUPPRESS} if sub else {}
    for flag, text in TUI_FLAGS:
        parser.add_argument(flag, action="store_true", help=text, **extra)


def main() -> int:
    p = argparse.ArgumentParser(prog="servershed")
    p.add_argument("-i", "--inventory", default=default_inventory())
    sub = p.add_subparsers(dest="cmd")
    add_tui_flags(p, sub=False)
    tp = sub.add_parser("tui", help="interactive terminal UI (default)")
    add_tui_flags(tp, sub=True)
    tp.set_defaults(func=cmd_tui)
    pr = sub.add_parser("probe", help="run the read-only probe and print raw facts")
    pr.add_argument("assets", nargs="*")
    pr.add_argument("--save", metavar="DIR", help="also save raw output per asset")
    pr.set_defaults(func=cmd_probe)
    sub.add_parser("lint", help="validate inventory.yaml").set_defaults(
        func=lambda a: (load_inventory(a.inventory), print("inventory ok"))[1] or 0)
    args = p.parse_args()
    path = Path(args.inventory)
    if not path.is_file():
        print(f"servershed: no inventory at {path}\n"
              "  looked for: -i FILE, $SERVERSHED_INVENTORY, ./inventory.yaml, "
              "~/.config/servershed/inventory.yaml, the repo's inventory.yaml (source checkout)\n"
              "  to begin one, copy inventory.example.yaml", file=sys.stderr)
        return 2
    return getattr(args, "func", cmd_tui)(args)


if __name__ == "__main__":
    sys.exit(main())
