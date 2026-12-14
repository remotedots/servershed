"""servershed entry point.

  servershed                 start the TUI (same as `servershed tui`)
  servershed probe [asset]   print raw probe facts
  servershed lint            validate the inventory
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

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


def cmd_probe(args: argparse.Namespace) -> int:
    inv = inventory.load(args.inventory)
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
    from .tui.app import ServershedApp
    ServershedApp(inventory.load(args.inventory), dev=getattr(args, "dev", False)).run()
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="servershed")
    p.add_argument("-i", "--inventory", default=default_inventory())
    sub = p.add_subparsers(dest="cmd")
    dev_help = "reload app.tcss live while the TUI runs (Python changes still need a restart)"
    p.add_argument("--dev", action="store_true", help=dev_help)
    tp = sub.add_parser("tui", help="interactive terminal UI (default)")
    tp.add_argument("--dev", action="store_true", default=argparse.SUPPRESS, help=dev_help)
    tp.set_defaults(func=cmd_tui)
    pr = sub.add_parser("probe", help="run the read-only probe and print raw facts")
    pr.add_argument("assets", nargs="*")
    pr.add_argument("--save", metavar="DIR", help="also save raw output per asset")
    pr.set_defaults(func=cmd_probe)
    sub.add_parser("lint", help="validate inventory.yaml").set_defaults(
        func=lambda a: (inventory.load(a.inventory), print("inventory ok"))[1] or 0)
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
