"""The leak guard lets this repo's own public address through, and nothing else with it."""
import importlib.util

from support import ROOT

spec = importlib.util.spec_from_file_location("leak_guard", ROOT / "scripts" / "leak_guard.py")
leak_guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(leak_guard)

OWN = "github.com/remotedots/servershed"
OWNER = OWN.split("/")[1]


def test_own_repo_address_is_no_leak():
    for text in (f"git+https://{OWN}", f"https://{OWN}.git",
                 f"https://raw.githubusercontent.com/{OWNER}/servershed/main/x.yaml"):
        assert leak_guard.scan(text, [OWNER]) == []


def test_the_owner_anywhere_else_still_is():
    for text in (OWNER, f"ssh {OWNER}-vps", f"github.com/{OWNER}/other", f"{OWN}-private",
                 f"https://{OWN} and {OWNER}"):
        assert leak_guard.scan(text, [OWNER]) == [OWNER]
