"""Seed or inspect only a marked, disposable Electron regression profile."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from live_profile import verify_test_path  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from promise_keeper.rules import Rule  # noqa: E402
from promise_keeper.store import Store  # noqa: E402

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("home", type=Path)
parser.add_argument("--strict", action="store_true")
parser.add_argument("--show", action="store_true")
args = parser.parse_args()
home = args.home.resolve()
db = home / "plugin-data" / "promise-keeper" / "rules.db"
verify_test_path(home, db)
if not args.show and db.exists():
    raise RuntimeError("Refusing to seed an existing rules database")
store = Store.open_path(db)
if args.show:
    print(json.dumps({"rules": [r.to_dict() for r in store.all()], "mode": store.enforcement_mode()}))
else:
    store.save(Rule(id="R1", kind="protect_path", quote="Never touch the prod folder, it is live.",
                    path="prod", root=str(home / "work"), status="active"), "confirmed", "user")
    store.save(Rule(id="R2", kind="forbid_command", quote="never force push",
                    words=["git", "push", "--force"], status="active"), "confirmed", "user")
    store.save(Rule(id="R3", kind="protect_path", quote="ask before changing migrations",
                    path="migrations", status="proposed"), "proposed", "detector")
    if args.strict:
        store.set_enforcement_mode("strict")
