"""Create the administrator account of the dashboard, or set a new password. Runs only on this computer.

    python scripts/create_admin.py            # first administrator (or another one)
    python scripts/create_admin.py --reset    # new password; signs the old sessions out

The password is typed twice and never shown, printed or stored: only its Argon2id hash is kept in
data/platform/auth/auth.db. There is no default account and no option to pass a password on the
command line, because that would stay in the PowerShell history.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.platform.auth import MIN_PASSWORD, USERNAME, AuthStore, password_problem  # noqa: E402
from sentinelai.platform.config import AUTH_DB  # noqa: E402


def create(store: AuthStore, *, reset: bool = False, ask=input, secret=getpass.getpass, say=print) -> str:
    names = store.usernames()
    if reset and not names:
        say("There is no account yet, so a new one is created.")
        reset = False
    while True:
        default = names[0] if reset and len(names) == 1 else ""
        username = ask(f"Username{f' [{default}]' if default else ''}: ").strip() or default
        if not USERNAME.fullmatch(username):
            say("  Use 3 to 40 letters, digits, dots, dashes or underscores.")
        elif reset != (username.casefold() in {n.casefold() for n in names}):
            say("  There is no such account." if reset else "  This name exists. Use --reset to change its password.")
        else:
            break
    say(f"Choose a password of at least {MIN_PASSWORD} characters. It is not shown while you type.")
    while True:
        password = secret("Password: ")
        if problem := password_problem(password, username):
            say("  " + problem)
        elif secret("Repeat it: ") != password:
            say("  The two entries differ. Try again.")
        else:
            break
    store.set_password(username, password, replace=reset)
    say(f"Done. {username} can sign in now.")
    return username


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reset", action="store_true", help="set a new password for an existing account")
    args = ap.parse_args(argv)
    if not sys.stdin.isatty():
        print("Run this in a terminal: the password must be typed by a person.", file=sys.stderr)
        return 2
    try:
        create(AuthStore(os.environ.get("SENTINELAI_AUTH_DB") or AUTH_DB), reset=args.reset)
    except (KeyboardInterrupt, EOFError):
        print("\nNothing was changed.")
        return 1
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
