#!/usr/bin/env python3
"""The fleet's join for a NixOS terminal that enters others and offers no entrance itself.

    join <id>                    make this terminal's keys, print its row, take its seal
    join <id> enter <place> ...  enter a terminal of the list that offers the ssh entrance

It is the Windows join's counterpart (adapters/join.ps1) and holds the same states for a row that offers nothing: `row`
(the row is printed: add it to the fleet's list), `awaited` (the row is merged, its seal is not published yet) and
`sealed` (the seal is this terminal's and holds what its row asks for). It runs nothing and keeps no task: a terminal
that only enters has nothing to keep running. Its tools are the flake's (`nix run <this repository>#join`); the shapes of
the settings and of a row are the fleet reader's (adapters/fleet.py), loaded from beside this file, never written twice.

What it keeps is in one directory of this user's alone (`$XDG_STATE_HOME/<join.dir>`, or `~/.local/state/<join.dir>`):
the three keys, the seal's own sealed bytes, the list and the settings it last read, a link to the join it last built
(`join`), a host key file per place it entered, and its last word. It writes nothing under `~/.ssh` and reads no ssh
configuration. Entering opens the seal in memory: the Access service token reaches the connector in the environment of
the one child that enters and is written nowhere.
"""

from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

BASE = "https://raw.githubusercontent.com/roccho-org/envs/proposals/"
FLAKE = "github:roccho-org/envs/proposals#join"
SYSTEM = "nixos"
SEAL_KEYS = ("FLEET_ACCESS_CLIENT_ID", "FLEET_ACCESS_CLIENT_SECRET")
ENTRANCE = "ssh"
KEYS = ("identity.age", "enter", "host")
LIMIT = 120


class JoinError(ValueError):
    """A stop the join has a word for. The word never holds a sealed value."""


def reader():
    """The fleet's one reader, from beside this file (`-I` keeps the script's directory off the path)."""
    path = Path(__file__).with_name("fleet.py")
    spec = importlib.util.spec_from_file_location("envs_fleet", path)
    if spec is None or spec.loader is None:
        raise JoinError("the fleet's reader is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fetch(url: str) -> str | None:
    """One file of the fleet's address as text; None when it is not there."""
    if not url.startswith(BASE.rsplit("/", 2)[0] + "/"):
        raise JoinError("the join reads from an address other than the fleet's one")
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=60) as reply:
            return reply.read(4 * 1024 * 1024).decode("utf-8")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise JoinError("the fleet's address did not answer") from None
    except (urllib.error.URLError, OSError, UnicodeDecodeError):
        raise JoinError("the fleet's address did not answer") from None


def tool(argv: list[str], env: dict[str, str] | None = None) -> str:
    """One pinned tool, to its end; its words are dropped, for they may hold what is sealed."""
    try:
        done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=LIMIT, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise JoinError("a pinned tool did not finish") from None
    if done.returncode != 0:
        raise JoinError("a pinned tool failed")
    return done.stdout.decode("utf-8")


def build(link: Path) -> None:
    """The newest join this terminal can build, kept as a link the store does not collect. A failure keeps the old."""
    subprocess.run(["nix", "--extra-experimental-features", "nix-command flakes", "build", "--refresh", FLAKE,
                    "--out-link", str(link)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=1800, check=True)


def state_root() -> Path:
    given = os.environ.get("XDG_STATE_HOME", "")
    return Path(given) if given.startswith("/") else Path.home() / ".local" / "state"


def keep(path: Path, text: str) -> None:
    """One file of this user's alone, replaced whole."""
    nxt = path.with_name(path.name + ".next")
    fd = os.open(nxt, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(text)
    os.chmod(nxt, 0o600)
    os.replace(nxt, path)


def public_key(path: Path, fleet) -> str:
    parts = path.read_text(encoding="utf-8").split()
    key = " ".join(parts[:2])
    if fleet.SSH_KEY.fullmatch(key) is None:
        raise JoinError("a key of this terminal is not readable")
    return key


def format_row(identity: str, recipient: str, enter: str) -> str:
    """The row of a terminal that offers nothing: the same bytes the Windows join prints for the same values."""
    return ('{"id":"' + identity + '","kind":"envs.fleet.v1","os":"' + SYSTEM + '","entrances":[],"recipient":"'
            + recipient + '","ssh_key":"' + enter + '"}')


def open_seal(directory: Path, sealed: Path) -> dict[str, str]:
    """What the seal holds, in memory: exactly the Access service token, each value a non-empty string."""
    retire = "retire it (remove the row, apply, remove this directory) and join again"
    env = {key: value for key, value in os.environ.items() if not key.startswith("SOPS_")}
    env["SOPS_AGE_KEY_FILE"] = str(directory / "identity.age")
    try:
        held = json.loads(tool(["sops", "--decrypt", "--input-type", "yaml", "--output-type", "json", str(sealed)], env))
    except (JoinError, json.JSONDecodeError):
        raise JoinError("the seal of this id is not one this terminal opens; " + retire) from None
    if not (isinstance(held, dict) and set(held) == set(SEAL_KEYS)
            and all(isinstance(value, str) and value != "" for value in held.values())):
        raise JoinError("the seal of this id does not hold what its row asks for; " + retire)
    return held


def join(identity: str, root: Path, *, get: Callable[[str], str | None] = fetch,
         make: Callable[[Path], None] | None = None, base: str = BASE) -> dict[str, Any]:
    """One run. Returns its state, the row when one is printed, and a note that holds nothing sealed."""
    fleet = reader()
    make = make or build
    if not (isinstance(identity, str) and fleet.ID.fullmatch(identity) is not None):
        raise JoinError("the id is not a fleet id; nothing changed")
    # A kept join -- this terminal already has its keys where this join's own settings say -- takes its successor
    # before it reads anything it could fail to know.
    known = root / fleet.settings(fleet.HERE)["join"]["dir"]
    kept = all((known / name).is_file() for name in KEYS)
    lock = None
    note = ""
    try:
        if kept:
            lock = enter_run(known)
            if lock is None:
                return {"state": "busy", "row": None, "note": "another run of this join is at work here; nothing changed"}
            try:
                make(known / "join")
            except (OSError, subprocess.SubprocessError):
                note = "; a newer join was not taken"

        # 1. The settings, before anything is created.
        text = get(base + fleet.SETTINGS.as_posix())
        if text is None:
            raise JoinError("the fleet's settings are not there; nothing changed")
        try:
            settings = fleet.settings_of(json.loads(text))
        except ValueError:
            raise JoinError("the fleet's settings are not the shape this join knows; nothing changed") from None
        directory = root / settings["join"]["dir"]
        if kept and directory != known:
            raise JoinError("this join is kept in a directory the settings no longer name; nothing changed")

        # 2. This terminal's keys: all three or none.
        have = [name for name in KEYS if (directory / name).exists()]
        if have and len(have) != len(KEYS):
            raise JoinError("this terminal holds some of its keys and not all; retire it (remove its row and its "
                            "directory) and join again")
        if not have:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
        if lock is None:
            lock = enter_run(directory)
            if lock is None:
                return {"state": "busy", "row": None, "note": "another run of this join is at work here; nothing changed"}
        if not have:
            tool(["age-keygen", "-o", str(directory / "identity.age")])
            for name in ("enter", "host"):
                tool(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(directory / name)])
        if stat.S_IMODE(directory.stat().st_mode) != 0o700 or directory.stat().st_uid != os.getuid():
            raise JoinError("this terminal's directory is not this user's alone")
        recipient = tool(["age-keygen", "-y", str(directory / "identity.age")]).strip()
        if fleet.RECIPIENT.fullmatch(recipient) is None:
            raise JoinError("a key of this terminal is not readable")
        enter = public_key(directory / "enter.pub", fleet)
        keep(directory / "settings.json", text)
        if not kept:
            try:
                make(directory / "join")
            except (OSError, subprocess.SubprocessError):
                note = "; this join was not kept (run it again from the fleet's address)"

        # 3. The list. No row yet: the row is printed, as often as asked, and nothing else happens.
        listed = get(base + fleet.FLEET.as_posix())
        if listed is None:
            raise JoinError("the fleet's list is not there")
        mine = None
        try:
            for number, line in enumerate(listed.splitlines(), 1):
                if line.strip() == "":
                    continue
                row = fleet.row_of(json.loads(line), number)
                if row["id"] == identity:
                    mine = row
        except ValueError:
            raise JoinError("the fleet's list is not readable") from None
        keep(directory / "fleet.jsonl", listed)
        if mine is None:
            return {"state": "row", "row": format_row(identity, recipient, enter),
                    "note": "this is the row of this terminal: add it to the fleet's list. Run this join again after "
                            "the row is merged and applied (the list is read through a cache: allow a few minutes)" + note}
        if not (mine["os"] == SYSTEM and mine["recipient"] == recipient and mine["ssh_key"] == enter):
            raise JoinError("the row of this id holds public values that are not this terminal's; retire it (remove "
                            "the row, apply, remove this directory) and join again")
        if mine["entrances"]:
            raise JoinError("the row of this id offers an entrance and this join offers none; the row decides")

        # 4. The seal: its one recipient is read in the clear, before anything is opened.
        branch = settings["sealed"]["ref"].removeprefix("refs/heads/")
        sealed = get(base.rsplit("/", 2)[0] + "/" + branch + "/" + fleet.sealed_path(identity))
        if sealed is None:
            return {"state": "awaited", "row": None,
                    "note": "the row is in the list and its seal is not published yet: it is published by the apply that "
                            "follows the merge (read through a cache: allow a few minutes)" + note}
        addressed = re.findall(r"(?m)^\s*(?:-\s+)?recipient:\s*(\S+)\s*$", sealed)
        if addressed != [recipient]:
            raise JoinError("the seal of this id is not addressed to this terminal alone; retire it (remove the row, "
                            "apply, remove this directory) and join again")
        # The seal's own bytes are what this terminal keeps, and only once they open and hold what the row asks for.
        candidate = directory / "sealed.try"
        keep(candidate, sealed)
        try:
            open_seal(directory, candidate)
            os.replace(candidate, directory / "sealed")
        finally:
            candidate.unlink(missing_ok=True)
        return {"state": "sealed", "row": None,
                "note": "the seal of this id is this terminal's and holds what its row asks for" + note}
    finally:
        if lock is not None:
            lock.close()


def enter_run(directory: Path):
    """The one run at work in this directory, or None when another is."""
    handle = open(directory / "lock", "a+", encoding="utf-8")
    os.chmod(directory / "lock", 0o600)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def enter_plan(identity: str, place: str, rest: list[str], root: Path) -> tuple[list[str], dict[str, str]]:
    """What entering runs: the pinned ssh through the pinned connector, and the environment that alone holds the token.

    Everything is read from this terminal's directory -- the settings, the list and the seal it last took -- so entering
    asks the fleet's address for nothing. The place's host key and login are its row's.
    """
    fleet = reader()
    directory = root / fleet.settings(fleet.HERE)["join"]["dir"]
    try:
        settings = fleet.settings_of(json.loads((directory / "settings.json").read_text(encoding="utf-8")))
        rows = [fleet.row_of(json.loads(line), number) for number, line in
                enumerate((directory / "fleet.jsonl").read_text(encoding="utf-8").splitlines(), 1) if line.strip()]
    except (OSError, ValueError):
        raise JoinError("this terminal has not joined: run the join first") from None
    if not any(row["id"] == identity for row in rows) or not (directory / "sealed").is_file():
        raise JoinError("this terminal has no seal yet: run the join again after its row is merged and applied")
    target = next((row for row in rows if row["id"] == place), None)
    if target is None or ENTRANCE not in target["entrances"]:
        raise JoinError("the place is not a terminal of the list that offers this entrance")
    # Both programs by their own paths: ssh runs the connector through the user's shell, whose PATH is not this join's.
    ssh, connector = shutil.which("ssh"), shutil.which("cloudflared")
    if ssh is None or connector is None or not re.fullmatch(r"/[A-Za-z0-9._+/-]+", connector):
        raise JoinError("this join has no ssh or no connector of its own: run it as the flake's join")
    held = open_seal(directory, directory / "sealed")
    name = fleet.label(place, ENTRANCE) + "." + settings["zone"]
    known = directory / ("known_" + place)
    keep(known, name + " " + target[fleet.HOST_KEY] + "\n")
    argv = [ssh, "-F", "none", "-i", str(directory / "enter"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(known), "-o", "HostKeyAlias=" + name,
            "-o", "ProxyCommand=" + connector + " access ssh --hostname " + name, "-l", target[fleet.LOGIN], name, *rest]
    env = {key: value for key, value in os.environ.items() if not key.startswith(("SOPS_", "TUNNEL_"))}
    env["TUNNEL_SERVICE_TOKEN_ID"], env["TUNNEL_SERVICE_TOKEN_SECRET"] = (held[key] for key in SEAL_KEYS)
    return argv, env


def last_word(root: Path, word: str) -> None:
    try:
        directory = root / reader().settings(reader().HERE)["join"]["dir"]
        if directory.is_dir():
            keep(directory / "last", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + word + "\n")
    except (OSError, ValueError):
        pass


def retake(identity: str, root: Path, *, get: Callable[[str], str | None] = fetch) -> None:
    """Take the seal and the list again, and nothing else: no newer join is built on the way to an entry."""
    join(identity, root, get=get, make=lambda link: None)


def enter(identity: str, place: str, rest: list[str], root: Path, *, run: Callable[..., Any] = subprocess.run,
          again: Callable[..., Any] = retake) -> int:
    """Enter a place; what the far side's command exits with is what this exits with.

    ssh's own failure (255) is tried once more, and only when taking the seal and the list again changed what this
    terminal keeps: with the same seal and the same list a second try is the same try, and a command that had already
    begun when the line was lost is not run twice for nothing.
    """
    plan, env = enter_plan(identity, place, rest, root)
    code = run(plan, env=env, check=False).returncode
    if code != 255:
        return code
    directory = Path(plan[plan.index("-i") + 1]).parent
    held = lambda: [(directory / name).read_bytes() for name in ("sealed", "fleet.jsonl")]  # noqa: E731
    before = held()
    print("join: the entry failed; taking the seal and the list again.", file=sys.stderr)
    try:
        again(identity, root)
    except JoinError as exc:
        # ssh's failure stays the answer: 2 would read as the far side's own.
        print("join: " + str(exc) + ".", file=sys.stderr)
        return code
    if held() == before:
        return code
    plan, env = enter_plan(identity, place, rest, root)
    return run(plan, env=env, check=False).returncode


def main(argv: list[str], *, root: Path | None = None, **how: Any) -> int:
    root = root or state_root()
    entering = len(argv) >= 3 and argv[1] == "enter"
    # `last` is the word of the last join; entering writes nothing there (only known_<place>).
    said = (lambda word: None) if entering else (lambda word: last_word(root, word))
    try:
        if entering:
            return enter(argv[0], argv[2], argv[3:], root, **how)
        if len(argv) != 1:
            print("usage: join <id> | join <id> enter <place> [command ...]", file=sys.stderr)
            return 2
        result = join(argv[0], root)
        if result["row"] is not None:
            sys.stdout.write(result["row"] + "\n")
        print("join: " + result["note"] + ".", file=sys.stderr)
        said(result["state"] + " " + result["note"])
        return 0
    except JoinError as exc:
        print("join: " + str(exc) + ".", file=sys.stderr)
        said("stopped " + str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001 - its kind is kept, never its message
        print("join: failed; see the state of this terminal's directory before running again.", file=sys.stderr)
        said("failed " + type(exc).__name__)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
