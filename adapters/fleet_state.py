#!/usr/bin/env python3
"""Where each terminal of the fleet stands, read without a credential.

A terminal's row is in this tree; its seal, once an apply has published it, is one file on the fleet's sealed ref of the
public repository. A seal names its one recipient in the clear. So three states can be read by anyone:

  row                  the row is merged and no seal is published for it yet
  sealed               a seal is published and is addressed to the recipient the row declares
  sealed_for_another   a seal is published and is not addressed to that recipient alone: the terminal will refuse it

and one more thing: a seal on the ref that no row asks for (what a retired terminal leaves until the next apply).

Whether a terminal has joined is not read here. It shows only on the terminal itself and, for one that offers an
entrance, to whoever holds the account; this read holds neither, and says `not_read` rather than guess.

Read-only: it reads this tree's list and fetches one public ref into a scratch directory it deletes.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REMOTE = "https://github.com/roccho-org/envs.git"
KIND = "envs.fleetState.v1"
# A seal's recipients, as the sealing tool writes them in the clear. The join reads its own seal by the same line.
RECIPIENT_LINE = re.compile(r"(?m)^\s*(?:-\s+)?recipient:\s*(\S+)\s*$")
MAX_BYTES = 65536


class StateError(ValueError):
    """The fleet's state could not be read."""


def fleet_module():
    """The fleet's one reader, loaded from beside this file (`-I` keeps the script's directory off the path)."""
    path = Path(__file__).with_name("fleet.py")
    spec = importlib.util.spec_from_file_location("envs_fleet", path)
    if spec is None or spec.loader is None or path.is_symlink():
        raise StateError("the fleet's reader is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def state(fleet: Any, rows: list[dict[str, Any]], sealed: dict[str, bytes]) -> dict[str, Any]:
    """Each row's state from the rows and the sealed ref's files (name to bytes)."""
    terminals: dict[str, str] = {}
    for row in rows:
        data = sealed.get(fleet.sealed_path(row["id"]))
        if data is None:
            terminals[row["id"]] = "row"
            continue
        addressed = RECIPIENT_LINE.findall(data.decode("utf-8", "replace"))
        terminals[row["id"]] = "sealed" if addressed == [row["recipient"]] else "sealed_for_another"
    asked = {fleet.sealed_path(row["id"]) for row in rows}
    return {"kind": KIND, "terminals": terminals, "seals_without_row": sorted(set(sealed) - asked), "joined": "not_read"}


def git(arguments: list[str]) -> bytes:
    environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    try:
        result = subprocess.run(["git", *arguments], env=environment, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StateError("git did not answer") from exc
    if result.returncode != 0:
        raise StateError(f"git {arguments[0] if not arguments[0].startswith('-') else arguments[2]} failed")
    return result.stdout


def sealed_files(fleet: Any, remote: str) -> dict[str, bytes]:
    """The sealed ref's files at its tip. A ref that does not exist yet holds none."""
    if not git(["ls-remote", "--", remote, fleet.SEALED_REF]).strip():
        return {}
    with tempfile.TemporaryDirectory(prefix="envs-fleet-state-") as scratch:
        git(["init", "-q", "--bare", scratch])
        git(["--git-dir", scratch, "fetch", "-q", "--depth=1", "--no-tags", "--", remote, fleet.SEALED_REF])
        names = [name for name in git(["--git-dir", scratch, "ls-tree", "-r", "--name-only", "-z", "FETCH_HEAD"])
                 .decode("utf-8").split("\0") if name]
        if len(names) > 2 * fleet.MAX_ROWS:
            raise StateError("the sealed ref holds more files than the fleet bounds")
        files: dict[str, bytes] = {}
        for name in names:
            data = git(["--git-dir", scratch, "show", f"FETCH_HEAD:{name}"])
            if len(data) > MAX_BYTES:
                raise StateError("a file on the sealed ref is larger than a seal")
            files[name] = data
        return files


def read(root: Path = ROOT, remote: str = REMOTE) -> dict[str, Any]:
    fleet = fleet_module()
    return state(fleet, fleet.rows(root), sealed_files(fleet, remote))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--remote", default=REMOTE)
    arguments = parser.parse_args()
    try:
        value = read(arguments.root, arguments.remote)
    except ValueError as exc:
        print(f"FLEET_STATE=NOT_READ: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(value, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
