#!/usr/bin/env python3
"""The fleet: one row per terminal, and everything a terminal publishes derived from its row.

`contracts/fleet.jsonl` is the one list of the terminals that join. A row holds public values only: the terminal's id,
its operating system, the entrances it offers (none for a terminal that only uses the others'), the age recipient its
sealed credentials are addressed to, the SSH public key it enters the others with and, when it offers an entrance, the
public host key the others know it by. Every key is born on the terminal; a row never holds anything that opens
something.

Adding a terminal is adding one row. Nothing else in this repository names a terminal of the fleet: the names a row
publishes are derived here (`<id>-<entrance>.<zone>`, a dot in the id written as a hyphen), and every reader takes them
from this module. A row whose derived name another row or a root already declares is refused, so one name has one
declaration. The words a row may offer as entrances are a closed set here: a new word is a change to this module first,
and only then a row.

Read-only and offline: this module reads the one file and returns values.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

FLEET = Path("contracts/fleet.jsonl")
KIND = "envs.fleet.v1"
KEYS = {"id", "kind", "os", "entrances", "recipient", "ssh_key"}
# A terminal that offers an entrance is entered, so it also declares the host key it is known by; one that offers none
# has no such field.
HOST_KEY = "host_key"
SYSTEMS = ("nixos", "windows")
# The entrances a row may offer. A word here is the second half of a published label, so the set is closed.
ENTRANCES = ("ssh",)
MAX_ROWS = 200
# Where each terminal's seal is published: one ref of this repository, written by the fleet root's entry alone and read by
# a joining terminal. Its tree is exactly one file per row, named by `sealed_path`. The name is written here and nowhere
# else: the entry and the join both take it from this reader.
SEALED_REF = "refs/heads/fleet-sealed"
# Labels joined by dots, no hyphen: the derived label writes a dot as a hyphen, so two ids never derive the same one.
ID = re.compile(r"^[a-z0-9]{1,20}(?:\.[a-z0-9]{1,20}){0,2}$")
# The public halves, by their exact shapes. An age identity (`AGE-SECRET-KEY-1…`) or a private key block matches neither.
RECIPIENT = re.compile(r"^age1[02-9ac-hj-np-z]{58}$")
SSH_KEY = re.compile(r"^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[0-9A-Za-z+/]{43}$")


class FleetError(ValueError):
    """A row that is not a fleet row. The text names the row's number and the field, never a value of a key field."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise FleetError(message)


def row_of(value: Any, number: int) -> dict[str, Any]:
    where = f"{FLEET.as_posix()}:{number}"
    require(isinstance(value, dict), f"{where}: row is not an object")
    require(KEYS <= set(value) <= KEYS | {HOST_KEY}, f"{where}: fields differ from {sorted(KEYS)} (and {HOST_KEY}, declared exactly by a row that offers an entrance)")
    require(value["kind"] == KIND, f"{where}: kind is not {KIND}")
    require(isinstance(value["id"], str) and ID.fullmatch(value["id"]) is not None, f"{where}: id shape is invalid")
    require(value["os"] in SYSTEMS, f"{where}: os is not one of {list(SYSTEMS)}")
    entrances = value["entrances"]
    require(isinstance(entrances, list) and all(isinstance(item, str) for item in entrances)
            and entrances == sorted(set(entrances)) and set(entrances) <= set(ENTRANCES),
            f"{where}: entrances are not a sorted subset of {list(ENTRANCES)}")
    entered = entrances != []
    require((HOST_KEY in value) == entered, f"{where}: host_key is declared exactly by a row that offers an entrance")
    require(isinstance(value["recipient"], str) and RECIPIENT.fullmatch(value["recipient"]) is not None,
            f"{where}: recipient is not one age public recipient")
    require(isinstance(value["ssh_key"], str) and SSH_KEY.fullmatch(value["ssh_key"]) is not None,
            f"{where}: ssh_key is not one ed25519 public key without a comment")
    if entered:
        require(isinstance(value[HOST_KEY], str) and SSH_KEY.fullmatch(value[HOST_KEY]) is not None,
                f"{where}: host_key is not one ed25519 public key without a comment")
    return value


def rows(root: Path) -> list[dict[str, Any]]:
    """Every row of the fleet, in the file's order. No file and an empty file are both a fleet of no terminal."""
    path = root / FLEET
    if not path.is_file():
        return []
    result: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise FleetError(f"{FLEET.as_posix()}:{number}: invalid JSON") from exc
        result.append(row_of(value, number))
        require(len(result) <= MAX_ROWS, f"{FLEET.as_posix()}: more rows than the fleet bounds")
    ids = [row["id"] for row in result]
    require(len(set(ids)) == len(ids), f"{FLEET.as_posix()}: an id is declared twice")
    values = [row["recipient"] for row in result]
    require(len(set(values)) == len(values), f"{FLEET.as_posix()}: one recipient is declared for two terminals")
    # A key names one terminal in one role: no two rows share one, and no host key is also a key someone enters with.
    values = [row["ssh_key"] for row in result] + [row[HOST_KEY] for row in result if HOST_KEY in row]
    require(len(set(values)) == len(values), f"{FLEET.as_posix()}: one key is declared twice")
    return result


def sealed_path(identity: str) -> str:
    """The one file a terminal's seal is, on the sealed ref: its id and nothing of its kind or its place."""
    return f"{identity}.sops.yaml"


def label(identity: str, entrance: str) -> str:
    """The one label a row publishes for an entrance: `<id>-<entrance>`, a dot in the id written as a hyphen."""
    return f"{identity.replace('.', '-')}-{entrance}"


def names(fleet: list[dict[str, Any]], zone: str) -> list[str]:
    """Every name the fleet declares in the zone, sorted. A terminal with no entrance declares none."""
    return sorted(f"{label(row['id'], entrance)}.{zone}" for row in fleet for entrance in row["entrances"])


def declared(root: Path, zone: str, taken: list[str]) -> list[str]:
    """The fleet's names in the zone, refused when a root already declares one of them."""
    result = names(rows(root), zone)
    require(not set(result) & set(taken), f"{FLEET.as_posix()}: a row derives a name a root already declares")
    return result
