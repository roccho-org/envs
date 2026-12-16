#!/usr/bin/env python3
"""The fleet: one row per terminal, and everything a terminal publishes derived from its row.

`contracts/fleet.jsonl` is the one list of the terminals that join. A row holds public values only: the terminal's id,
its operating system, the entrances it offers (none for a terminal that only uses the others'), the age recipient its
sealed credentials are addressed to, the SSH public key it enters the others with and, when it offers an entrance, the
public host key the others know it by. Every key is born on the terminal; a row never holds anything that opens
something.

Adding a terminal is adding one row. The separate grant preview references IDs, not keys. The names a row
publishes are derived here (`<id>-<entrance>.<zone>`, a dot in the id written as a hyphen), and every reader takes them
from this module. A row whose derived name another row or a root already declares is refused, so one name has one
declaration.

`contracts/fleet-settings.jsonl` is the one place of the values the fleet has decided: the words a row may offer as
entrances and the operating systems a row may be, with the port each entrance listens on at the terminal's own
loopback, where a terminal's seal is published, and what a joining terminal fetches and where it keeps its own. This
module, the fleet's root and a joining terminal read it; none of them writes one of its values. A new entrance word is one line there, and only then a row. The file's shape is
closed: a kind or a key this reader does not know is refused, so an older reader never takes a newer file for its own.

Read-only and offline. The grant preview is not used by apply or join.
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
# The name a row that offers an entrance is entered under, declared by exactly those rows: an account of the terminal.
LOGIN = "login"
LOGIN_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$")
MAX_ROWS = 200
SETTINGS = Path("contracts/fleet-settings.jsonl")
SETTINGS_KIND = "envs.fleetSettings.v1"
# The settings hold these shapes of value and no other: a word, a port, the sealed ref with its files' suffix, a pinned
# tool (an address and the digest of its bytes) and the one directory name a join keeps its own in.
WORD = re.compile(r"^[a-z]{2,10}$")
# An entrance word is also the scheme its service is reached by, so it is one the connector serves. That is a property
# of the connector, not a decision of the fleet: the set is widened here when a word is first used, never ahead of it.
SCHEME = re.compile(r"^(?:ssh)$")
# What a join fetches, by the names it knows them by; each is the published bytes of exactly this digest.
TOOLS = ("age", "cloudflared", "openssh", "sops")
ADDRESS = re.compile(r"^https://[!-~]{1,300}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
DIRECTORY = re.compile(r"^(?!\.+$)[A-Za-z0-9._-]{1,40}$")
BRANCH = re.compile(r"^refs/heads/[a-z][a-z0-9-]{0,40}$")
SUFFIX = re.compile(r"^(?:\.[a-z0-9]{1,10}){1,3}$")
# A service token's lifetime, in whole hours and no other unit.
DURATION = re.compile(r"^[1-9][0-9]{1,5}h$")
DOMAIN = re.compile(r"^[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,3}$")
# Labels joined by dots, no hyphen: the derived label writes a dot as a hyphen, so two ids never derive the same one.
# Reserve '-' and the longest WORD even for a client: changing roles must not require a new id.
# The same pattern runs in PowerShell, where '$' alone also matches before a final LF.
ID = re.compile(r"^(?=.{1,52}$)[a-z0-9]{1,20}(?:\.[a-z0-9]{1,20}){0,2}$(?!\n)")
# The public halves, by their exact shapes. An age identity (`AGE-SECRET-KEY-1…`) or a private key block matches neither.
RECIPIENT = re.compile(r"^age1[02-9ac-hj-np-z]{58}$")
SSH_KEY = re.compile(r"^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[0-9A-Za-z+/]{43}$")


class FleetError(ValueError):
    """A row that is not a fleet row. The text names the row's number and the field, never a value of a key field."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise FleetError(message)


def settings_of(value: Any) -> dict[str, Any]:
    """The fleet's decided values, refused unless they are exactly the shape this reader knows."""
    where = SETTINGS.as_posix()
    require(isinstance(value, dict) and set(value) == {"kind", "binaries", "join", "origins", "sealed", "service_token_duration", "zone"},
            f"{where}: keys differ")
    require(value["kind"] == SETTINGS_KIND, f"{where}: kind is not {SETTINGS_KIND}")
    sealed = value["sealed"]
    require(isinstance(sealed, dict) and set(sealed) == {"ref", "suffix"}
            and isinstance(sealed["ref"], str) and BRANCH.fullmatch(sealed["ref"]) is not None
            and isinstance(sealed["suffix"], str) and SUFFIX.fullmatch(sealed["suffix"]) is not None,
            f"{where}: sealed is not one branch and one suffix")
    origins = value["origins"]
    require(isinstance(origins, dict) and origins != {} and list(origins) == sorted(origins)
            and all(WORD.fullmatch(word) is not None for word in origins),
            f"{where}: origins are not sorted entrance words")
    require(all(SCHEME.fullmatch(word) is not None for word in origins),
            f"{where}: an entrance word is not a scheme the connector is known here to serve")
    for word, ports in origins.items():
        require(isinstance(ports, dict) and ports != {} and list(ports) == sorted(ports)
                and all(WORD.fullmatch(system) is not None for system in ports)
                and all(type(port) is int and 1 <= port <= 65535 for port in ports.values()),
                f"{where}: origins.{word} is not one port per operating system")
    # One set of operating systems for every word: a row of any system may offer any word.
    require(len({tuple(ports) for ports in origins.values()}) == 1,
            f"{where}: the entrance words do not cover the same operating systems")
    systems = next(iter(origins.values()))
    binaries = value["binaries"]
    require(isinstance(binaries, dict) and binaries != {} and set(binaries) <= set(systems),
            f"{where}: binaries are not by operating system")
    for system, tools in binaries.items():
        require(isinstance(tools, dict) and list(tools) == list(TOOLS), f"{where}: binaries.{system} are not {list(TOOLS)}")
        for name, tool in tools.items():
            require(isinstance(tool, dict) and set(tool) == {"sha256", "url"}
                    and isinstance(tool["url"], str) and ADDRESS.fullmatch(tool["url"]) is not None
                    and isinstance(tool["sha256"], str) and DIGEST.fullmatch(tool["sha256"]) is not None,
                    f"{where}: binaries.{system}.{name} is not one address and one digest")
    join = value["join"]
    require(isinstance(join, dict) and set(join) == {"dir"} and isinstance(join["dir"], str)
            and DIRECTORY.fullmatch(join["dir"]) is not None, f"{where}: join is not one directory name")
    require(isinstance(value["zone"], str) and DOMAIN.fullmatch(value["zone"]) is not None,
            f"{where}: zone is not one name")
    require(isinstance(value["service_token_duration"], str)
            and DURATION.fullmatch(value["service_token_duration"]) is not None,
            f"{where}: service_token_duration is not a number of hours")
    return value


def unique_fields(fields):
    result = dict(fields)
    require(len(result) == len(fields), "duplicate JSON field")
    return result


def settings(root: Path) -> dict[str, Any]:
    try:
        lines = (root / SETTINGS).read_text(encoding="utf-8").splitlines()
        require(len(lines) == 1, "expected exactly one settings line")
        return settings_of(json.loads(lines[0], object_pairs_hook=unique_fields))
    except (OSError, json.JSONDecodeError) as exc:
        raise FleetError(f"{SETTINGS.as_posix()}: not readable as the fleet's settings") from exc


# The settings of the tree this reader is in. A reader and its settings are one revision's, never two.
HERE = Path(__file__).resolve().parents[1]
ORIGINS: dict[str, dict[str, int]] = settings(HERE)["origins"]
# The entrances a row may offer. A word is the second half of a published label and the scheme its service is reached by.
ENTRANCES = tuple(ORIGINS)
SYSTEMS = tuple(next(iter(ORIGINS.values())))
# Where each terminal's seal is published: one ref of this repository, written by the fleet root's entry alone and read by
# a joining terminal. Its tree is exactly one file per row, named by `sealed_path`.
SEALED_REF: str = settings(HERE)["sealed"]["ref"]
SEALED_SUFFIX: str = settings(HERE)["sealed"]["suffix"]
# The zone every entrance's name is in. It is written here once; the suffix the roots' names share is held to it by the
# repository's inspection and again by the fleet root's entry, so the root, the read and a joining terminal hold one.
ZONE: str = settings(HERE)["zone"]


def row_of(value: Any, number: int) -> dict[str, Any]:
    where = f"{FLEET.as_posix()}:{number}"
    require(isinstance(value, dict), f"{where}: row is not an object")
    require(KEYS <= set(value) <= KEYS | {HOST_KEY, LOGIN},
            f"{where}: fields differ from {sorted(KEYS)} (and {HOST_KEY} and {LOGIN}, declared exactly by a row that offers an entrance)")
    require(value["kind"] == KIND, f"{where}: kind is not {KIND}")
    require(isinstance(value["id"], str) and ID.fullmatch(value["id"]) is not None, f"{where}: id shape is invalid")
    require(value["os"] in SYSTEMS, f"{where}: os is not one of {list(SYSTEMS)}")
    entrances = value["entrances"]
    require(isinstance(entrances, list) and all(isinstance(item, str) for item in entrances)
            and entrances == sorted(set(entrances)) and set(entrances) <= set(ENTRANCES),
            f"{where}: entrances are not a sorted subset of {list(ENTRANCES)}")
    entered = entrances != []
    require((HOST_KEY in value) == entered, f"{where}: host_key is declared exactly by a row that offers an entrance")
    require((LOGIN in value) == entered, f"{where}: login is declared exactly by a row that offers an entrance")
    require(isinstance(value["recipient"], str) and RECIPIENT.fullmatch(value["recipient"]) is not None,
            f"{where}: recipient is not one age public recipient")
    require(isinstance(value["ssh_key"], str) and SSH_KEY.fullmatch(value["ssh_key"]) is not None,
            f"{where}: ssh_key is not one ed25519 public key without a comment")
    if entered:
        require(isinstance(value[HOST_KEY], str) and SSH_KEY.fullmatch(value[HOST_KEY]) is not None,
                f"{where}: host_key is not one ed25519 public key without a comment")
        require(isinstance(value[LOGIN], str) and LOGIN_NAME.fullmatch(value[LOGIN]) is not None,
                f"{where}: login is not one account name")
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
            value = json.loads(line, object_pairs_hook=unique_fields)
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
    return f"{identity}{SEALED_SUFFIX}"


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


GRANTS = Path("contracts/fleet-grants.jsonl")
# Offering a new connector scheme does not give it SSH key semantics.
SSH_GRANT = re.compile(r"^ssh$")


def grant_plan(root: Path) -> dict[str, dict[str, list[str]]]:
    """Preview only. References are Terraform terminal map keys, not credentials."""
    hosts = {row["id"]: row for row in rows(root)}
    allowed: dict[tuple[str, str], set[str]] = {
        (host, via): set() for host, row in hosts.items() for via in row["entrances"] if SSH_GRANT.fullmatch(via)
    }

    source = root / GRANTS
    require(source.is_file() and not source.is_symlink(), "missing or unsafe grant declaration")
    for n, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        where = f"{GRANTS}:{n}"
        try:
            edge = json.loads(line, object_pairs_hook=unique_fields)
        except json.JSONDecodeError as exc:
            raise FleetError(f"{where}: invalid grant JSON") from exc
        require(isinstance(edge, dict) and set(edge) == {"from", "to", "via"}
                and all(isinstance(v, str) for v in edge.values()), f"{where}: invalid grant fields")
        client, target = edge["from"], (edge["to"], edge["via"])
        require(client in hosts, f"{where}: unknown client")
        require(target in allowed, f"{where}: unknown entrance")
        require(client != target[0], f"{where}: self grant")
        require(client not in allowed[target], f"{where}: duplicate grant")
        allowed[target].add(client)

    plan = {}
    for (host, via), clients in sorted(allowed.items()):
        entrance = label(host, via)
        require(entrance not in plan, "duplicate grant entrance")
        ordered = sorted(clients)
        plan[entrance] = {"terminal_refs": ordered,
                          "authorized_keys": [hosts[client]["ssh_key"] for client in ordered]}
    return plan


if __name__ == "__main__":
    # No public key material in the operator summary.
    preview = grant_plan(HERE)
    for host in rows(HERE):
        for via in host["entrances"]:
            if not SSH_GRANT.fullmatch(via):
                print(f"OUTSIDE SSH PREVIEW {label(host['id'], via)}")
    for name, binding in preview.items():
        print(f"PREVIEW {name} <- {', '.join(binding['terminal_refs']) or '(none)'}")
