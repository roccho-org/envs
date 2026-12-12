#!/usr/bin/env python3
"""The zone's entrances are the ones this tree declares: what no root declares is removed.

The ingress read already says which entrances the world holds and no root declares (`published_not_declared`): a name
with a record that points at a tunnel, or with a self-hosted Access application, that is in no root's declaration and
in no row of the fleet. This sweep removes exactly that set and nothing else, by that read's own answer; it has no
second idea of what an entrance is. So this tree is the one owner of the zone's entrances: an entrance made by hand, or
by anything outside this tree, is gone at the next apply of the fleet.

What it never touches: a record that does not point at a tunnel (mail, pages, validation), anything outside the zone,
and a tunnel, a service token or a policy themselves (a name that is gone leaves them unreachable, not removed).

It is bounded. `LIMIT` is the most names one run removes:

  0        nothing is removed; the set is reported (`REPORTED`). This is how a new set is first seen, on the real path.
  n > 0    a set of at most n names is removed (`SWEPT`); a larger one removes nothing (`OVER_LIMIT`).

and it refuses to act on a read that refused, or on a declaration of no name at all: a read that silently returned
nothing must not empty the zone. Per name the record goes first and the application after it, so a run that stops half
way leaves an application without a record (closed) and never a record without an application (an open name). For the
same reason it does not start when a name it would take the application from has a record that may answer somewhere
other than a tunnel (a page, a host, a type this sweep does not know): removing the application alone could leave that
name open, so a person declares or clears it.

The receipt carries names only: no identifier, address, token or response.
"""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any, Callable

KIND = "envs.fleetSweep.v1"
# The most names one run removes. Raised by a pull request, after a run at 0 has reported the set on the real path: it
# reported two. It stays at this small number: an entrance made by hand is gone at the next apply without a word, and a
# set larger than this stops the run before anything is removed.
LIMIT = 2
# What a run may end as. The first three are a run that did what it should; the others stop the caller.
DONE = ("REPORTED", "CLEAN", "SWEPT")
STOPPED = ("OVER_LIMIT", "STOPPED", "DIFFERS")
# The record types that never make a name answer a request. Every other type, known or not, is taken to.
QUIET_TYPES = ("CAA", "MX", "NS", "SRV", "TXT")
# A removal the API accepted: done, or taken to be done. Whether it is gone is what the read after it says.
REMOVED = (200, 202)
IDENTIFIER = re.compile(r"^[0-9a-f]{8}(?:-?[0-9a-f]{4}){3}-?[0-9a-f]{12}$")

Api = Callable[[str, str, str, Any], "tuple[int, Any]"]


class SweepError(ValueError):
    """The sweep did not start: its text names what was not as it must be, never a value."""


def read_module():
    """The ingress read, loaded from beside this file: the one place that says what an entrance is."""
    path = Path(__file__).with_name("versa_ingress_read.py")
    spec = importlib.util.spec_from_file_location("envs_versa_ingress_read", path)
    if spec is None or spec.loader is None or path.is_symlink():
        raise SweepError("the ingress read is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def targets(read: Any, names: list[str], applications: list[Any], records: list[Any]) -> list[tuple[str, str, str]]:
    """What to remove for these names, in order: per name its tunnel records, then its self-hosted applications.

    The same two tests the read makes of a row. Every identifier is checked before anything is removed.
    """
    found: list[tuple[str, str, str]] = []
    for name in names:
        for row in records:
            if (isinstance(row, dict) and isinstance(row.get("type"), str) and row["type"].upper() == "CNAME"
                    and read.normalized(row.get("content")).endswith(read.TUNNEL_SUFFIX)
                    and read.normalized(row.get("name")) == name):
                found.append((name, "dns", row.get("id")))
        for row in applications:
            if (isinstance(row, dict) and row.get("type") == "self_hosted" and isinstance(row.get("domain"), str)
                    and read.normalized(row["domain"].split("/", 1)[0]) == name):
                found.append((name, "access_apps", row.get("id")))
    if not all(isinstance(identifier, str) and IDENTIFIER.fullmatch(identifier) for _, _, identifier in found):
        raise SweepError("an entrance to remove has no identifier")
    # A name whose application would go while a record that is not a tunnel's still answers for it would be left open.
    guarded = {name for name, route, _ in found if route == "access_apps"}
    for row in records:
        if (isinstance(row, dict) and read.normalized(row.get("name")) in guarded
                and not (isinstance(row.get("type"), str) and (
                    row["type"].upper() in QUIET_TYPES
                    or (row["type"].upper() == "CNAME"
                        and read.normalized(row.get("content")).endswith(read.TUNNEL_SUFFIX))))):
            raise SweepError("removing an application could leave its name open")
    if {name for name, _, _ in found} != set(names):
        raise SweepError("an entrance to remove is not in the inventory it was read from")
    return found


def sweep(root: Path, api: Api, coordinates: dict[str, str], token: str, limit: int = LIMIT,
          progress: dict[str, str] | None = None) -> dict[str, Any]:
    """One bounded sweep: read, remove what no root declares (within the limit), read again."""
    state = {} if progress is None else progress
    if not (type(limit) is int and 0 <= limit <= 20):
        raise SweepError("the sweep's limit is not a small count")
    read = read_module()
    before = read.read(root, api, coordinates, token, state)
    if not before["declared"]["names"]:
        raise SweepError("nothing is declared, so nothing is swept")
    names = list(before["difference"]["published_not_declared"])
    value = {"kind": KIND, "limit": limit, "undeclared": names, "removed": [], "read": before["status"]}
    if limit == 0:
        return {**value, "status": "REPORTED"}
    if len(names) > limit:
        return {**value, "status": "OVER_LIMIT"}
    if names:
        state["stage"] = "sweep_inventory"
        routes = dict(read.ROUTES)
        inventories = {route: read.inventory(route, routes[route], coordinates, token, api, state) for route in routes}
        found = targets(read, names, inventories["access_apps"], inventories["dns"])
        state["stage"] = "sweep_remove"
        for name in names:
            for _, route, identifier in (item for item in found if item[0] == name):
                status, reply = api("DELETE", f"{routes[route].format(**coordinates)}/{identifier}", token, None)
                if not (status in REMOVED and isinstance(reply, dict) and reply.get("success") is True):
                    # The name it stopped in is said: part of it may be gone.
                    return {**value, "status": "STOPPED", "read": "NOT_READ", "partial": name}
            value["removed"].append(name)
        state["stage"] = "sweep_read"
        value["read"] = read.read(root, api, coordinates, token, state)["status"]
    # The zone is the tree's when the whole read is green: nothing undeclared, nothing unpublished, nothing half made.
    if value["read"] != "GREEN":
        return {**value, "status": "DIFFERS"}
    return {**value, "status": "SWEPT" if names else "CLEAN"}
