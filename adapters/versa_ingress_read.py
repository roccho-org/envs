#!/usr/bin/env python3
"""The versa root's ingress read: the zone's entrances against the declaration.

Read-only. Two GET-only inventories, each one bounded set of pages: the account's Access applications and the zone's
DNS records. An entrance is a name with a self-hosted Access application, or a name whose record is a tunnel's CNAME;
every other record of the zone is not an entrance and is not compared. The declared side is the versa root's `locals`,
which the root derives its records and its ingress from, so the two are one declaration and its world.

The result is one closed receipt: the declared names, the published ones, which of them carry which entrance, and both
directions of the difference. A drift is a result, not a failure: the caller decides what a difference stops. No API
response body, token, account or zone identifier, request URL, exception message or traceback leaves here; a refusal
names its route and a closed reason only.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable

# The versa root: its locals are the names, and its tunnel's ingress and its zone records are derived from them.
VERSA_ROOT = Path("providers/dev-versa-cloudflare/main.tf")
RENT_ROOT = Path("providers/dev-rent-cloudflare/main.tf")
# Every record and every Access application the root publishes comes from these locals; a root that stops deriving them
# from there is not this read's declaration and is refused instead of compared.
RECORD_DERIVATION = "for_each = toset(concat([local.ssh, local.ssh_relay, local.http], values(local.rent)))"
ACCESS_DERIVATION = "for_each   = local.rent"
TUNNEL_SUFFIX = ".cfargotunnel.com"
PAGE_SIZE = 100
MAX_PAGES = 10
MAX_NAMES = 500
DNS_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
LOCALS = re.compile(r"(?ms)^locals\s*\{(?P<body>.*?)^\}")
QUOTED = re.compile(r'"(?P<value>[^"\n]{1,255})"')

# A closed reason per route and HTTP status; the number itself never leaves.
HTTP_REASONS = {401: "http_auth", 403: "http_auth", 404: "http_not_found", 429: "http_rate"}
# The routes this read takes, in the order it takes them.
ROUTES = (("access_apps", "/accounts/{account}/access/apps"), ("dns", "/zones/{zone}/dns_records"))

Api = Callable[[str, str, str, Any], "tuple[int, Any]"]


class IngressError(ValueError):
    """A refusal: its text names what could not be read, never a value read from it."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise IngressError(message)


def refused(progress: dict[str, str], route: str, reason: str, message: str) -> "IngressError":
    progress["stage"] = f"{route}_{reason}"
    return IngressError(message)


def ingress_names(source: str) -> list[str]:
    """The names the versa root declares: every DNS name in its `locals`, sorted and without a duplicate."""
    blocks = LOCALS.findall(source)
    require(len(blocks) == 1 and blocks[0].strip() != "", "the versa root declares no single locals block")
    names = sorted({value for value in QUOTED.findall(blocks[0]) if DNS_NAME.fullmatch(value) is not None})
    require(1 <= len(names) <= MAX_NAMES, "the versa root declares no ingress name")
    return names


def declared(root: Path) -> tuple[str, list[str]]:
    """The declared names and the file they are read from, behind the root's own derivation of its records."""
    path = root / VERSA_ROOT
    require(path.is_file(), "the versa root is missing")
    source = path.read_text(encoding="utf-8")
    require(RECORD_DERIVATION in source and ACCESS_DERIVATION in source,
            "the versa root no longer derives its records and its rent applications from its locals")
    require((root / RENT_ROOT).is_file(), "the rent root is missing")
    return VERSA_ROOT.as_posix(), ingress_names(source)


def inventory(route: str, template: str, coordinates: dict[str, str], token: str, api: Api,
              progress: dict[str, str]) -> list[Any]:
    """One route's whole inventory, page by page, each page a complete one and the count the route reports reached."""
    require(token.isascii() and token.isprintable() and token != "", "ingress read token shape is invalid")
    values: list[Any] = []
    total: int | None = None
    for page in range(1, MAX_PAGES + 1):
        path = f"{template.format(**coordinates)}?per_page={PAGE_SIZE}&page={page}"
        status, reply = api("GET", path, token, None)
        if status != 200:
            raise refused(progress, route, HTTP_REASONS.get(status, "http_other"),
                          f"ingress read of {route} is not 200")
        if not isinstance(reply, dict) or reply.get("success") is not True:
            raise refused(progress, route, "response", f"ingress read of {route} is UNKNOWN")
        rows, page_info = reply.get("result"), reply.get("result_info")
        if not (isinstance(rows, list) and isinstance(page_info, dict)
                and all(type(page_info.get(name)) is int for name in ("page", "count", "total_count"))):
            raise refused(progress, route, "page_shape", f"ingress read of {route} has no bounded page")
        if page_info["page"] != page or page_info["count"] != len(rows) or len(rows) > PAGE_SIZE:
            raise refused(progress, route, "page_shape", f"ingress read of {route} answers another page")
        if total is None:
            total = page_info["total_count"]
            require(0 <= total <= PAGE_SIZE * MAX_PAGES, "ingress read bound is too small for the inventory")
        elif page_info["total_count"] != total:
            raise refused(progress, route, "moving", f"ingress read of {route} changes while it is read")
        values.extend(rows)
        if len(values) >= total:
            break
    require(total is not None and len(values) == total, "ingress read is not the whole inventory")
    return values


def domains(values: Iterable[Any]) -> list[str]:
    """The names the account's self-hosted Access applications are bound to, sorted and without a duplicate.

    An application of another type (a client, a launcher, a SaaS integration) is not an entrance on a name, so it is not
    one of these; a self-hosted application on anything but one plain name is refused rather than read as an entrance.
    """
    names = set()
    for row in values:
        require(isinstance(row, dict), "an Access application is not an object")
        kind = row.get("type")
        require(isinstance(kind, str) and kind != "", "an Access application has no type")
        if kind != "self_hosted":
            continue
        domain = row.get("domain")
        require(isinstance(domain, str) and DNS_NAME.fullmatch(domain) is not None,
                "a self-hosted Access application is not bound to one name")
        names.add(domain)
    require(len(names) <= MAX_NAMES, "the Access applications exceed their bound")
    return sorted(names)


def tunnels(values: Iterable[Any]) -> list[str]:
    """The names whose record is a tunnel's CNAME, sorted and without a duplicate: the zone's other records are not."""
    names = set()
    for row in values:
        require(isinstance(row, dict), "a DNS record is not an object")
        name, kind, content = row.get("name"), row.get("type"), row.get("content")
        require(isinstance(name, str) and DNS_NAME.fullmatch(name) is not None, "a DNS record is not bound to one name")
        require(isinstance(kind, str) and isinstance(content, str), "a DNS record has no type or content")
        if kind.upper() == "CNAME" and content.lower().endswith(TUNNEL_SUFFIX):
            names.add(name)
    require(len(names) <= MAX_NAMES, "the zone's tunnel names exceed their bound")
    return sorted(names)


def receipt(declared_names: list[str], application_names: list[str], tunnel_names: list[str]) -> dict[str, Any]:
    """Both directions of the difference, and each entrance as the world has it."""
    declared_set, access_set, tunnel_set = set(declared_names), set(application_names), set(tunnel_names)
    published = access_set | tunnel_set
    entrances = [
        {"name": name, "access_application": name in access_set, "dns": "tunnel" if name in tunnel_set else "none"}
        for name in sorted(published | declared_set)
    ]
    difference = {
        "published_not_declared": sorted(published - declared_set),
        "declared_not_published": sorted(declared_set - published),
    }
    return {
        "kind": "envs.versaIngressDrift.v1",
        "status": "EQUAL" if not any(difference.values()) else "DRIFT",
        "declared": {"source": VERSA_ROOT.as_posix(), "names": declared_names},
        "published": {"access_applications": application_names, "tunnel_names": tunnel_names},
        "difference": difference,
        "entrances": entrances,
        "not_read": [
            "providers/dev-rent-cloudflare/main.tf: its hostname is var.hostname, bound at apply and not in source, so "
            "a name this read finds published and undeclared may be the rent root's; the rent root's own apply is "
            "inactive (dev.rent-root)",
        ],
        "world_equivalence": "NOT_PROVEN",
        "effect": "NONE",
    }


def read(root: Path, api: Api, coordinates: dict[str, str], token: str,
         progress: dict[str, str] | None = None) -> dict[str, Any]:
    """The whole read: the declaration, the two inventories, and the receipt that compares them."""
    state = {} if progress is None else progress
    state["stage"] = "declaration"
    source, declared_names = declared(root)
    state["stage"] = "inventory"
    inventories = {}
    for route, template in ROUTES:
        inventories[route] = inventory(route, template, coordinates, token, api, state)
    applications, records = domains(inventories["access_apps"]), tunnels(inventories["dns"])
    state["stage"] = "difference"
    value = receipt(declared_names, applications, records)
    value["declared"]["source"] = source
    state["stage"] = "complete"
    return value


def write(value: dict[str, Any], output: Path) -> None:
    output.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
