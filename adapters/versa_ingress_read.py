#!/usr/bin/env python3
"""The ingress read: the zone's entrances against the two roots' declarations and the fleet's rows.

Read-only. Two GET-only inventories, each one bounded set of pages: the account's Access applications and the zone's
DNS records. An entrance is a name with a self-hosted Access application, or a name whose record is a CNAME to a tunnel;
every other record of the zone is not an entrance, is not compared and is not a reason to refuse — whatever its type or
its name. A zone that carries mail has `_dmarc`, `_domainkey` and MX records; a zone for a host has wildcards and
validation names; none of them is this read's question, and refusing on them would refuse the zone itself. The declared
side is both roots' `locals` — versa's and rent's — each root keeping its names in one place in source, so the two are
one declaration and its world. The fleet (`contracts/fleet.jsonl`, read through `adapters/fleet.py`) joins that
declaration with the names its rows derive; a fleet of no row adds nothing, and its file is then no source of the
receipt. A tunnel's ingress is not read for the names: a name that lives in one place has nothing to be compared against
in a config. One entrance is read further (`edge_read`, the gate's [edge_drift] ③): versa-base, whose origin, Access
requirement and audience are what the gate trusts. Its ingress rule, its Access application and that application's policy
are compared with the versa root's own declaration of them, and a difference is RED; the read changes nothing.

The zone this read compares in is the suffix the declared names share, and every record of the zone must be a name in
it — a record outside it refuses the read (`dns_zone`). That guard is one-way: it catches a derivation deeper than the
zone whenever the zone has a record outside that suffix, and a zone whose records all lie inside the suffix passes it, so
an application on a name outside the suffix is named in `published.outside_the_zone` and not compared. The receipt says
so in `not_read`; the read does not know the zone's name from anywhere else, and a name it cannot place is named, never
dropped.

An entrance's name is compared as the world writes it: case-folded, without a trailing dot. What the name is made of is
not checked either, because a wildcard or an underscore name is an entrance all the same when a tunnel's CNAME or a
self-hosted application carries it. The declaration cannot hold such a name, so it reads as published and not declared —
the difference the design wants to see. Dropping it would hide the entrance; refusing the read would hide all the others.

The result is one closed receipt: the declared names, the published ones, which of them carry which entrance, and both
directions of the difference. A drift is a result, not a failure: the caller decides what a difference stops. No API
response body, token, account or zone identifier, request URL, exception message or traceback leaves here; a refusal
names its scope and one closed reason as its stage (`access_apps_http_auth`, `dns_row`, `declaration_derivation`), and
neither a record's name nor anything else about the world.
"""
from __future__ import annotations

import importlib.util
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

# A refusal's stage is `<scope>_<reason>`, both from these closed sets: the run's line and the receipt carry the pair and
# nothing about what was read. A reason is never a value, a name, a part of either or a length.
# `service_tokens` is the versa root's (adapters/jev_api.py versa_token_ids), which reads its tokens' ids here.
SCOPES = ("declaration", "token", "access_apps", "dns", "tunnel", "tunnel_config", "access_policies", "service_tokens")

# versa-base's edge (the gate's [edge_drift] ③): the named tunnel, its configuration, and the policies of one Access
# application. Apart from ROUTES, which the sweep also takes for the inventories it removes from.
EDGE_TUNNELS = "/accounts/{account}/cfd_tunnel?is_deleted=false&name={tunnel}"
EDGE_CONFIG = "/accounts/{account}/cfd_tunnel/{tunnel_id}/configurations"
EDGE_POLICIES = "/accounts/{account}/access/apps/{app_id}/policies"
# What can differ at the edge, each one closed word; the receipt carries these and never a value read from the world.
EDGE_DIFFERENCES = ("tunnel_not_one", "ingress_not_one", "service", "service_shared", "access_required", "team_name",
                    "aud_tag", "application_not_one", "policy_count", "policy_decision", "policy_include",
                    "policy_rules")
# An identifier the read puts in a path: the API's own ids are UUIDs, and nothing else is let into a path.
IDENTIFIER = re.compile(r"^[0-9A-Za-z-]{1,64}$")
# The versa root's declaration of versa-base's policy and application, as the root writes them.
EDGE_POLICY_INCLUDE = re.compile(r"(?m)^\s*include\s*=\s*\[for e in var\.access_emails : \{ email = \{ email = e \} \}\]\s*$")
# The machines versa-base admits, one policy each (its name, and the input that holds its token's id), in the order of
# precedence after the people's.
EDGE_MACHINES = {"dots": "dots_token_id", "muse": "tmp_muse_token_id"}
EDGE_MACHINE_INCLUDE = r"(?m)^\s*include\s*=\s*\[\{{ service_token = \{{ token_id = var\.{} \}} \}}\]\s*$"
EDGE_APP_LINES = (re.compile(r"(?m)^\s*domain\s*=\s*local\.http\s*$"),
                  re.compile(r'(?m)^\s*type\s*=\s*"self_hosted"\s*$'),
                  re.compile(r"(?m)^\s*policies\s*=\s*\[\n\s*\{ id = cloudflare_zero_trust_access_policy\.http\.id, "
                             r"precedence = 1 \},\n\s*\{ id = cloudflare_zero_trust_access_policy\.dots\.id, "
                             r"precedence = 2 \},\n\s*\{ id = cloudflare_zero_trust_access_policy\.muse\.id, "
                             r"precedence = 3 \},\n\s*\]\s*$"))
REASONS = ("http_auth", "http_not_found", "http_rate", "http_other", "response", "page_shape", "moving", "bound",
           "row", "shape", "locals", "derivation", "missing", "zone")


class IngressError(ValueError):
    """A refusal: its text names what could not be read, never a value read from it; its stage is a scope and a reason."""

    def __init__(self, message: str, scope: str = "", reason: str = "") -> None:
        super().__init__(message)
        self.scope, self.reason = scope, reason


def require(condition: bool, message: str) -> None:
    if not condition:
        raise IngressError(message)


def refused(progress: dict[str, str] | None, scope: str, reason: str,
            message: str) -> "IngressError":
    require(scope in SCOPES and reason in REASONS, "a refusal scope or reason is not closed")
    if progress is not None:
        progress["stage"] = f"{scope}_{reason}"
    return IngressError(message, scope=scope, reason=reason)


def normalized(name: Any) -> str:
    """A name as the zone writes it: case-folded, without its trailing dot or surrounding blanks.

    The alphabet is not checked: `_dmarc` and `*.roccho.com` are real names, and whether one is an entrance is decided by
    the record or the application that carries it, never by its spelling.
    """
    return name.strip().rstrip(".").lower() if isinstance(name, str) else ""


def zone_of(declared_names: list[str], progress: dict[str, str] | None = None) -> str:
    """The zone this read compares in: the longest suffix (by label) every declared name shares.

    `read` guards the derivation one way against the zone's own records: every record of the zone must be a name in the
    derived zone, or the read refuses. That catches a suffix deeper than the zone whenever the zone has a record outside
    it; it does not prove the suffix *is* the zone, and the receipt says so in `not_read`.

    The design's unit of an entrance is a name in the zone (`公開名`: a name the zone answers). The declaration holds
    names in one zone, so the zone is their shared suffix — read from the same place the names are, and not kept a second
    time in a Variable that could disagree with the zone id. A declaration that does not share two labels (names in two
    zones, or one) is refused: this read compares one zone and cannot say which.
    """
    labels = [name.split(".") for name in declared_names]
    if not labels or any(len(parts) < 2 for parts in labels):
        raise refused(progress, "declaration", "zone", "the declared names are not names in one zone")
    shared: list[str] = []
    for column in zip(*(reversed(parts) for parts in labels)):
        if len(set(column)) != 1:
            break
        shared.insert(0, column[0])
    zone = ".".join(shared)
    if len(shared) < 2 or DNS_NAME.fullmatch(zone) is None:
        raise refused(progress, "declaration", "zone", "the declared names are not names in one zone")
    return zone


def fleet_module():
    """The fleet's one reader, loaded from beside this file (`-I` keeps the script's directory off the path)."""
    path = Path(__file__).with_name("fleet.py")
    spec = importlib.util.spec_from_file_location("envs_fleet", path)
    if spec is None or spec.loader is None or path.is_symlink():
        raise IngressError("the fleet's reader is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def in_zone(name: str, zone: str) -> bool:
    """A name the zone answers: the zone itself, or a subdomain of it."""
    return name == zone or name.endswith("." + zone)


def ingress_names(source: str, progress: dict[str, str] | None = None) -> list[str]:
    """The names the root declares: every DNS name in its one `locals` block, sorted and without a duplicate."""
    blocks = LOCALS.findall(source)
    if not (len(blocks) == 1 and blocks[0].strip() != ""):
        raise refused(progress, "declaration", "locals", "the root declares no single locals block")
    names = sorted({value for value in QUOTED.findall(blocks[0]) if DNS_NAME.fullmatch(value) is not None})
    if not names:
        raise refused(progress, "declaration", "locals", "the root declares no ingress name")
    if len(names) > MAX_NAMES:
        raise refused(progress, "declaration", "bound", "the root declares more names than the read bounds")
    return names


def declared(root: Path, progress: dict[str, str] | None = None) -> tuple[list[str], list[str]]:
    """Both roots' declared names, and the files they are read from, behind each root's own derivation."""
    versa, rent = root / VERSA_ROOT, root / RENT_ROOT
    if not versa.is_file():
        raise refused(progress, "declaration", "missing", "the versa root is missing")
    if not rent.is_file():
        raise refused(progress, "declaration", "missing", "the rent root is missing")
    versa_source, rent_source = versa.read_text(encoding="utf-8"), rent.read_text(encoding="utf-8")
    if not (RECORD_DERIVATION in versa_source and ACCESS_DERIVATION in versa_source):
        raise refused(progress, "declaration", "derivation",
                      "the versa root no longer derives its records and its rent applications from its locals")
    # The rent root declares its one name and its origin in source, and derives its ingress, its record and its
    # application from them; a variable would put the name in a second place (the caller's binding), which R1(a) refuses.
    blocks = LOCALS.findall(rent_source)
    if len(blocks) != 1:
        raise refused(progress, "declaration", "locals", "the rent root declares no single locals block")
    for name in ("hostname", "origin"):
        if not (re.search(rf'(?m)^\s*{name}\s*=\s*"', blocks[0]) is not None
                and f"local.{name}" in rent_source):
            raise refused(progress, "declaration", "derivation",
                          f"the rent root does not declare its {name} in its locals")
    if 'variable "hostname"' in rent_source or 'variable "origin_service"' in rent_source:
        raise refused(progress, "declaration", "derivation",
                      "the rent root still takes its name or its origin from a variable")
    names = sorted(set(ingress_names(versa_source, progress)) | set(ingress_names(rent_source, progress)))
    sources = [VERSA_ROOT.as_posix(), RENT_ROOT.as_posix()]
    # The fleet's rows derive their names in the roots' zone. A row that is not a fleet row, or that derives a name a
    # root already declares, refuses the read: one name has one declaration. A fleet of no name leaves the declaration,
    # and its sources, exactly as the two roots made them.
    try:
        fleet = fleet_module()
        joined = fleet.declared(root, zone_of(names, progress), names)
    except IngressError:
        raise
    except (OSError, ValueError) as exc:
        raise refused(progress, "declaration", "row", "the fleet's rows are not a declaration") from exc
    if joined:
        sources.append(fleet.FLEET.as_posix())
        names = sorted(names + joined)
        if len(names) > MAX_NAMES:
            raise refused(progress, "declaration", "bound", "the declaration holds more names than the read bounds")
    return sources, names


def inventory(route: str, template: str, coordinates: dict[str, str], token: str, api: Api,
              progress: dict[str, str] | None = None) -> list[Any]:
    """One route's whole inventory, page by page, each page a complete one and the count the route reports reached."""
    values: list[Any] = []
    total: int | None = None
    for page in range(1, MAX_PAGES + 1):
        base = template.format(**coordinates)
        path = f"{base}{'&' if '?' in base else '?'}per_page={PAGE_SIZE}&page={page}"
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
            if not 0 <= total <= PAGE_SIZE * MAX_PAGES:
                raise refused(progress, route, "bound", "the ingress read's bound is too small for the inventory")
        elif page_info["total_count"] != total:
            raise refused(progress, route, "moving", f"ingress read of {route} changes while it is read")
        values.extend(rows)
        if len(values) >= total:
            break
    if not (total is not None and len(values) == total):
        raise refused(progress, route, "bound", "the ingress read is not the whole inventory")
    return values


def domains(values: Iterable[Any], progress: dict[str, str] | None = None) -> list[str]:
    """The names the account's self-hosted Access applications are bound to, sorted and without a duplicate.

    An application of another type (a client, a launcher, a SaaS integration) is not an entrance on a name, so it is not
    one of these. A self-hosted application is on a host and may carry a path (`a.roccho.com/admin`): the host is the
    entrance, and a wildcard host is an entrance too, compared as it is rather than refused.
    """
    names = set()
    for row in values:
        if not isinstance(row, dict):
            raise refused(progress, "access_apps", "row", "an Access application is not an object")
        kind = row.get("type")
        if not (isinstance(kind, str) and kind != ""):
            raise refused(progress, "access_apps", "row", "an Access application has no type")
        if kind != "self_hosted":
            continue
        domain = row.get("domain")
        host = normalized(domain.split("/", 1)[0]) if isinstance(domain, str) else ""
        if not host:
            raise refused(progress, "access_apps", "row", "a self-hosted Access application has no host")
        names.add(host)
    if len(names) > MAX_NAMES:
        raise refused(progress, "access_apps", "bound", "the Access applications exceed their bound")
    return sorted(names)


def tunnels(values: Iterable[Any], progress: dict[str, str] | None = None) -> list[str]:
    """The names whose record is a CNAME to a tunnel, sorted and without a duplicate.

    The zone's other records are not entrances and are not compared: mail puts `_dmarc` and `_domainkey` names and MX
    records in the zone, wildcards and validation records are real names. Every record's name is read once, for the guard
    that keeps the derived zone from being deeper than the zone (`read`), and nothing else is asked of it.
    """
    names = set()
    for row in values:
        if not isinstance(row, dict):
            raise refused(progress, "dns", "row", "a DNS record is not an object")
        kind, content = row.get("type"), row.get("content")
        if not (isinstance(kind, str) and isinstance(content, str)):
            raise refused(progress, "dns", "row", "a DNS record has no type or content")
        if kind.upper() != "CNAME" or not normalized(content).endswith(TUNNEL_SUFFIX):
            continue
        name = normalized(row.get("name"))
        if not name:
            raise refused(progress, "dns", "row", "a tunnel's CNAME is not named")
        names.add(name)
    if len(names) > MAX_NAMES:
        raise refused(progress, "dns", "bound", "the zone's tunnel names exceed their bound")
    return sorted(names)


def receipt(declared_names: list[str], application_names: list[str], tunnel_names: list[str],
            outside: list[str] | None = None, zone: str | None = None,
            fleet_names: list[str] | None = None) -> dict[str, Any]:
    """Both directions of the difference, and each entrance as the world has it.

    `outside` is the Access applications the account has on names this zone does not answer: they are entrances somewhere,
    but not here, so they are named and not compared (`not_in_the_zone`). `zone` is the zone the comparison was made in.

    `fleet_names` is the names the fleet's rows declare. A row is declared the moment it is merged and published by the
    dispatch that follows, so between the two its name is in the declaration and not in the world: that is the fleet's
    ordinary state `row only`, named in `fleet_pending` and not a difference. Only that direction, and only wholly
    unpublished: a name the world holds without a row is a difference, and so is every name a root declares and the
    world lacks.

    The fleet's root makes a name's Access application and its record together, always both. A fleet name the world
    holds one of and not the other is an apply that stopped half way, so it is a difference (`fleet_partial`). That is
    asked of the fleet's names only: a root may declare an entrance that is an application alone.
    """
    declared_set, access_set, tunnel_set = set(declared_names), set(application_names), set(tunnel_names)
    published = access_set | tunnel_set
    joined = set(fleet_names or []) & declared_set
    pending = joined - published
    partial = joined & (access_set ^ tunnel_set)
    entrances = [
        {"name": name, "access_application": name in access_set, "dns": "tunnel" if name in tunnel_set else "none"}
        for name in sorted(published | declared_set)
    ]
    difference = {
        "published_not_declared": sorted(published - declared_set),
        "declared_not_published": sorted(declared_set - published - pending),
        "fleet_partial": sorted(partial),
    }
    return {
        "kind": "envs.versaIngressDrift.v1",
        "status": "RED" if any(difference.values()) else "GREEN",
        "zone": zone,
        "declared": {"sources": [VERSA_ROOT.as_posix()], "names": declared_names},
        "published": {"access_applications": application_names, "tunnel_names": tunnel_names,
                      "outside_the_zone": sorted(outside or [])},
        "difference": difference,
        "fleet_pending": sorted(pending),
        "entrances": entrances,
        "not_read": [
            "the tunnels' ingress: each name is declared in one place in source and the config is derived from it, so "
            "this read compares names and not origins",
            "whether an application named in published.outside_the_zone is on another domain or on a name of this zone "
            "outside the suffix the declaration shares: the zone is that suffix, and a zone whose records all lie inside "
            "it reads such a name as outside",
        ],
        "world_equivalence": "NOT_PROVEN",
        "effect": "NONE",
    }


def refused_receipt(missing: list[str], reason: str) -> dict[str, Any]:
    """The receipt of a read that could not be made: the names of the inputs it lacks, and a closed reason.

    The design's stage 0 writes this receipt in every case — GREEN, RED (the difference's lines) or REFUSED (the names)
    — so the run's artifact exists even when the world cannot be read, and a refusal is not read as a difference.
    """
    return {
        "kind": "envs.versaIngressDrift.v1",
        "status": "REFUSED",
        "missing": sorted(missing),
        "reason": reason,
        "effect": "NONE",
    }


def read(root: Path, api: Api, coordinates: dict[str, str], token: str,
         progress: dict[str, str] | None = None) -> dict[str, Any]:
    """The whole read: both declarations, the two inventories, and the receipt that compares them."""
    state = {} if progress is None else progress
    # The token is the read's one credential and no route's business, so it is checked once, before either GET.
    if not (isinstance(token, str) and token.isascii() and token.isprintable() and token != ""):
        raise refused(state, "token", "shape", "ingress read token shape is invalid")
    state["stage"] = "declaration"
    sources, declared_names = declared(root, state)
    zone = zone_of(declared_names, state)
    state["stage"] = "inventory"
    inventories = {}
    for route, template in ROUTES:
        inventories[route] = inventory(route, template, coordinates, token, api, state)
    applications, records = domains(inventories["access_apps"], state), tunnels(inventories["dns"], state)
    # The records come from the zone-scoped route, so they are all names the zone answers. A record outside the zone this
    # read derived from the declaration means the derivation is deeper than the zone (a declaration that shares a deeper
    # suffix, like every name under `a.roccho.com`), and the read refuses (`dns_zone`) instead of comparing names of two
    # zones. What that proves, and what it does not, is stated in `not_read` and in this module's docstring: it is one
    # way, and a zone whose records all lie inside the derived suffix passes it.
    names_in_the_zone = [normalized(row.get("name")) for row in inventories["dns"]
                         if isinstance(row, dict) and normalized(row.get("name"))]
    if not all(in_zone(name, zone) for name in names_in_the_zone):
        raise refused(state, "dns", "zone", "a record of the zone is not a name in the declared zone")
    # An Access application is an entrance on a name only where that name is in this zone: the account's application
    # list also holds applications on other domains (a Worker's dev hostname), which no root of this zone can declare, so
    # counting them would put a difference in the receipt that nothing can ever clear. They are named, not compared.
    states = [name for name in applications if not in_zone(name, zone)]
    applications = [name for name in applications if in_zone(name, zone)]
    state["stage"] = "difference"
    # Which of the declared names are the fleet's rows': the same reader, the same rows and the same zone as `declared`.
    try:
        fleet = fleet_module()
        joined = fleet.names(fleet.rows(root), zone)
    except IngressError:
        raise
    except (OSError, ValueError) as exc:
        raise refused(state, "declaration", "row", "the fleet's rows are not a declaration") from exc
    value = receipt(declared_names, applications, records, states, zone, joined)
    value["declared"]["sources"] = sources
    state["stage"] = "complete"
    return value


def resource(source: str, kind: str, name: str, progress: dict[str, str] | None = None) -> str:
    """The body of the one `resource "<kind>" "<name>"` block of a root, or a refusal: two places are no declaration."""
    blocks = re.findall(rf'(?ms)^resource "{re.escape(kind)}" "{re.escape(name)}" \{{\n(.*?)^\}}', source)
    if len(blocks) != 1:
        raise refused(progress, "declaration", "derivation", f"the versa root does not declare one {kind} {name}")
    return blocks[0]


def entries(body: str, key: str) -> list[str]:
    """The top-level `{ ... }` entries of the list `key = [ ... ]` in a block body, each as its text."""
    match = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*\[", body)
    if match is None:
        return []
    found, depth, start = [], 0, -1
    for index in range(match.end(), len(body)):
        char = body[index]
        if char == "{":
            if depth == 0:
                start = index
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                found.append(body[start:index + 1])
        elif char == "]" and depth == 0:
            return found
    return []


def one(pattern: str, text: str) -> str | None:
    values = re.findall(pattern, text)
    return values[0] if len(values) == 1 else None


def edge_declared(source: str, progress: dict[str, str] | None = None) -> dict[str, Any]:
    """versa-base's edge as the versa root declares it: the name, its tunnel, its ingress rule, its application, its
    three policies.

    Every part is read from the place the root writes it, and a root that writes one of them twice, not at all or in
    another shape is refused (`declaration_derivation`), never guessed: this read holds the world to that declaration.
    The policy's emails are bound at deployment from a Secret and are not in source, so what is declared, and compared, is
    that the policy admits by email alone; dots' and muse's token ids are inputs as well, so each one's policy is held to
    admitting one service token alone.
    """
    blocks = LOCALS.findall(source)
    http = one(r'(?m)^\s*http\s*=\s*"([^"\n]+)"\s*$', blocks[0]) if len(blocks) == 1 else None
    tunnel = one(r'(?m)^\s*name\s*=\s*"([a-z0-9-]{1,63})"\s*$',
                 resource(source, "cloudflare_zero_trust_tunnel_cloudflared", "versa", progress))
    ingress = entries(resource(source, "cloudflare_zero_trust_tunnel_cloudflared_config", "versa", progress), "ingress")
    rules = [entry for entry in ingress if re.search(r"\bhostname\s*=\s*local\.http\b", entry)]
    rule = rules[0] if len(rules) == 1 else ""
    service = one(r'\bservice\s*=\s*"([^"\n]+)"', rule)
    # The gate trusts what reaches versa-base's origin to have passed Access: no other rule of the root may lead there.
    if service and sum(re.findall(r'\bservice\s*=\s*"([^"\n]+)"', entry) == [service] for entry in ingress) != 1:
        raise refused(progress, "declaration", "derivation", "the versa root does not declare versa-base's origin once")
    required = one(r"\brequired\s*=\s*(true|false)\b", rule)
    team = one(r'\bteam_name\s*=\s*"([^"\n]+)"', rule)
    audience = one(r"\baud_tag\s*=\s*\[\s*(cloudflare_zero_trust_access_application\.http\.aud)\s*\]", rule)
    policy = resource(source, "cloudflare_zero_trust_access_policy", "http", progress)
    machines = {name: resource(source, "cloudflare_zero_trust_access_policy", name, progress) for name in EDGE_MACHINES}
    application = resource(source, "cloudflare_zero_trust_access_application", "http", progress)
    if not (http and DNS_NAME.fullmatch(http) and tunnel and service and required and team and audience):
        raise refused(progress, "declaration", "derivation", "the versa root does not declare versa-base's ingress rule")
    if not (one(r'(?m)^\s*decision\s*=\s*"(allow)"\s*$', policy) and EDGE_POLICY_INCLUDE.search(policy)
            and re.search(r"(?m)^\s*(exclude|require)\s*=", policy) is None
            and all(one(r'(?m)^\s*decision\s*=\s*"(non_identity)"\s*$', text)
                    and re.search(EDGE_MACHINE_INCLUDE.format(EDGE_MACHINES[name]), text)
                    and re.search(r"(?m)^\s*(exclude|require)\s*=", text) is None
                    for name, text in machines.items())):
        raise refused(progress, "declaration", "derivation", "the versa root does not declare versa-base's policies")
    if not all(line.search(application) for line in EDGE_APP_LINES):
        raise refused(progress, "declaration", "derivation", "the versa root does not declare versa-base's application")
    return {"name": http, "tunnel": tunnel, "service": service, "required": required == "true", "team": team}


def identifier(value: Any, scope: str, progress: dict[str, str] | None) -> str:
    if not (isinstance(value, str) and IDENTIFIER.fullmatch(value)):
        raise refused(progress, scope, "row", f"an identifier of {scope} is not an identifier")
    return value


def edge_config(path: str, token: str, api: Api, progress: dict[str, str] | None) -> list[Any]:
    """The tunnel's configured ingress: one GET, one object, its `config.ingress` list."""
    status, reply = api("GET", path, token, None)
    if status != 200:
        raise refused(progress, "tunnel_config", HTTP_REASONS.get(status, "http_other"),
                      "ingress read of tunnel_config is not 200")
    if not isinstance(reply, dict) or reply.get("success") is not True:
        raise refused(progress, "tunnel_config", "response", "ingress read of tunnel_config is UNKNOWN")
    result = reply.get("result")
    config = result.get("config") if isinstance(result, dict) else None
    ingress = config.get("ingress") if isinstance(config, dict) else None
    if not isinstance(ingress, list):
        raise refused(progress, "tunnel_config", "shape", "the tunnel's configuration has no ingress list")
    return ingress


def edge_compare(declared_edge: dict[str, Any], applications: list[Any], tunnel_rows: list[Any],
                 ingress: list[Any] | None, policies: list[Any] | None) -> list[str]:
    """The closed words for every way versa-base's edge differs from its declaration; empty when it does not."""
    name, found = declared_edge["name"], set()
    apps = [row for row in applications if isinstance(row, dict) and row.get("type") == "self_hosted"
            and isinstance(row.get("domain"), str) and normalized(row["domain"].split("/", 1)[0]) == name]
    audience = apps[0].get("aud") if len(apps) == 1 else None
    if len(apps) != 1:
        found.add("application_not_one")
    if len([row for row in tunnel_rows if isinstance(row, dict) and row.get("name") == declared_edge["tunnel"]
            and not row.get("deleted_at")]) != 1:
        found.add("tunnel_not_one")
    if ingress is not None:
        # Another rule that leads to the same origin reaches it without versa-base's Access: what the gate trusts is gone.
        if len([rule for rule in ingress if isinstance(rule, dict)
                and rule.get("service") == declared_edge["service"]]) > 1:
            found.add("service_shared")
        rules = [rule for rule in ingress if isinstance(rule, dict) and normalized(rule.get("hostname")) == name]
        if len(rules) != 1:
            found.add("ingress_not_one")
        else:
            rule = rules[0]
            origin = rule.get("originRequest")
            access = origin.get("access") if isinstance(origin, dict) else None
            access = access if isinstance(access, dict) else {}
            if rule.get("service") != declared_edge["service"]:
                found.add("service")
            if (access.get("required") is True) != declared_edge["required"]:
                found.add("access_required")
            if access.get("teamName") != declared_edge["team"]:
                found.add("team_name")
            # The audience is the application's: compared only when there is one application to hold it to.
            if audience is not None and access.get("audTag") != [audience]:
                found.add("aud_tag")
    if policies is not None:
        # The people's (allow, emails alone) and each machine's (non_identity, one service token alone, no token twice).
        if len(policies) != 1 + len(EDGE_MACHINES) or not all(isinstance(policy, dict) for policy in policies):
            found.add("policy_count")
        else:
            people = [policy for policy in policies if policy.get("decision") == "allow"]
            machines = [policy for policy in policies if policy.get("decision") == "non_identity"]
            if len(people) != 1 or len(machines) != len(EDGE_MACHINES):
                found.add("policy_decision")
            for policy in people[:1]:
                include = policy.get("include")
                if not (isinstance(include, list) and include
                        and all(isinstance(rule, dict) and set(rule) == {"email"} for rule in include)):
                    found.add("policy_include")
            tokens = []
            for policy in machines:
                include = policy.get("include")
                if not (isinstance(include, list) and len(include) == 1 and isinstance(include[0], dict)
                        and set(include[0]) == {"service_token"}):
                    found.add("policy_include")
                else:
                    tokens.append(include[0]["service_token"])
            if any(token in tokens[:at] for at, token in enumerate(tokens)):
                found.add("policy_include")
            if any(policy.get("exclude") or policy.get("require") for policy in policies):
                found.add("policy_rules")
    return sorted(found)


def edge_read(root: Path, api: Api, coordinates: dict[str, str], token: str,
              progress: dict[str, str] | None = None) -> dict[str, Any]:
    """versa-base's edge against the versa root (the gate's [edge_drift] ③): the receipt's `edge`, names and words only.

    Read-only, three more GETs beside the names' read: the tunnel the root names, its configuration, and the policies of
    versa-base's one Access application. The tunnel's and the application's ids go into a path and nowhere else; the
    audience is compared and not kept. A difference is RED and the read stops there: it fixes nothing.
    """
    state = {} if progress is None else progress
    state["stage"] = "edge_declaration"
    versa = root / VERSA_ROOT
    if not versa.is_file():
        raise refused(state, "declaration", "missing", "the versa root is missing")
    declared_edge = edge_declared(versa.read_text(encoding="utf-8"), state)
    state["stage"] = "edge_inventory"
    applications = inventory("access_apps", ROUTES[0][1], coordinates, token, api, state)
    domains(applications, state)
    tunnel_rows = inventory("tunnel", EDGE_TUNNELS, {**coordinates, "tunnel": declared_edge["tunnel"]}, token, api,
                            state)
    live = [row for row in tunnel_rows if isinstance(row, dict) and row.get("name") == declared_edge["tunnel"]
            and not row.get("deleted_at")]
    ingress = None
    if len(live) == 1:
        tunnel_id = identifier(live[0].get("id"), "tunnel", state)
        ingress = edge_config(EDGE_CONFIG.format(account=coordinates["account"], tunnel_id=tunnel_id), token, api,
                              state)
    apps = [row for row in applications if isinstance(row, dict) and row.get("type") == "self_hosted"
            and isinstance(row.get("domain"), str)
            and normalized(row["domain"].split("/", 1)[0]) == declared_edge["name"]]
    policies = None
    if len(apps) == 1:
        app_id = identifier(apps[0].get("id"), "access_apps", state)
        if not (isinstance(apps[0].get("aud"), str) and apps[0]["aud"] != ""):
            raise refused(state, "access_apps", "row", "versa-base's application has no audience")
        policies = inventory("access_policies", EDGE_POLICIES, {**coordinates, "app_id": app_id}, token, api, state)
    difference = edge_compare(declared_edge, applications, tunnel_rows, ingress, policies)
    state["stage"] = "complete"
    return {"name": declared_edge["name"], "status": "RED" if difference else "GREEN", "difference": difference,
            "not_read": ["the emails versa-base's policy admits: they are bound at deployment from a Secret and are not "
                         "in source, so the read compares that the policy admits by email alone, not which emails",
                         "the tokens versa-base's dots and muse policies admit: their ids are found by name at deployment "
                         "and are not in source, so the read compares that each policy admits one service token "
                         "alone, and not the same one, not which"]}


def write(value: dict[str, Any], output: Path) -> None:
    output.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
