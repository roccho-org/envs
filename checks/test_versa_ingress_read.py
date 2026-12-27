#!/usr/bin/env python3
"""The ingress read's own facts: what it takes for a declaration, an entrance and a page, and what it refuses.

No network: the api is a stand-in that answers the two routes this read takes. Every value the real read would hold
(token, account, zone) is generated per run, so none is in tracked source, and the receipt is checked to carry none.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("envs_versa_ingress", ROOT / "adapters/versa_ingress_read.py")
assert SPEC is not None and SPEC.loader is not None
read = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(read)
JEV_SPEC = importlib.util.spec_from_file_location("envs_jev_api", ROOT / "adapters/jev_api.py")
assert JEV_SPEC is not None and JEV_SPEC.loader is not None
jev = importlib.util.module_from_spec(JEV_SPEC)
JEV_SPEC.loader.exec_module(jev)

TOKEN = "cf-" + secrets.token_urlsafe(24)
ACCOUNT = secrets.token_hex(16)
ZONE = secrets.token_hex(16)
COORDINATES = {"account": ACCOUNT, "zone": ZONE}


def refused(action, pattern: str) -> None:
    try:
        action()
    except (read.IngressError, jev.EnvsError) as exc:
        assert pattern in str(exc), str(exc)
        return
    raise AssertionError("not refused: " + pattern)


def declaration(names: list[str], derivation: str = read.RECORD_DERIVATION) -> str:
    body = "".join(f'  name{i} = "{name}"\n' for i, name in enumerate(names))
    return (f'locals {{\n  ssh = "{names[0]}"\n  http = "{names[0]}"\n{body}}}\n\n'
            f'resource "cloudflare_dns_record" "versa" {{\n  {derivation}\n}}\n\n'
            f'resource "cloudflare_zero_trust_access_application" "rent" {{\n  {read.ACCESS_DERIVATION}\n}}\n')


def suite(text: str, pages: int = 1) -> tuple[int, dict]:
    return 200, {"success": True, "result": text, "result_info": {"page": pages, "count": len(text),
                                                                 "total_count": len(text)}}


# versa-base's edge as the real versa root declares it: what the stand-in's world holds unless a test changes it.
EDGE = read.edge_declared((ROOT / read.VERSA_ROOT).read_text(encoding="utf-8"))
TUNNEL_ID = secrets.token_hex(16)


def audience(name: str) -> str:
    return hashlib.sha256(("aud:" + name).encode()).hexdigest()


def page_of(rows: list, path: str) -> tuple[int, dict]:
    page = int(path.rsplit("page=", 1)[1])
    chunk = rows[(page - 1) * read.PAGE_SIZE:page * read.PAGE_SIZE]
    return 200, {"success": True, "result": chunk,
                 "result_info": {"page": page, "count": len(chunk), "total_count": len(rows)}}


def edge_rule(name: str) -> dict:
    # versa-base's origin is its own rule's alone; every other name leads somewhere else.
    return {"hostname": name, "service": EDGE["service"] if name == EDGE["name"] else f"ssh://elsewhere/{name}",
            "originRequest": {"access": {"required": True, "teamName": EDGE["team"], "audTag": [audience(name)]}}}


# An api that answers the two routes this read takes from one fixture per route, page by page, and the edge's three: the
# named tunnel, its configuration (a rule as the root declares it for every self-hosted application's host) and the
# policies: one by email alone and two by one service token each. `edge` changes one of the three: "tunnels" (the rows), "ingress" (a function of the rules) or
# "policies" (the rows).
def stand_in(applications: list[dict], records: list[dict], calls: list[str] | None = None,
             edge: dict | None = None):
    edge = edge or {}

    def api(method: str, path: str, token: str, body) -> tuple[int, object]:
        assert method == "GET" and body is None and token == TOKEN
        if calls is not None:
            calls.append(path)
        if path.endswith("/configurations"):
            assert TUNNEL_ID in path, "the configuration of another tunnel"
            rules = [edge_rule(row["domain"].split("/", 1)[0]) for row in applications
                     if isinstance(row, dict) and row.get("type") == "self_hosted" and row.get("domain")]
            rules = edge.get("ingress", lambda rules: rules)(rules) + [{"service": "http_status:404"}]
            return 200, {"success": True, "result": {"tunnel_id": TUNNEL_ID, "config": {"ingress": rules}}}
        if "/cfd_tunnel?" in path:
            assert f"name={EDGE['tunnel']}" in path, path
            return page_of(edge.get("tunnels", [{"id": TUNNEL_ID, "name": EDGE["tunnel"], "deleted_at": None}]), path)
        if "/policies?" in path:
            return page_of(edge.get("policies", [{"decision": "allow", "include": [{"email": {"email": "a@example.com"}}],
                                                  "exclude": [], "require": []},
                                                 *({"decision": "non_identity",
                                                    "include": [{"service_token": {"token_id": digit * 32}}],
                                                    "exclude": [], "require": []} for digit in "01")]), path)
        if "/access/apps" in path:
            return page_of(applications, path)
        return page_of(records, path)
    return api


def app(name: str) -> dict:
    return {"id": secrets.token_hex(8), "name": "rent-x", "domain": name, "type": "self_hosted",
            "aud": audience(name.split("/", 1)[0])}


def record(name: str, kind: str, content: str) -> dict:
    return {"id": secrets.token_hex(8), "name": name, "type": kind, "content": content}


def tunnel(name: str) -> dict:
    return record(name, "CNAME", secrets.token_hex(16) + ".cfargotunnel.com")


RENT_SOURCE = ('locals {\n  name     = "windows-rent-ssh"\n  hostname = "rent.roccho.com"\n'
               '  origin   = "ssh://127.0.0.1:2222"\n}\n\n'
               'resource "cloudflare_zero_trust_tunnel_cloudflared_config" "rent" {\n'
               '  ingress = [{ hostname = local.hostname, service = local.origin }]\n}\n\n'
               'resource "cloudflare_dns_record" "rent" {\n  name = local.hostname\n}\n\n'
               'resource "cloudflare_zero_trust_access_application" "rent" {\n  domain = local.hostname\n}\n')


def temporary_root(files: dict[str, str]) -> Path:
    root = Path(tempfile.mkdtemp(prefix="envs-ingress-test-")) / "repo"
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def main() -> None:
    # The declaration: every DNS name in the versa root's locals, once, sorted; no other string of them is a name.
    assert read.ingress_names(declaration(["b.roccho.com", "a.roccho.com"])) == ["a.roccho.com", "b.roccho.com"]
    nested = ('locals {\n  ssh = "versa-ssh.roccho.com"\n  rent = {\n    oci = "rent-oci.roccho.com"\n'
              '    sandbox = "rent-sandbox.roccho.com"\n  }\n  service = "ssh://127.0.0.1:22"\n  other = "not a name"\n}\n')
    assert read.ingress_names(nested + "\n" + read.RECORD_DERIVATION) == ["rent-oci.roccho.com",
                                                                         "rent-sandbox.roccho.com", "versa-ssh.roccho.com"]
    refused(lambda: read.ingress_names('locals {\n  ssh = "no-dot"\n}\n'), "no ingress name")
    # One locals block is the declaration: a root that splits its names over two blocks is refused (a second block is a
    # second place), and so is a root with none.
    refused(lambda: read.ingress_names('locals {\n  ssh = "a.roccho.com"\n}\nlocals {\n  other = "x"\n}\n'),
            "no single locals block")
    refused(lambda: read.ingress_names('resource "x" "y" {}\n'), "no single locals block")
    # The real roots: each declaration is one file, and a root that stops deriving its entrance from its locals is
    # refused. The declared side is the union of both roots (R1: a name has one place in source).
    sources, names = read.declared(ROOT)
    assert sources[:2] == [read.VERSA_ROOT.as_posix(), read.RENT_ROOT.as_posix()] and 1 <= len(names) <= read.MAX_NAMES
    # The fleet's file is a source exactly when one of its rows declares a name (checks/test_fleet.py holds that).
    assert sources[2:] in ([], ["contracts/fleet.jsonl"]), sources
    assert names == sorted(set(names)) and all(read.DNS_NAME.fullmatch(name) for name in names)
    assert "rent.roccho.com" in names, names
    # A root that derives from its locals is read; one that does not, or that takes its entrance from a variable, is
    # refused (a name with two places cannot be held to the zone by one comparison).
    root = temporary_root({read.VERSA_ROOT.as_posix(): declaration(["a.roccho.com"]),
                           read.RENT_ROOT.as_posix(): RENT_SOURCE})
    try:
        assert read.declared(root) == ([read.VERSA_ROOT.as_posix(), read.RENT_ROOT.as_posix()], ["a.roccho.com", "rent.roccho.com"])
        (root / read.VERSA_ROOT).write_text(declaration(["a.roccho.com"], derivation="for_each = toset(values(local.rent))"),
                                            encoding="utf-8")
        refused(lambda: read.declared(root), "no longer derives")
        (root / read.VERSA_ROOT).write_text(declaration(["a.roccho.com"]), encoding="utf-8")
        (root / read.RENT_ROOT).write_text('variable "hostname" {}\n' + RENT_SOURCE, encoding="utf-8")
        refused(lambda: read.declared(root), "still takes its name or its origin from a variable")
        (root / read.RENT_ROOT).write_text(RENT_SOURCE.replace('hostname = "rent.roccho.com"', "hostname = var.hostname"),
                                           encoding="utf-8")
        refused(lambda: read.declared(root), "does not declare its hostname in its locals")
        (root / read.RENT_ROOT).unlink()
        refused(lambda: read.declared(root), "rent root is missing")
    finally:
        shutil.rmtree(root.parent)

    # The entrances: a self-hosted Access application's host, and a name whose record is a CNAME to a tunnel; nothing
    # else. Another application type (a client, a launcher, a SaaS integration) is not an entrance on a name; a
    # self-hosted application's path is not part of its name; and a wildcard host is an entrance, compared as the world
    # writes it, rather than refused (the declaration cannot hold it, so the difference shows it).
    assert read.domains([app("a.roccho.com"), app("a.roccho.com")]) == ["a.roccho.com"]
    assert read.domains([app("a.roccho.com"), {"type": "app_launcher", "name": "launcher"},
                         {"type": "saas", "domain": "other.example"}]) == ["a.roccho.com"]
    assert read.domains([app("a.roccho.com/admin"), app("*.wild.roccho.com"), app("A.Roccho.com.")]) == [
        "*.wild.roccho.com", "a.roccho.com"]
    assert read.tunnels([tunnel("a.roccho.com"), record("b.roccho.com", "A", "192.0.2.1"),
                         record("c.roccho.com", "CNAME", "elsewhere.example")]) == ["a.roccho.com"]
    # The zone's other records are not entrances, and their names are never read: a zone that carries mail has `_dmarc`,
    # `_domainkey` and MX records, and a wildcard and a validation name are real names, not a reason to refuse.
    assert read.tunnels([record("_dmarc.roccho.com", "TXT", "v=DMARC1; p=none"),
                         record("x._domainkey.roccho.com", "TXT", "v=DKIM1; k=rsa; p=x"),
                         record("roccho.com", "MX", "10 mail.roccho.com"),
                         record("_sip._tcp.roccho.com", "SRV", "0 5 5060 sip.roccho.com"),
                         record("*.roccho.com", "A", "192.0.2.10")]) == []
    # The spelling is the zone's, not the fixture's: a trailing dot and a different case are the same name, and a tunnel's
    # content is matched the same way (a record spelled with its dot is still an entrance).
    assert read.tunnels([record("tunnel.roccho.com.", "CNAME", "abc.cfargotunnel.com."),
                         record("*.wild.roccho.com", "CNAME", "def.cfargotunnel.com")]) == [
        "*.wild.roccho.com", "tunnel.roccho.com"]
    refused(lambda: read.domains([{"type": "self_hosted", "domain": ""}]), "has no host")
    refused(lambda: read.domains([{"type": "self_hosted", "domain": "/only-a-path"}]), "has no host")
    refused(lambda: read.domains([{"domain": "a.roccho.com"}]), "no type")
    refused(lambda: read.tunnels([{"name": "a.roccho.com", "type": "CNAME"}]), "no type or content")
    refused(lambda: read.domains(["a.roccho.com"]), "not an object")

    # The real zone's shapes, end to end: mail, validation and wildcard records, applications that are not self-hosted, a
    # path and a wildcard self-hosted one. The read is GREEN on the entrances the declaration holds, and the one entrance
    # the declaration cannot hold (a wildcard tunnel's CNAME) is a difference — not a refusal, and not a name that
    # vanishes. No other record in this fixture is a reason to stop.
    real_root = temporary_root({read.VERSA_ROOT.as_posix(): declaration(["a.roccho.com"]),
                                read.RENT_ROOT.as_posix(): RENT_SOURCE})
    try:
        applications = [app("a.roccho.com"), app("rent.roccho.com/ssh"), {"type": "app_launcher", "name": "launcher"},
                        {"type": "saas", "domain": "other.example"}]
        records = [tunnel("a.roccho.com"), tunnel("rent.roccho.com"),
                   record("_dmarc.roccho.com", "TXT", "v=DMARC1; p=none"),
                   record("x._domainkey.roccho.com", "TXT", "v=DKIM1; k=rsa; p=x"),
                   record("roccho.com", "MX", "10 mail.roccho.com"),
                   record("_sip._tcp.roccho.com", "SRV", "0 5 5060 sip.roccho.com"),
                   record("*.roccho.com", "A", "192.0.2.10"),
                   record("WWW.ROCCHO.COM.", "A", "192.0.2.11")]
        progress = {}
        value = read.read(real_root, stand_in(applications, records), COORDINATES, TOKEN, progress)
        assert value["status"] == "GREEN" and progress["stage"] == "complete", (value, progress)
        assert value["published"] == {"access_applications": ["a.roccho.com", "rent.roccho.com"],
                                      "tunnel_names": ["a.roccho.com", "rent.roccho.com"],
                                      "outside_the_zone": []}, value["published"]
        assert value["zone"] == "roccho.com", value["zone"]
        wildcard = read.read(real_root, stand_in(applications, [*records, tunnel("*.roccho.com")]), COORDINATES, TOKEN,
                             {})
        assert wildcard["status"] == "RED", wildcard
        assert wildcard["difference"] == {"published_not_declared": ["*.roccho.com"], "declared_not_published": [], "fleet_partial": []}, \
            wildcard["difference"]
        # An application on another domain (a Worker's dev hostname) is named and not compared: no root of this zone can
        # declare it, so a difference carrying it could never clear — and leaving it unnamed would hide an entrance.
        outside = read.read(real_root, stand_in([*applications, app("pi.roccho.workers.dev")], records), COORDINATES,
                            TOKEN, {})
        assert outside["status"] == "GREEN", outside
        assert outside["published"]["outside_the_zone"] == ["pi.roccho.workers.dev"], outside["published"]
        assert "pi.roccho.workers.dev" not in [row["name"] for row in outside["entrances"]], outside["entrances"]
        # The apex is a name in the zone, so a tunnel's CNAME at it is a difference like any other in-zone entrance.
        apex = read.read(real_root, stand_in(applications, [*records, tunnel("ROCCHO.COM.")]), COORDINATES, TOKEN, {})
        assert apex["difference"] == {"published_not_declared": ["roccho.com"], "declared_not_published": [], "fleet_partial": []}, apex
        # A record of another zone means the derived zone is not the zone that was read: fail closed, do not compare.
        other_zone_progress: dict[str, str] = {}
        refused(lambda: read.read(real_root, stand_in(applications, [tunnel("b.example.com")]),
                                  COORDINATES, TOKEN, other_zone_progress),
                "a record of the zone is not a name in the declared zone")
        assert other_zone_progress["stage"] == "dns_zone", other_zone_progress
        # A declaration whose names share a *deeper* suffix than the zone (`x.a.roccho.com`, `rent.a.roccho.com`) takes
        # `a.roccho.com` as the zone. A record of the zone outside that suffix refuses the read, so an application on
        # `b.roccho.com` is not classified as outside by a comparison in the wrong zone.
        deeper = temporary_root({read.VERSA_ROOT.as_posix(): declaration(["x.a.roccho.com"]),
                                 read.RENT_ROOT.as_posix(): RENT_SOURCE.replace("rent.roccho.com", "rent.a.roccho.com")})
        try:
            deeper_progress: dict[str, str] = {}
            refused(lambda: read.read(deeper, stand_in([app("b.roccho.com")],
                                                       [tunnel("x.a.roccho.com"), tunnel("rent.a.roccho.com"),
                                                        record("roccho.com", "MX", "10 mail.roccho.com")]),
                                      COORDINATES, TOKEN, deeper_progress),
                    "a record of the zone is not a name in the declared zone")
            assert deeper_progress["stage"] == "dns_zone", deeper_progress
            # The limit the guard cannot cover, held by a test so it is a known property rather than a surprise: when
            # every record of the zone lies inside the deeper suffix, the read compares there, and the application on
            # `b.roccho.com` is named in outside_the_zone and not compared — and the receipt says it cannot tell.
            limit = read.read(deeper, stand_in([app("b.roccho.com")],
                                               [tunnel("x.a.roccho.com"), tunnel("rent.a.roccho.com")]),
                              COORDINATES, TOKEN, {})
            assert limit["difference"] == {"published_not_declared": [], "declared_not_published": [], "fleet_partial": []}, limit
            assert limit["published"]["outside_the_zone"] == ["b.roccho.com"], limit["published"]
            assert any("outside_the_zone" in line for line in limit["not_read"]), limit["not_read"]
        finally:
            shutil.rmtree(deeper.parent)
    finally:
        shutil.rmtree(real_root.parent)

    # The zone: the suffix the declaration's names share, so a name has one place in source and the zone is not kept a
    # second time in a Variable. A declaration in two zones, or of one name only, is refused instead of guessed.
    assert read.zone_of(["a.roccho.com", "rent.roccho.com"]) == "roccho.com"
    assert read.zone_of(["roccho.com", "a.roccho.com", "b.c.roccho.com"]) == "roccho.com"
    refused(lambda: read.zone_of(["a.example.com", "b.other.example"]), "not names in one zone")
    # One declared name gives itself as the suffix: right for an apex, and for a name that is not one the record check
    # refuses the read (`dns_zone`) rather than comparing two zones.
    assert read.zone_of(["roccho.com"]) == "roccho.com"
    assert read.zone_of(["versa-ssh.roccho.com"]) == "versa-ssh.roccho.com"
    assert read.in_zone("roccho.com", "roccho.com") and read.in_zone("a.roccho.com", "roccho.com")
    assert not read.in_zone("pi.roccho.workers.dev", "roccho.com")
    assert not read.in_zone("evil-roccho.com", "roccho.com")

    # The receipt: both directions, and each entrance as the world has it.
    value = read.receipt(["a.roccho.com", "b.roccho.com"], ["a.roccho.com", "c.roccho.com"], ["c.roccho.com"])
    assert value["status"] == "RED"
    assert value["difference"] == {"published_not_declared": ["c.roccho.com"], "declared_not_published": ["b.roccho.com"], "fleet_partial": []}
    assert value["entrances"] == [
        {"name": "a.roccho.com", "access_application": True, "dns": "none"},
        {"name": "b.roccho.com", "access_application": False, "dns": "none"},
        {"name": "c.roccho.com", "access_application": True, "dns": "tunnel"},
    ]
    equal = read.receipt(["a.roccho.com"], ["a.roccho.com"], ["a.roccho.com"])
    assert equal["status"] == "GREEN" and equal["difference"] == {"published_not_declared": [], "declared_not_published": [], "fleet_partial": []}
    assert equal["effect"] == "NONE" and equal["world_equivalence"] == "NOT_PROVEN"
    # The two things this read cannot see are named there, with why: a receipt that dropped the first would let a name
    # the rent root binds at apply read as undeclared without saying so, and one that dropped the second would let a name
    # it could not place look like a name it had compared.
    assert len(equal["not_read"]) == 2, equal["not_read"]
    assert "ingress" in equal["not_read"][0] and "one place" in equal["not_read"][0], equal["not_read"]
    assert "outside_the_zone" in equal["not_read"][1], equal["not_read"]

    # A refusal names its route and a closed reason as the stage, and never a status, a body or an identifier.
    def status(code: int):
        return lambda method, path, token, body: (code, {"success": False})

    for code, reason in ((403, "http_auth"), (429, "http_rate"), (302, "http_other"), (404, "http_not_found")):
        progress: dict[str, str] = {}
        refused(lambda: read.inventory("dns", "/zones/{zone}/dns_records", COORDINATES, TOKEN, status(code), progress),
                f"read of dns is not 200")
        assert progress["stage"] == f"dns_{reason}", progress
    broken = {"page_shape": lambda m, p, t, b: (200, {"success": True, "result": [{}], "result_info": {"page": 1}}),
              "response": lambda m, p, t, b: (200, {"success": False}),
              "page": lambda m, p, t, b: (200, {"success": True, "result": [],
                                                "result_info": {"page": 2, "count": 0, "total_count": 0}})}
    for stage, api in broken.items():
        progress = {}
        refused(lambda: read.inventory("access_apps", "/accounts/{account}/access/apps", COORDINATES, TOKEN, api,
                                       progress), "ingress read")
        assert progress["stage"].startswith("access_apps_"), progress
    # The token is the read's one credential, checked once before either route, with its own scope and reason.
    token_progress: dict[str, str] = {}
    refused(lambda: read.read(ROOT, stand_in([], []), COORDINATES, "", token_progress), "token shape")
    assert token_progress["stage"] == "token_shape", token_progress
    # A page that is not the whole inventory is refused, and pages are followed while the count says more.
    two_pages = [tunnel(f"n{i:03d}.roccho.com") for i in range(read.PAGE_SIZE + 5)]
    calls: list[str] = []
    assert read.inventory("dns", "/zones/{zone}/dns_records", COORDINATES, TOKEN,
                          stand_in([], two_pages, calls), {}) == two_pages
    assert len(calls) == 2 and "page=2" in calls[1]

    # Every refusal's stage is `<scope>_<reason>` from the two closed sets, and carries nothing about the world: the run's
    # line and the receipt carry that pair alone. Before this, `inventory` was one word over ten checks (round 3's
    # readback: `VERSA_ZONE_READ_TOKEN=RED: envs at inventory`).
    world_names = ("_dmarc.roccho.com", "x._domainkey.roccho.com", "*.roccho.com", "a.roccho.com", "WWW.ROCCHO.COM.")
    staged = [
        (lambda progress: read.domains([{"type": "self_hosted", "domain": ""}], progress), "access_apps", "row"),
        (lambda progress: read.domains(["a.roccho.com"], progress), "access_apps", "row"),
        (lambda progress: read.tunnels([{"name": "a.roccho.com", "type": "CNAME"}], progress), "dns", "row"),
        (lambda progress: read.tunnels([{"name": None, "type": "CNAME", "content": "a.cfargotunnel.com"}], progress),
         "dns", "row"),
        (lambda progress: read.ingress_names('resource "x" "y" {}', progress), "declaration", "locals"),
        (lambda progress: read.declared(Path("/nonexistent"), progress), "declaration", "missing"),
    ]
    for action, scope, reason in staged:
        progress = {}
        refused(lambda: action(progress), "")
        assert progress["stage"] == f"{scope}_{reason}", (scope, reason, progress)
        # A scope's own name may hold an underscore (`access_apps`), so the scope is the prefix, not the first word.
        assert progress["stage"][len(scope) + 1:] in read.REASONS and progress["stage"][:len(scope) + 1] == f"{scope}_", \
            progress
        assert not any(name in progress["stage"] for name in world_names), progress
    # A page-count refusal is the route's, and the receipt's own reason is one of those stages (never a name).
    progress = {}
    refused(lambda: read.inventory("dns", "/zones/{zone}/dns_records", COORDINATES, TOKEN,
                                   lambda m, p, t, b: (200, {"success": True, "result": [], "result_info": {
                                       "page": 1, "count": 0, "total_count": read.PAGE_SIZE * read.MAX_PAGES + 1}}),
                                   progress), "bound")
    assert progress["stage"] == "dns_bound", progress

    # The read end to end: equal, and each direction of a drift.
    root = temporary_root({read.VERSA_ROOT.as_posix(): declaration(["a.roccho.com", "b.roccho.com"]),
                           read.RENT_ROOT.as_posix(): RENT_SOURCE})
    try:
        progress = {}
        fixture = ["a.roccho.com", "b.roccho.com", "rent.roccho.com"]  # both roots' declarations
        value = read.read(root, stand_in([app(name) for name in fixture],
                                         [*[tunnel(name) for name in fixture]]), COORDINATES, TOKEN,
                          progress)
        assert value["status"] == "GREEN" and progress["stage"] == "complete", value
        assert value["declared"]["sources"] == [read.VERSA_ROOT.as_posix(), read.RENT_ROOT.as_posix()], value["declared"]
        published = read.read(root, stand_in([app("a.roccho.com"), app("g6i3.roccho.com")],
                                             [tunnel("a.roccho.com"), record("www.roccho.com", "A", "192.0.2.1")]),
                              COORDINATES, TOKEN, {})
        assert published["difference"] == {"published_not_declared": ["g6i3.roccho.com"],
                                          "declared_not_published": ["b.roccho.com", "rent.roccho.com"], "fleet_partial": []}, published
        # An entrance is what the world has: an Access application without a tunnel record is still an entrance.
        applications_only = read.read(root, stand_in([app("a.roccho.com"), app("b.roccho.com"), app("d.roccho.com")],
                                                     []), COORDINATES, TOKEN, {})
        assert [row["name"] for row in applications_only["entrances"]] == [
            "a.roccho.com", "b.roccho.com", "d.roccho.com", "rent.roccho.com"], applications_only
    finally:
        shutil.rmtree(root.parent)

    # (the ingress design's stage 0, round 20) The read runs after the apply and daily, and both are the gate. What the
    # four runs below show, with the four numbers the design's stage 0 asks to see:
    #  (1) today's world (6 declared, 7 published): the read after an apply is RED, and the one line it names is the name
    #      no root declares;
    #  (2) the apply that drops local.rent.oci (5 declared, 7 published): the read after it still names that name (the
    #      one that apply removes) and the root-less one;
    #  (3) a refusal (the token's scope, an unreadable world): RED too — and the apply already happened, because the read
    #      is the apply job's last step and nothing waits on it (the workflow's own shape, asserted below);
    #  (4) a rent root that takes its entrance from a variable is refused by the read itself (asserted above), and the
    #      repository check refuses any of the old bindings left anywhere (checks/repository.py:
    #      check_ingress_declaration, and its mutations in checks/test_repository.py).
    today_declared = sorted(names)
    stage_source = (ROOT / read.VERSA_ROOT).read_text(encoding="utf-8").replace(
        '    oci     = "rent-oci.roccho.com"\n', "", 1)
    assert 'rent-oci.roccho.com' not in stage_source
    stage_declared = [name for name in today_declared if name != "rent-oci.roccho.com"]
    world = sorted(set(today_declared) | {"g6i3.roccho.com"})
    # The design's numbers count the two roots' names. The fleet's rows join the declaration beside them, so every
    # number moves by the fleet's names and by nothing else: a terminal added to the fleet changes no line here.
    of_roots = sorted({name for relative in (read.VERSA_ROOT, read.RENT_ROOT)
                       for name in read.ingress_names((ROOT / relative).read_text(encoding="utf-8"))})
    of_fleet = len(today_declared) - len(of_roots)
    assert set(of_roots) <= set(today_declared) and of_fleet >= 0, (of_roots, today_declared)
    assert (len(of_roots) == 6 and len(stage_declared) == 5 + of_fleet
            and len(world) == 7 + of_fleet), (today_declared, stage_declared, world)
    slots = jev.VERSA_INGRESS_COORDINATES + (jev.VERSA_INGRESS_TOKEN,)
    previous = {name: os.environ.get(name) for name in slots}
    os.environ.update(dict(zip(slots, (ACCOUNT, ZONE, TOKEN))))
    original_api = jev.default_api
    # The world of those three runs: the seven names, as applications and as tunnel records.
    jev.default_api = stand_in([app(name) for name in world],
                               [*[tunnel(name) for name in world]])
    try:
        for label, source, declared_now, expected in (
                ("today", None, today_declared, ["g6i3.roccho.com"]),
                ("stage", stage_source, stage_declared, ["g6i3.roccho.com", "rent-oci.roccho.com"])):
            cli = Path(tempfile.mkdtemp(prefix="envs-ingress-cli-")) / "repo"
            shutil.copytree(ROOT, cli, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
            if source is not None:
                (cli / read.VERSA_ROOT).write_text(source, encoding="utf-8")
            out = cli / "receipt.json"
            code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(out)])
            value = json.loads(out.read_text(encoding="utf-8"))
            assert code == 1 and value["status"] == "RED", (label, code, value["status"])
            assert value["declared"]["names"] == declared_now, (label, value["declared"]["names"])
            assert value["difference"] == {"published_not_declared": expected, "declared_not_published": [], "fleet_partial": []}, \
                (label, value["difference"])
            print(f"VERSA_INGRESS_{label.upper()}=RED exit {code}, published_not_declared "
                  f"{', '.join(expected)} ({len(declared_now)} declared, {len(world)} published)")
            shutil.rmtree(cli.parent)
        # (3) the refusal: the scope does not reach the two GETs, so the read is RED. The apply it follows has already
        # run: the workflow's apply job reads last and nothing waits on the read (asserted from the workflow file).
        jev.default_api = lambda method, path, token, body: (403, {"success": False})
        cli = Path(tempfile.mkdtemp(prefix="envs-ingress-cli-")) / "repo"
        shutil.copytree(ROOT, cli, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
        # (3b) The design's stage 0, round 23: a receipt is written in every case. When the read cannot be made — its
        # inputs are absent or not of their shape — the receipt says REFUSED and names them, and it is written, so the
        # run's artifact exists. Its values, the token's and the zone's are not in it.
        receipt = cli / "refused.json"
        # Without the stand-in token the read needs the apply's envelope and the key that opens it. The checkout may carry
        # the envelope (after its handoff) and the key is never in a tree, so the copy models the state before the
        # handoff here: this group is about what a read with nothing to open names.
        (cli / jev.ZONE_READ_CIPHERTEXT).unlink(missing_ok=True)
        os.environ.pop(jev.VERSA_INGRESS_TOKEN, None)
        os.environ.setdefault(jev.ZONE_READ_KEY, "AGE-SECRET-KEY-1TEST")
        for absent in (("CLOUDFLARE_ZONE_ID",), ("SOPS_AGE_KEY",)):
            kept = {name: os.environ.pop(name) for name in absent}
            try:
                code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(receipt)])
            finally:
                os.environ.update(kept)
            assert code == 1, (absent, code)
            value = json.loads(receipt.read_text(encoding="utf-8"))
            expected = sorted(set(absent) | {"ciphertexts/dev-zone-read.sops.yaml"})
            assert value["status"] == "REFUSED" and value["missing"] == expected, (absent, value)
            assert value["reason"] == "inputs" and value["effect"] == "NONE", value
            dumped = json.dumps(value)
            for secret in (TOKEN, ACCOUNT, ZONE):
                assert secret not in dumped, (absent, secret)
            print("VERSA_INGRESS_REFUSED=no-token+" + "+".join(absent) + f" exit {code}, missing "
                  + ", ".join(expected) + ", receipt written")
        # With the envelope present and no key, the envelope is not what it lacks: the key is. And with the key present
        # but not the one that opens it, the decryption fails and the receipt says the token's stage — never a value.
        os.environ[jev.VERSA_INGRESS_TOKEN] = ""
        (cli / jev.ZONE_READ_CIPHERTEXT).write_bytes((ROOT / jev.ZONE_READ_CIPHERTEXT).read_bytes()
                                                    if (ROOT / jev.ZONE_READ_CIPHERTEXT).is_file() else b"")
        os.environ.pop("SOPS_AGE_KEY", None)
        code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(receipt)])
        value = json.loads(receipt.read_text(encoding="utf-8"))
        assert code == 1 and value["status"] == "REFUSED" and value["missing"] == ["SOPS_AGE_KEY"], value
        assert value["reason"] == "inputs", value
        print(f"VERSA_INGRESS_REFUSED=envelope-no-key exit {code}, missing SOPS_AGE_KEY, receipt written")
        os.environ[jev.ZONE_READ_KEY] = "AGE-SECRET-KEY-1NEVER-THE-ONE"
        code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(receipt)])
        value = json.loads(receipt.read_text(encoding="utf-8"))
        assert code == 1 and value["status"] == "REFUSED" and value["missing"] == [], value
        assert value["reason"] == "token", value
        assert not any(secret in json.dumps(value) for secret in (TOKEN, ACCOUNT, ZONE)), value
        print(f"VERSA_INGRESS_REFUSED=wrong-key exit {code}, reason {value['reason']}, receipt written")
        os.environ[jev.VERSA_INGRESS_TOKEN] = TOKEN

        # and a tree that has the envelope, the key and the coordinates but no sops to open it with: the refusal names
        # the stage, and the receipt is still written.
        os.environ[jev.VERSA_INGRESS_TOKEN] = TOKEN
        # and a refusal from the zone (403) writes one too, with its closed reason and no missing names.
        jev.default_api = lambda method, path, token, body: (403, {"success": False})
        code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(receipt)])
        value = json.loads(receipt.read_text(encoding="utf-8"))
        assert code == 1 and value["status"] == "REFUSED" and value["missing"] == [], value
        assert value["reason"] == "access_apps_http_auth", value
        print(f"VERSA_INGRESS_REFUSED=403 exit {code}, reason {value['reason']}, receipt written")
        # and a refusal that is not an HTTP status: a record without its content. The receipt's reason is the route and
        # the row reason (never `inventory` for everything), and the record's name is not in it.
        def bad_row(method: str, path: str, token: str, body) -> tuple[int, dict]:
            rows = ([{"type": "self_hosted", "domain": "a.roccho.com"}] if "access/apps" in path
                    else [{"name": "a.roccho.com", "type": "CNAME"}])
            return 200, {"success": True, "result": rows, "result_info": {"page": 1, "count": 1, "total_count": 1}}

        jev.default_api = bad_row
        code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(receipt)])
        value = json.loads(receipt.read_text(encoding="utf-8"))
        assert code == 1 and value["status"] == "REFUSED" and value["reason"] == "dns_row", value
        assert "a.roccho.com" not in json.dumps(value), value
        print(f"VERSA_INGRESS_REFUSED=row exit {code}, reason {value['reason']}, receipt written")
        shutil.rmtree(cli.parent)
        workflow = (ROOT / ".github/workflows/project-dev-versa-tunnel.yml").read_text(encoding="utf-8")
        jobs = workflow[workflow.index("\njobs:\n"):]
        project = jobs[jobs.index("\n  project:\n"):jobs.index("\n  drift:\n")]
        post = project.index("- name: Read the zone's entrances against the declaration after the apply\n")
        assert "    needs:" not in project, "the apply job waits on something"
        assert post > project.index("Push the ciphertext handoff branch\n") > project.index("versa-root'\n"), \
            "the read is not the apply job's last step"
        assert post > max(i for i in (project.index("Apply the versa root"), project.index("Verify candidate tree")))
    finally:
        jev.default_api = original_api
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    # The entry over the real tree: the same declaration, from the same environment slots, and nothing secret in it.
    slots = jev.VERSA_INGRESS_COORDINATES + (jev.VERSA_INGRESS_TOKEN,)
    previous = {name: os.environ.get(name) for name in slots}
    os.environ.update(dict(zip(slots, (ACCOUNT, ZONE, TOKEN))))
    try:
        progress = {}
        value = jev.versa_ingress_drift(ROOT, api=stand_in([app(name) for name in names],
                                                          [*[tunnel(name) for name in names]]),
                                        progress=progress)
        assert value["status"] == "GREEN" and value["declared"]["names"] == names and progress["stage"] == "complete"
        dumped = json.dumps(value)
        for secret in (TOKEN, ACCOUNT, ZONE):
            assert secret not in dumped
        # A slot the plane does not declare, a token of the wrong shape and a live value in the tree all stop it.
        os.environ["VERSA_STATE_PASSPHRASE"] = secrets.token_hex(32)
        jev.versa_ingress_drift(ROOT, api=stand_in([], []))  # an undeclared slot is not this read's
        os.environ[jev.VERSA_INGRESS_TOKEN] = "bad token"
        refused(lambda: jev.versa_ingress_drift(ROOT, api=stand_in([], [])), "token shape is invalid")
        os.environ[jev.VERSA_INGRESS_TOKEN] = TOKEN
        os.environ["CLOUDFLARE_ZONE_ID"] = "short"
        refused(lambda: jev.versa_ingress_drift(ROOT, api=stand_in([], [])), "missing its inputs")
        assert jev.versa_ingress_missing(ROOT) == ["CLOUDFLARE_ZONE_ID"]
        os.environ["CLOUDFLARE_ZONE_ID"] = ZONE
        # Without a stand-in token, the read needs the apply's envelope and the key that opens it. Whether the checkout
        # carries the envelope depends on the branch (it arrives with its handoff), so the envelope's own name is
        # expected exactly when the file is absent.
        os.environ.pop(jev.VERSA_INGRESS_TOKEN)
        os.environ.pop(jev.ZONE_READ_KEY, None)
        missing = jev.versa_ingress_missing(ROOT)
        assert (jev.ZONE_READ_CIPHERTEXT.as_posix() in missing) == (not (ROOT / jev.ZONE_READ_CIPHERTEXT).is_file()), \
            (missing, (ROOT / jev.ZONE_READ_CIPHERTEXT).is_file())
        assert [name for name in missing if name != jev.ZONE_READ_CIPHERTEXT.as_posix()] == ["SOPS_AGE_KEY"], missing
        os.environ[jev.ZONE_READ_KEY] = "AGE-SECRET-KEY-1TEST"
        # With the key set the read goes on to the token: without the envelope it still lacks an input, and with it the
        # envelope has to be opened through the repository's toolchain, which this test's environment does not have. Both
        # are refusals of a step, and neither is a difference.
        refused(lambda: jev.versa_ingress_drift(ROOT, api=stand_in([], [])),
                "effect toolchain is missing" if (ROOT / jev.ZONE_READ_CIPHERTEXT).is_file() else "missing its inputs")
        os.environ[jev.VERSA_INGRESS_TOKEN] = TOKEN
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        os.environ.pop("VERSA_STATE_PASSPHRASE", None)

    edge_checks(names)
    print("VERSA_INGRESS_READ=PASS")


def edge_checks(names: list[str]) -> None:
    """(the gate's [edge_drift] ③) versa-base's edge against the versa root: declared, read, and every way it differs."""
    # The declaration is the real root's: versa-base, its named tunnel, its one ingress rule with Access required and the
    # application's audience, and an email-only policy. Each part is read from where the root writes it.
    source = (ROOT / read.VERSA_ROOT).read_text(encoding="utf-8")
    assert EDGE["name"] == "versa-base.roccho.com" and EDGE["tunnel"] == "versa", EDGE
    assert EDGE["required"] is True and EDGE["team"] and EDGE["service"], EDGE
    # A root that does not write one of them, or writes it twice, is refused and not guessed.
    aud_line = "aud_tag   = [cloudflare_zero_trust_access_application.http.aud]"
    assert aud_line in source
    for label, broken in (
            ("no audience", source.replace(aud_line, "aud_tag   = []")),
            ("no access", source.replace("required  = true", "")),
            ("two rules", source.replace("      { service = \"http_status:404\" },",
                                         "      { hostname = local.http, service = \"http://x\" },\n"
                                         "      { service = \"http_status:404\" },")),
            ("policy exclude", source.replace('  decision   = "allow"\n', '  decision   = "allow"\n  exclude    = []\n')),
            ("policy everyone", source.replace("include    = [for e in var.access_emails : { email = { email = e } }]",
                                               "include    = [{ everyone = {} }]")),
            ("dots everyone", source.replace("include    = [{ service_token = { token_id = var.dots_token_id } }]",
                                             "include    = [{ everyone = {} }]")),
            ("dots allow", source.replace('  decision   = "non_identity"\n  include    = [{ service_token = { token_id = var.dots',
                                          '  decision   = "allow"\n  include    = [{ service_token = { token_id = var.dots')),
            ("no dots policy", source.replace("cloudflare_zero_trust_access_policy.dots.id, precedence = 2",
                                              "cloudflare_zero_trust_access_policy.http.id, precedence = 2")),
            ("muse everyone", source.replace('  name       = "versa-base-muse"\n  decision   = "non_identity"\n'
                                             "  include    = [{ service_token = { token_id = var.tmp_muse_token_id } }]",
                                             '  name       = "versa-base-muse"\n  decision   = "non_identity"\n'
                                             "  include    = [{ everyone = {} }]")),
            ("muse's other token", source.replace("token_id = var.tmp_muse_token_id", "token_id = var.muse_token_id")),
            ("no muse policy", source.replace("cloudflare_zero_trust_access_policy.muse.id, precedence = 3",
                                              "cloudflare_zero_trust_access_policy.dots.id, precedence = 3")),
            ("application", source.replace("  domain     = local.http\n", "  domain     = \"x.roccho.com\"\n")),
            ("two tunnels", source + '\nresource "cloudflare_zero_trust_tunnel_cloudflared" "versa" {\n}\n'),
            # another name that leads to versa-base's origin would reach it without versa-base's Access
            ("shared origin", source.replace("      { service = \"http_status:404\" },",
                                             "      { hostname = local.ssh, service = \"" + EDGE["service"] + "\" },\n"
                                             "      { service = \"http_status:404\" },"))):
        assert broken != source, label
        progress: dict[str, str] = {}
        refused(lambda: read.edge_declared(broken, progress), "the versa root does not declare")
        assert progress["stage"] == "declaration_derivation", (label, progress)

    applications = [app(name) for name in names]
    world = lambda **edge: stand_in(applications, [], None, edge or None)

    def edge_of(api) -> dict:
        progress: dict[str, str] = {}
        value = read.edge_read(ROOT, api, COORDINATES, TOKEN, progress)
        assert progress["stage"] == "complete", progress
        return value

    # The world as declared is GREEN, with the three routes taken once each beside the applications.
    calls: list[str] = []
    value = edge_of(stand_in(applications, [], calls))
    assert value == {"name": "versa-base.roccho.com", "status": "GREEN", "difference": [],
                     "not_read": value["not_read"]}, value
    assert "emails" in value["not_read"][0], value["not_read"]
    assert sum("/cfd_tunnel?" in path for path in calls) == 1 and sum(p.endswith("/configurations") for p in calls) == 1
    assert sum("/policies?" in path for path in calls) == 1, calls
    # No identifier, audience, token or coordinate leaves the read.
    dumped = json.dumps(value)
    for secret in (TOKEN, ACCOUNT, ZONE, TUNNEL_ID, audience(EDGE["name"]),
                   *[row["id"] for row in applications]):
        assert secret not in dumped, secret

    def rule_with(**change):
        def apply(rules: list[dict]) -> list[dict]:
            out = []
            for rule in rules:
                if rule["hostname"] == EDGE["name"]:
                    rule = json.loads(json.dumps(rule))
                    access = rule["originRequest"]["access"]
                    for key, val in change.items():
                        if key == "service":
                            rule["service"] = val
                        elif val is None:
                            access.pop(key, None)
                        else:
                            access[key] = val
                out.append(rule)
            return out
        return apply

    other = "unix:/run/other.sock" if EDGE["service"] != "unix:/run/other.sock" else "http://127.0.0.1:1"
    allow = {"decision": "allow", "include": [{"email": {"email": "a@example.com"}}]}
    dots = {"decision": "non_identity", "include": [{"service_token": {"token_id": "0" * 32}}]}
    muse = {"decision": "non_identity", "include": [{"service_token": {"token_id": "1" * 32}}]}
    # The three policies in any order are the declaration.
    assert edge_of(world(policies=[muse, dots, allow]))["status"] == "GREEN"
    for expected, api in (
            (["service"], world(ingress=rule_with(service=other))),
            (["access_required"], world(ingress=rule_with(required=False))),
            (["access_required"], world(ingress=rule_with(required=None))),
            (["team_name"], world(ingress=rule_with(teamName="another"))),
            (["aud_tag"], world(ingress=rule_with(audTag=[audience("another")]))),
            (["aud_tag"], world(ingress=rule_with(audTag=[]))),
            (["ingress_not_one"], world(ingress=lambda rules: [r for r in rules if r["hostname"] != EDGE["name"]])),
            (["ingress_not_one", "service_shared"], world(ingress=lambda rules: rules + [edge_rule(EDGE["name"])])),
            # another hostname leading to the same origin, without Access: the gate's trust is gone, whatever its name
            (["service_shared"], world(ingress=lambda rules: rules + [{"hostname": "other.roccho.com",
                                                                       "service": EDGE["service"]}])),
            (["service_shared"], world(ingress=lambda rules: rules + [{"service": EDGE["service"]}])),
            (["tunnel_not_one"], world(tunnels=[])),
            (["tunnel_not_one"], world(tunnels=[{"id": TUNNEL_ID, "name": EDGE["tunnel"]},
                                                {"id": secrets.token_hex(16), "name": EDGE["tunnel"]}])),
            (["policy_count"], world(policies=[])),
            (["policy_count"], world(policies=[allow])),
            (["policy_count"], world(policies=[allow, dots])),
            (["policy_count"], world(policies=[allow, dots, muse, muse])),
            (["policy_include"], world(policies=[allow, dots, dots])),
            (["policy_decision"], world(policies=[allow, allow, dots])),
            (["policy_decision"], world(policies=[{**allow, "decision": "bypass"}, dots, muse])),
            (["policy_decision"], world(policies=[allow, {**dots, "decision": "bypass"}, muse])),
            (["policy_include"], world(policies=[{**allow, "include": [{"everyone": {}}]}, dots, muse])),
            (["policy_include"], world(policies=[{**allow, "include": []}, dots, muse])),
            (["policy_include"], world(policies=[allow, {**dots, "include": [{"everyone": {}}]}, muse])),
            (["policy_include"], world(policies=[allow, {**dots, "include": dots["include"] * 2}, muse])),
            (["policy_include"], world(policies=[allow, {**dots, "include": []}, muse])),
            (["policy_rules"], world(policies=[{**allow, "require": [{"email": {"email": "b@example.com"}}]}, dots, muse])),
            (["policy_rules"], world(policies=[allow, {**dots, "exclude": [{"ip": {"ip": "192.0.2.0/24"}}]}, muse]))):
        value = edge_of(api)
        assert value["status"] == "RED" and value["difference"] == expected, (expected, value)
        assert set(value["difference"]) <= set(read.EDGE_DIFFERENCES), value
    # A tunnel the name filter returns but that is deleted is not the tunnel; with none live, no configuration is read.
    calls = []
    value = edge_of(stand_in(applications, [], calls, {"tunnels": [{"id": TUNNEL_ID, "name": EDGE["tunnel"],
                                                                     "deleted_at": "2026-12-01T00:00:00Z"}]}))
    assert value["difference"] == ["tunnel_not_one"] and not any(p.endswith("/configurations") for p in calls), value
    # Without versa-base's application there is no audience to hold the rule to and no policy to read: only that.
    calls = []
    without = [row for row in applications if row["domain"] != EDGE["name"]]
    value = edge_of(stand_in(without, [], calls, {"ingress": lambda rules: rules + [edge_rule(EDGE["name"])]}))
    assert value["difference"] == ["application_not_one"] and not any("/policies?" in p for p in calls), value
    value = edge_of(stand_in(applications + [app(EDGE["name"])], []))
    assert "application_not_one" in value["difference"], value

    # A refusal names its route and a closed reason, never a value; an identifier that is not one never reaches a path.
    def failing(marker: str, code: int):
        inner = world()
        return lambda method, path, token, body: (code, {"success": False}) if marker in path else inner(
            method, path, token, body)

    for marker, stage in (("/cfd_tunnel?", "tunnel_http_auth"), ("/configurations", "tunnel_config_http_auth"),
                          ("/policies?", "access_policies_http_auth")):
        progress: dict[str, str] = {}
        refused(lambda: read.edge_read(ROOT, failing(marker, 403), COORDINATES, TOKEN, progress), "")
        assert progress["stage"] == stage, (marker, progress)
    progress = {}
    refused(lambda: read.edge_read(ROOT, world(tunnels=[{"id": "../x", "name": EDGE["tunnel"]}]), COORDINATES, TOKEN,
                                   progress), "not an identifier")
    assert progress["stage"] == "tunnel_row", progress
    progress = {}
    shapeless = world()
    refused(lambda: read.edge_read(ROOT, lambda m, p, t, b: (200, {"success": True, "result": {}})
                                   if p.endswith("/configurations") else shapeless(m, p, t, b),
                                   COORDINATES, TOKEN, progress), "no ingress list")
    assert progress["stage"] == "tunnel_config_shape", progress
    progress = {}
    no_audience = [{**row, "aud": ""} if row["domain"] == EDGE["name"] else row for row in applications]
    refused(lambda: read.edge_read(ROOT, stand_in(no_audience, []), COORDINATES, TOKEN, progress), "no audience")
    assert progress["stage"] == "access_apps_row", progress

    # The entry: the edge is its own word in the receipt, and a difference there makes the whole receipt RED (and the
    # gate's run exit 1) even when every name is as declared.
    slots = jev.VERSA_INGRESS_COORDINATES + (jev.VERSA_INGRESS_TOKEN,)
    previous = {name: os.environ.get(name) for name in slots}
    os.environ.update(dict(zip(slots, (ACCOUNT, ZONE, TOKEN))))
    original_api = jev.default_api
    records = [tunnel(name) for name in names]
    try:
        value = jev.versa_ingress_drift(ROOT, api=stand_in(applications, records))
        assert value["status"] == "GREEN" and value["edge"]["status"] == "GREEN", value
        value = jev.versa_ingress_drift(ROOT, api=stand_in(applications, records, None,
                                                             {"ingress": rule_with(required=False)}))
        assert value["status"] == "RED" and value["difference"] == {
            "published_not_declared": [], "declared_not_published": [], "fleet_partial": []}, value
        assert value["edge"]["difference"] == ["access_required"], value["edge"]
        jev.default_api = stand_in(applications, records, None, {"ingress": rule_with(service=other)})
        cli = Path(tempfile.mkdtemp(prefix="envs-ingress-edge-")) / "repo"
        shutil.copytree(ROOT, cli, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
        out = cli / "receipt.json"
        code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(out)])
        receipt = json.loads(out.read_text(encoding="utf-8"))
        assert code == 1 and receipt["status"] == "RED" and receipt["edge"]["difference"] == ["service"], receipt
        print(f"VERSA_INGRESS_EDGE=RED exit {code}, edge difference service")
        jev.default_api = failing("/configurations", 403)
        code = jev.main(["--root", str(cli), "versa-ingress-drift", "--gate", "--output", str(out)])
        receipt = json.loads(out.read_text(encoding="utf-8"))
        assert code == 1 and receipt["status"] == "REFUSED" and receipt["reason"] == "tunnel_config_http_auth", receipt
        print(f"VERSA_INGRESS_EDGE=REFUSED exit {code}, reason {receipt['reason']}, receipt written")
        shutil.rmtree(cli.parent)
    finally:
        jev.default_api = original_api
        for name, val in previous.items():
            if val is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = val


if __name__ == "__main__":
    main()
