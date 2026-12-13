#!/usr/bin/env python3
"""The ingress read's own facts: what it takes for a declaration, an entrance and a page, and what it refuses.

No network: the api is a stand-in that answers the two routes this read takes. Every value the real read would hold
(token, account, zone) is generated per run, so none is in tracked source, and the receipt is checked to carry none.
"""
from __future__ import annotations

import importlib.util
import json
import os
import secrets
import shutil
import tempfile
from copy import deepcopy
from pathlib import Path
from uuid import uuid4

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


# An api that answers the two routes this read takes from one fixture per route, page by page.
def stand_in(applications: list[dict], records: list[dict], calls: list[str] | None = None):
    def api(method: str, path: str, token: str, body) -> tuple[int, object]:
        assert method == "GET" and body is None and token == TOKEN
        if calls is not None:
            calls.append(path)
        if "/access/apps" in path:
            page = int(path.rsplit("page=", 1)[1])
            chunk = applications[(page - 1) * read.PAGE_SIZE:page * read.PAGE_SIZE]
            return 200, {"success": True, "result": chunk,
                         "result_info": {"page": page, "count": len(chunk), "total_count": len(applications)}}
        page = int(path.rsplit("page=", 1)[1])
        chunk = records[(page - 1) * read.PAGE_SIZE:page * read.PAGE_SIZE]
        return 200, {"success": True, "result": chunk,
                     "result_info": {"page": page, "count": len(chunk), "total_count": len(records)}}
    return api


def app(name: str) -> dict:
    return {"id": secrets.token_hex(8), "name": "rent-x", "domain": name, "type": "self_hosted"}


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


def test_daily_bindings() -> None:
    audit = jev.source_module('ingress_audit')
    apps, grants, routes = audit.expected(ROOT, read.fleet_module())
    assert sorted(apps) == read.declared(ROOT)[1]
    assert [host.split('.')[0] for host, (_, policy, _) in apps.items() if policy == 'versa-ssh'] == [
        'versa-ssh', 'ssh-relay', 'rent-oci', 'rent-sandbox']
    assert grants['versa-ssh'] == {'muse'} and grants['versa-base'] is None
    assert routes['versa'][2][2] == 'http://127.0.0.1:7824'
    marker = secrets.token_hex(18)
    tokens = {name: {'id': str(uuid4()), 'name': name, 'expires_at': '2099-01-01T00:00:00Z', 'client_id': marker}
              for names in grants.values() for name in names or ()}
    policies = {name: {'id': str(uuid4()), 'name': name, 'decision': 'non_identity' if members else 'allow',
                       'include': [{'service_token': {'token_id': tokens[m]['id']}} for m in members] if members
                       else [{'email': {'email': marker}}]} for name, members in grants.items()}
    tunnels = {name: {'id': str(uuid4()), 'name': name} for name in routes}
    world = {'apps': [], 'dns': [], 'policies': list(policies.values()), 'service_tokens': list(tokens.values()),
             'cfd_tunnel': list(tunnels.values()), 'configs': {}}
    for host, (name, policy, target) in apps.items():
        world['apps'].append({**app(host), 'name': name, 'aud': marker, 'policies': [{'id': policies[policy]['id']}]})
        world['dns'].append({**record(host, 'CNAME', tunnels[target]['id'] + read.TUNNEL_SUFFIX), 'proxied': True})
    for name, rules in routes.items():
        ingress = [{'hostname': host, 'path': path, 'service': origin} for host, path, origin in rules]
        if name == 'versa':
            ingress[2]['originRequest'] = {'access': {'required': True, 'teamName': 'roccho', 'audTag': [marker]}}
        world['configs'][tunnels[name]['id']] = ingress
    calls = []

    def probe(change=None, denied=None, enabled=True):
        data = deepcopy(world)
        if change:
            change(data)
        calls.clear()

        def api(method, path, token, body):
            assert method == 'GET' and body is None and token == TOKEN
            calls.append(path)
            parts = path.split('?')[0].split('/')
            kind = parts[-1]
            if kind == denied:
                return 403, {'error': marker}
            if kind == 'configurations':
                return 200, {'success': True, 'result': {'config': {'ingress': data['configs'][parts[-2]]}}}
            return suite(data['dns' if kind == 'dns_records' else kind])

        value = jev.versa_ingress_drift(ROOT, api=api, bindings=enabled)
        dumped = json.dumps(value)
        for secret in (marker, TOKEN, ACCOUNT, ZONE, *(t['id'] for t in (*tokens.values(), *policies.values(), *tunnels.values()))):
            assert secret not in dumped
        return value

    assert 'bindings' not in probe(enabled=False) and len(calls) == 2
    ok = probe()
    assert ok['status'] == 'GREEN' and ok['bindings']['credential_continuity'] == 'UNKNOWN', ok
    assert len(calls) == 5 + len(routes)
    for scope in ('policies', 'service_tokens', 'cfd_tunnel', 'configurations'):
        result = probe(denied=scope)
        assert result['status'] == 'UNKNOWN' and result['name_status'] == 'GREEN' and result['bindings']['unknown'], result
    def excess(data):
        data['policies'][0].pop('decision')
        data['policies'][0]['include'].append({'service_token': {'token_id': marker}})

    partial = probe(excess, 'service_tokens')
    assert partial['status'] == 'RED' and partial['bindings']['unknown'] and 'grant:versa-ssh' in partial['bindings']['differences']
    # The deadline expires immediately after policies. Their extra rule remains visible.
    timed = deepcopy(world)
    excess(timed)
    def only_policies(method, path, token, body):
        assert method == 'GET' and '/access/policies?' in path and body is None
        return suite(timed['policies'])

    limited = audit.check(read, ROOT, only_policies, COORDINATES, TOKEN,
                          {'access_apps': timed['apps'], 'dns': timed['dns']}, ok,
                          clock=iter([0, 1, 121, 122]).__next__)
    assert 'budget' in limited['unknown'] and 'grant:versa-ssh' in limited['differences']
    assert 'grant:versa-ssh:decision' in limited['unknown'] and limited['status'] == 'RED'
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        for name in audit.ROOTS:
            relative = Path('providers') / f'dev-{name}-cloudflare'
            shutil.copytree(ROOT / relative, tmp / relative)
        (tmp / relative / 'unexpected.tf').touch()
        assert audit.check(read, tmp, only_policies, COORDINATES, TOKEN, {}, ok)['unknown'] == ['declaration']
    for change in (lambda d: d['service_tokens'][0].pop('expires_at'),
                   lambda d: d['policies'][0]['include'][0]['service_token'].clear(),
                   lambda d: d['service_tokens'].append(d['service_tokens'][0]),
                   lambda d: d['apps'][0].pop('policies')):
        result = probe(change)
        assert result['status'] == 'UNKNOWN' and not result['bindings']['differences'], result
    for change in (lambda d: d['apps'][0]['policies'][0].update(id=marker),
                   lambda d: d['apps'][0].update(destinations=[{'type': 'public', 'uri': marker}]),
                   lambda d: d['policies'][0].update(decision='bypass'),
                   lambda d: d['service_tokens'][0].update(id=marker),
                   lambda d: d['service_tokens'][0].update(expires_at='2000-01-01T00:00:00Z'),
                   lambda d: d['dns'][0].update(content=marker + read.TUNNEL_SUFFIX),
                   lambda d: d['configs'][tunnels['versa']['id']].reverse(),
                   lambda d: d['configs'][tunnels['versa']['id']][0].update(path='/unexpected'),
                   lambda d: d['configs'][tunnels['versa']['id']][1].update(service=marker),
                   lambda d: d['configs'][tunnels['versa']['id']][2]['originRequest']['access'].update(required=False)):
        result = probe(change)
        assert result['status'] == 'RED' and result['name_status'] == 'GREEN' and result['bindings']['differences'], result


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
        test_daily_bindings()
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

    print("VERSA_INGRESS_READ=PASS")


if __name__ == "__main__":
    main()
