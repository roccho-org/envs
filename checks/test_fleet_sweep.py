#!/usr/bin/env python3
"""The sweep's own facts, against a stand-in of the zone that holds what it is told to remove.

No network. Every value the real sweep would hold (token, account, zone, identifiers) is generated per run.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location("envs_test_" + name, ROOT / "adapters" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sweep, jev = load("fleet_sweep"), load("jev_api")
read = sweep.read_module()
TOKEN = "cf-" + secrets.token_urlsafe(24)
COORDINATES = {"account": secrets.token_hex(16), "zone": secrets.token_hex(16)}
DECLARED = ["a.roccho.com", "rent.roccho.com"]
VERSA = ('locals {\n  ssh = "a.roccho.com"\n  http = "a.roccho.com"\n}\n\n'
         f'resource "cloudflare_dns_record" "versa" {{\n  {read.RECORD_DERIVATION}\n}}\n\n'
         f'resource "cloudflare_zero_trust_access_application" "rent" {{\n  {read.ACCESS_DERIVATION}\n}}\n')
RENT = ('locals {\n  name     = "windows-rent-ssh"\n  hostname = "rent.roccho.com"\n'
        '  origin   = "ssh://127.0.0.1:2222"\n}\n\n'
        'resource "cloudflare_zero_trust_tunnel_cloudflared_config" "rent" {\n'
        '  ingress = [{ hostname = local.hostname, service = local.origin }]\n}\n\n'
        'resource "cloudflare_dns_record" "rent" {\n  name = local.hostname\n}\n\n'
        'resource "cloudflare_zero_trust_access_application" "rent" {\n  domain = local.hostname\n}\n')


def app(name: str) -> dict:
    return {"id": secrets.token_hex(16), "name": "x", "domain": name, "type": "self_hosted"}


def record(name: str, kind: str = "CNAME", content: str | None = None) -> dict:
    return {"id": secrets.token_hex(16), "name": name, "type": kind,
            "content": secrets.token_hex(16) + ".cfargotunnel.com" if content is None else content}


class Zone:
    """A zone that answers the read's two routes and removes what a DELETE names."""

    def __init__(self, applications: list[dict], records: list[dict], fail_at: int | None = None) -> None:
        self.applications, self.records, self.calls, self.fail_at = list(applications), list(records), [], fail_at
        # A removal is answered "done" and "taken" in turn: both are a removal the API accepted.
        self.accepted, self.unsuccessful = 200, False

    def api(self, method: str, path: str, token: str, body) -> tuple[int, object]:
        assert token == TOKEN and body is None
        self.calls.append((method, path))
        rows = self.applications if "/access/apps" in path else self.records
        if method == "DELETE":
            if self.fail_at is not None and len(self.removed()) > self.fail_at:
                return 500, None
            self.accepted = 202 if self.accepted == 200 else 200
            if self.unsuccessful:
                return self.accepted, {"success": False, "result": None}
            identifier = path.rsplit("/", 1)[1]
            assert sum(row["id"] == identifier for row in rows) == 1, "a removal names what the route does not hold"
            rows[:] = [row for row in rows if row["id"] != identifier]
            return self.accepted, {"success": True, "result": {"id": identifier}}
        assert method == "GET"
        page = int(path.rsplit("page=", 1)[1])
        chunk = rows[(page - 1) * read.PAGE_SIZE:page * read.PAGE_SIZE]
        return 200, {"success": True, "result": chunk,
                     "result_info": {"page": page, "count": len(chunk), "total_count": len(rows)}}

    def removed(self) -> list[str]:
        return [path for method, path in self.calls if method == "DELETE"]


def world(extra_applications: list[dict] = (), extra_records: list[dict] = ()) -> Zone:
    """The declared entrances, the zone's other records, an application on another domain, and what is given."""
    return Zone([app(name) for name in DECLARED] + [app("worker.example.dev")] + list(extra_applications),
                [record(name) for name in DECLARED] + [record("roccho.com", "MX", "mail.example.net"),
                                                       record("www.roccho.com", "CNAME", "pages.example.net"),
                                                       record("_dmarc.roccho.com", "TXT", "v=DMARC1")]
                + list(extra_records))


def refused(action, pattern: str) -> None:
    try:
        action()
    except ValueError as exc:
        assert pattern in str(exc), str(exc)
        return
    raise AssertionError(f"not refused: {pattern}")


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="envs-fleet-sweep-test-"))
    root = work / "repo"
    for relative, text in ((read.VERSA_ROOT, VERSA), (read.RENT_ROOT, RENT)):
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding="utf-8")
    try:
        hand, apex = "g6i3.roccho.com", "roccho.com"
        # Beside what is to go: an application on the same name that is not an entrance (not self-hosted) stays.
        other = {**app(hand), "type": "bookmark"}
        stray = [app(hand), other], [record(hand), record(apex)]

        def run(zone: Zone, limit: int) -> dict:
            return sweep.sweep(root, zone.api, COORDINATES, TOKEN, limit)

        # The limit this tree ships with: the first real run reported two names, and a larger set stops the run.
        assert sweep.LIMIT == 2
        # Nothing undeclared: nothing is removed at any limit, and the zone is the tree's.
        for limit, status in ((0, "REPORTED"), (2, "CLEAN")):
            zone = world()
            assert run(zone, limit) == {"kind": sweep.KIND, "limit": limit, "undeclared": [], "removed": [],
                                        "read": "GREEN", "status": status} and zone.removed() == []
        # The set is the read's own answer, and at the limit 0 it is reported and nothing is removed.
        zone = world(*stray)
        expected = read.read(root, zone.api, COORDINATES, TOKEN)["difference"]["published_not_declared"]
        assert expected == [hand, apex]
        zone.calls.clear()
        assert run(zone, 0) == {"kind": sweep.KIND, "limit": 0, "undeclared": [hand, apex], "removed": [], "read": "RED",
                                "status": "REPORTED"}
        assert all(method == "GET" for method, _ in zone.calls)
        # More names than the limit: nothing is removed.
        zone = world(*stray)
        assert run(zone, 1) == {"kind": sweep.KIND, "limit": 1, "undeclared": [hand, apex], "removed": [], "read": "RED",
                                "status": "OVER_LIMIT"} and zone.removed() == []
        # Within the limit: exactly the set is removed, per name its record and then its application, and the read that
        # follows is green. Everything else the zone and the account hold is as it was.
        zone = world(*stray)
        kept = ([row["id"] for row in zone.applications if row["domain"] != hand or row["type"] != "self_hosted"],
                [row["id"] for row in zone.records if row["name"] not in (hand, apex) or row["type"] != "CNAME"])
        by_id = {row["id"]: ("dns", row["name"]) for row in zone.records}
        by_id.update({row["id"]: ("app", row["domain"]) for row in zone.applications})
        result = run(zone, 2)
        assert result == {"kind": sweep.KIND, "limit": 2, "undeclared": [hand, apex], "removed": [hand, apex],
                          "read": "GREEN", "status": "SWEPT"}, result
        assert [by_id[path.rsplit("/", 1)[1]] for path in zone.removed()] == [("dns", hand), ("app", hand), ("dns", apex)]
        assert all(path.startswith(f"/zones/{COORDINATES['zone']}/dns_records/")
                   or path.startswith(f"/accounts/{COORDINATES['account']}/access/apps/") for path in zone.removed())
        assert ([row["id"] for row in zone.applications], [row["id"] for row in zone.records]) == kept
        assert other["id"] in kept[0]
        # A second run finds nothing to remove.
        assert run(zone, 2)["status"] == "CLEAN" and len(zone.removed()) == 3
        # The receipt carries names only.
        text = json.dumps(result)
        assert not any(value in text for value in (TOKEN, *COORDINATES.values(), *by_id))
        # A removal that fails stops the run: what is left of a name is its application without its record.
        zone = world(*stray)
        zone.fail_at = 1
        result = run(zone, 2)
        assert result["status"] == "STOPPED" and result["removed"] == [] and result["read"] == "NOT_READ"
        assert result["partial"] == hand
        assert hand not in [row["name"] for row in zone.records] and hand in [row["domain"] for row in zone.applications]
        # An undeclared name with an application whose record is not a tunnel's (a page, a host): taking the application
        # away would leave the name open, so nothing at all is removed.
        for kind, content in (("CNAME", "pages.example.net"), ("A", "an address"), ("AAAA", "an address"),
                              ("HTTPS", "1 . alpn=h2"), ("NEWTYPE", "x")):
            zone = world([app(hand), app("open.roccho.com")], [record(hand), record("open.roccho.com", kind, content)])
            refused(lambda: run(zone, 2), "could leave its name open")
            assert zone.removed() == []
        # A record of another kind on such a name (a TXT) answers nowhere and does not stop it.
        for kind in sweep.QUIET_TYPES:
            zone = world([app("open.roccho.com")], [record("open.roccho.com", kind, "x")])
            assert run(zone, 2)["status"] == "SWEPT" and len(zone.removed()) == 1
        assert sweep.QUIET_TYPES == ("CAA", "MX", "NS", "SRV", "TXT")
        # A removal answered without success stops the run, whatever its status.
        zone = world(*stray)
        zone.unsuccessful = True
        result = run(zone, 2)
        assert result["status"] == "STOPPED" and result["partial"] == hand and result["removed"] == []
        # A difference the sweep cannot clear (a declared entrance the world lacks) stops the caller after the sweep.
        zone = world(*stray)
        zone.records[:] = [row for row in zone.records if row["name"] != "a.roccho.com"]
        zone.applications[:] = [row for row in zone.applications if row["domain"] != "a.roccho.com"]
        result = run(zone, 2)
        assert result["status"] == "DIFFERS" and result["removed"] == [hand, apex] and result["read"] == "RED"
        assert sweep.DONE == ("REPORTED", "CLEAN", "SWEPT") and set(sweep.STOPPED) == {"OVER_LIMIT", "STOPPED", "DIFFERS"}
        # It does not start on a read that refuses, on an identifier that is not one, or on a limit that is not small.
        zone = world(*stray)
        refused(lambda: sweep.sweep(root, lambda m, p, t, b: (403, None), COORDINATES, TOKEN, 2), "is not 200")
        zone.records[-1]["id"] = "../" + secrets.token_hex(4)
        refused(lambda: run(zone, 2), "has no identifier")
        assert zone.removed() == []
        for limit in (-1, 21, True, "2"):
            refused(lambda: run(world(*stray), limit), "not a small count")
        # A declaration that cannot be read is a refusal, never an empty declaration that would sweep the zone.
        bare = work / "bare"
        bare.mkdir()
        zone = world(*stray)
        refused(lambda: sweep.sweep(bare, zone.api, COORDINATES, TOKEN, 20), "")
        assert zone.removed() == []

        # The entry: one closed line when an input is missing, and never a value.
        out, err = io.StringIO(), io.StringIO()
        saved = {name: os.environ.pop(name, None) for name in ("VERSA_STATE_PASSPHRASE", *jev.VERSA_INGRESS_COORDINATES)}
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = jev.main(["--root", str(ROOT), "fleet-sweep", "--output", str(work / "receipt.json")])
        finally:
            os.environ.update({name: value for name, value in saved.items() if value is not None})
        assert code == 1 and out.getvalue() == "" and err.getvalue() == "FLEET_SWEEP=RED: envs at inputs\n", err.getvalue()
        assert not (work / "receipt.json").exists()
        # The entry with a stand-in: the receipt is written and printed, and a run that must stop the caller returns 1.
        # Its token is no input: it is the one the token root's state holds, read by `init` and `output` through a
        # loopback state child that alone gets the ref's principal.
        principal = "ref-" + secrets.token_urlsafe(24)
        values = {"VERSA_STATE_PASSPHRASE": secrets.token_hex(32), jev.ROOT_STATE_GIT_TOKEN: principal,
                  "CLOUDFLARE_ACCOUNT_ID": COORDINATES["account"], "CLOUDFLARE_ZONE_ID": COORDINATES["zone"]}
        tools = {"tofu": "/nix/store/stand-in/bin/tofu", "terraform_backend_git": "/nix/store/stand-in/bin/backend"}
        state = {"token": TOKEN, "declared": list(jev.FLEET_TOKEN_DECLARED)}
        ran, spawned = [], []

        def runner(argv, input_data, env):
            ran.append((list(argv), dict(env)))
            assert argv[0] == tools["tofu"] and principal not in env.values() and "CLOUDFLARE_API_TOKEN" not in env
            body = json.dumps({"fleet_apply": {"sensitive": True, "value": state}}).encode() if argv[2] == "output" else b""
            return subprocess.CompletedProcess(argv, 0, stdout=body, stderr=b"")

        class Process:
            def poll(self):
                return None

            def terminate(self):
                spawned.append("stopped")

            def wait(self, timeout=None):
                return 0

            kill = terminate

        def spawn(argv, env):
            assert argv[0] == tools["terraform_backend_git"] and env[jev.ROOT_STATE_GIT_TOKEN] == principal
            spawned.append("started")
            return Process()

        seams = {"runner": runner, "spawn": spawn, "local_get": lambda url: (200, b"state"), "sleep": lambda _: None}
        jev.toolchain = lambda root, environ=None: tools
        names = read.declared(ROOT)[1]
        suffix = read.zone_of(names)
        for limit, status in ((0, "REPORTED"), (1, "OVER_LIMIT"), (2, "SWEPT")):
            zone = Zone([app(name) for name in names] + [app("g6i3." + suffix)],
                        [record(name) for name in names] + [record("g6i3." + suffix), record(suffix)])
            assert jev.fleet_sweep(ROOT, api=zone.api, limit=limit, environ=values, **seams)["status"] == status
            assert jev.sweep_code({"status": status}) == (0 if status in sweep.DONE else 1)
        assert [argv[2] for argv, _ in ran] == ["init", "output"] * 3 and spawned == ["started", "stopped"] * 3, (ran, spawned)
        # A state whose token was issued for another declaration, or that holds none, stops the sweep before any read.
        for bad in ({**state, "declared": state["declared"][:-1]}, {**state, "token": None}):
            state_now, state = state, bad
            zone = Zone([app(name) for name in names], [record(name) for name in names])
            progress: dict[str, str] = {}
            refused(lambda: jev.fleet_sweep(ROOT, api=zone.api, limit=2, environ=values, progress=progress, **seams), "")
            assert progress["stage"] == "token" and zone.removed() == [], progress
            state = state_now
    finally:
        shutil.rmtree(work)
    print("FLEET_SWEEP_TEST=PASS")


if __name__ == "__main__":
    main()
