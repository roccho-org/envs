#!/usr/bin/env python3
"""The fleet's one list: its rows, the names they derive, and that adding a terminal changes no other file."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fleet = load("envs_fleet_under_test", "adapters/fleet.py")
read = load("envs_versa_ingress_for_fleet", "adapters/versa_ingress_read.py")
repository = load("envs_repository_for_fleet", "checks/repository.py")

BECH32 = "023456789acdefghjklmnpqrstuvwxyz"
BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def recipient() -> str:
    """A value with a recipient's shape. It is no key: nothing was generated and nothing opens with it."""
    return "age1" + "".join(secrets.choice(BECH32) for _ in range(58))


def ssh_key() -> str:
    return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "".join(secrets.choice(BASE64) for _ in range(43))


def row(identity: str, entrances: list[str] | None = None, system: str = "windows") -> dict:
    value = {"id": identity, "kind": fleet.KIND, "os": system, "entrances": ["ssh"] if entrances is None else entrances,
             "recipient": recipient(), "ssh_key": ssh_key()}
    # A terminal that offers an entrance declares the host key it is known by; one that offers none has no such field.
    return {**value, "host_key": ssh_key(), "login": "user0"} if value["entrances"] else value


def refused(action, pattern: str) -> None:
    try:
        action()
    except ValueError as exc:
        assert pattern in str(exc), (pattern, str(exc))
    else:
        raise AssertionError(f"not refused: {pattern}")


def temporary(lines: list[str]) -> Path:
    root = Path(tempfile.mkdtemp(prefix="envs-fleet-test-")) / "repo"
    (root / fleet.FLEET).parent.mkdir(parents=True)
    (root / fleet.FLEET).write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return root


def written(*values: dict) -> Path:
    return temporary([json.dumps(value, separators=(",", ":")) for value in values])


FLEET_ROOT = Path("providers/dev-fleet-cloudflare/main.tf")


def validate(tofu: Path) -> None:
    """The fleet root under the pinned tofu, offline: with no row, and with a place and a client.

    The root reads its list from `../../contracts/fleet.jsonl`, so each run is a copy that keeps both places. `validate`
    evaluates the list and every derivation over it; a row shape the root cannot take fails here, not at an apply.

    Then the plan, on a second copy without the backend and the encryption blocks (a plan of a stand-in needs neither a
    state nor a key, and holds no value of anyone's): the root reads nothing at plan time, so with the network closed
    the plan is exactly what the rows make, and its counts are the rows' — nothing for no row.
    """
    environment = {**os.environ, "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
                   "CLOUDFLARE_API_TOKEN": "0" * 40, "TF_IN_AUTOMATION": "1", "TF_INPUT": "0",
                   "TF_VAR_account_id": "0" * 32, "TF_VAR_zone_id": "0" * 32, "TF_VAR_zone": "example.test"}
    source = (ROOT / FLEET_ROOT).read_text(encoding="utf-8")
    backend = '  backend "http" {}\n'
    encryption = "  encryption {\n    state {\n      enforced = true\n    }\n    plan {\n      enforced = true\n    }\n  }\n"
    assert source.count(backend) == 1 and source.count(encryption) == 1
    decided = json.loads((ROOT / fleet.SETTINGS).read_text(encoding="utf-8"))
    three = [row("probe0"), row("probe0.user", entrances=[], system="nixos"), row("probe1", system="nixos")]
    # The decided values are the settings' alone. A port changed there changes that entrance's service and nothing else
    # the rows make; a word added there is offered by a row with no other file changed.
    moved = json.loads(json.dumps(decided))
    moved["origins"]["ssh"]["windows"] += 1
    wider = json.loads(json.dumps(decided))
    wider["origins"] = dict(sorted({**decided["origins"], "tcp": {system: 8000 + index for index, system
                                                                  in enumerate(fleet.SYSTEMS)}}.items()))
    both = [{**row("probe0"), "entrances": ["ssh", "tcp"]}]
    services: dict[str, list[str]] = {}
    shapes: dict[str, str] = {}
    for case, values, chosen in (("none", [], decided), ("three", three, decided), ("moved", three, moved),
                                 ("wider", both, wider)):
        work = Path(tempfile.mkdtemp(prefix="envs-fleet-root-"))
        try:
            target = work / FLEET_ROOT
            target.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / FLEET_ROOT, target)
            (work / fleet.FLEET).parent.mkdir(parents=True)
            (work / fleet.SETTINGS).write_text(json.dumps(chosen) + "\n", encoding="utf-8")
            (work / fleet.FLEET).write_text(
                "".join(json.dumps(value, separators=(",", ":")) + "\n" for value in values), encoding="utf-8")
            if chosen is not wider:
                assert len(fleet.rows(work)) == len(values)
            for arguments in (["init", "-backend=false", "-input=false", "-no-color"], ["validate", "-no-color"]):
                result = subprocess.run([str(tofu), f"-chdir={target.parent}", *arguments], env=environment,
                                        capture_output=True, text=True, timeout=600)
                assert result.returncode == 0, (len(values), arguments[0], result.stdout[-2000:], result.stderr[-2000:])
            plain = work / "plan" / FLEET_ROOT
            plain.parent.mkdir(parents=True)
            plain.write_text(source.replace(backend, "").replace(encryption, ""), encoding="utf-8")
            (work / "plan" / fleet.FLEET).parent.mkdir(parents=True)
            shutil.copyfile(work / fleet.FLEET, work / "plan" / fleet.FLEET)
            shutil.copyfile(work / fleet.SETTINGS, work / "plan" / fleet.SETTINGS)
            for arguments in (["init", "-backend=false", "-input=false", "-no-color"],
                              ["plan", "-input=false", "-no-color", "-refresh=false", "-lock=false", "-out=plan.bin"]):
                result = subprocess.run([str(tofu), f"-chdir={plain.parent}", *arguments], env=environment,
                                        capture_output=True, text=True, timeout=600)
                assert result.returncode == 0, (len(values), arguments[0], result.stdout[-2000:], result.stderr[-2000:])
            result = subprocess.run([str(tofu), f"-chdir={plain.parent}", "show", "-json", "plan.bin"], env=environment,
                                    capture_output=True, text=True, timeout=600)
            assert result.returncode == 0, (len(values), "show", result.stderr[-2000:])
            planned: dict[str, int] = {}
            deferred = 0
            changes = json.loads(result.stdout).get("resource_changes", [])
            # Every service token's lifetime is the settings' value, with no input given for it.
            lifetimes = [change["change"]["after"]["duration"] for change in changes
                         if change["type"] == "cloudflare_zero_trust_access_service_token"]
            assert set(lifetimes) <= {fleet.settings(ROOT)["service_token_duration"]}, lifetimes
            services[case] = sorted(entry["service"] for change in changes
                                    if change["type"] == "cloudflare_zero_trust_tunnel_cloudflared_config"
                                    for entry in change["change"]["after"]["config"]["ingress"])
            shapes[case] = json.dumps([[change["address"], change["change"]["after"]] for change in changes
                                       if change["mode"] == "managed"], sort_keys=True)
            for change in changes:
                if change["mode"] == "data":
                    # The one data source is a place's Tunnel token: read after its Tunnel exists, never at plan time.
                    assert (change["type"] == "cloudflare_zero_trust_tunnel_cloudflared_token"
                            and change["change"]["actions"] == ["read"]), change["address"]
                    deferred += 1
                    continue
                assert change["mode"] == "managed" and change["change"]["actions"] == ["create"], change["address"]
                planned[change["type"]] = planned.get(change["type"], 0) + 1
            places = sum(1 for value in values if value["entrances"])
            assert deferred == places, (len(values), deferred)
            entrances = sum(len(value["entrances"]) for value in values)
            expected = {"cloudflare_zero_trust_tunnel_cloudflared": places,
                        "cloudflare_zero_trust_tunnel_cloudflared_config": places,
                        "cloudflare_dns_record": entrances,
                        "cloudflare_zero_trust_access_application": entrances,
                        "cloudflare_zero_trust_access_service_token": len(values),
                        "cloudflare_zero_trust_access_policy": min(1, len(values))}
            assert planned == {kind: count for kind, count in expected.items() if count}, (len(values), planned)
        finally:
            shutil.rmtree(work)
    port = decided["origins"]["ssh"]
    last = "http_status:404"
    assert services["none"] == [] and services["three"] == sorted(
        [last, last, f"ssh://127.0.0.1:{port['nixos']}", f"ssh://127.0.0.1:{port['windows']}"]), services
    old, new = f"ssh://127.0.0.1:{port['windows']}", f"ssh://127.0.0.1:{port['windows'] + 1}"
    assert old in shapes["three"] and new not in shapes["three"] and shapes["three"] != shapes["moved"]
    assert shapes["three"].replace(old, new) == shapes["moved"], "a port moved more than its own service"
    assert services["wider"] == sorted([last, f"tcp://127.0.0.1:{wider['origins']['tcp']['windows']}", old]), services
    print("FLEET_ROOT_VALIDATE=PASS")


def test_grants() -> None:
    a, b, c = row("a", [], "nixos"), row("b"), row("c")
    root = written(a, b)
    source = root / fleet.GRANTS
    ab = {"from": "a", "to": "b", "via": "ssh"}
    cb = {**ab, "from": "c"}
    bc = {**ab, "from": "b", "to": "c"}
    empty = {"terminal_refs": [], "authorized_keys": []}

    def plan(*edges):
        source.write_text("".join(json.dumps(edge) + "\n" for edge in edges), encoding="utf-8")
        return fleet.grant_plan(root)

    try:
        refused(lambda: fleet.grant_plan(root), "missing or unsafe")
        assert plan() == {"b-ssh": empty}
        first = plan(ab)
        assert first == {"b-ssh": {"terminal_refs": ["a"], "authorized_keys": [a["ssh_key"]]}}
        refused(lambda: plan(cb), "unknown client")
        refused(lambda: plan(bc), "unknown entrance")
        refused(lambda: plan({**ab, "to": "a"}), "unknown entrance")
        refused(lambda: plan({**ab, "via": "http"}), "unknown entrance")
        refused(lambda: plan({**ab, "from": ["a"]}), "invalid grant fields")
        refused(lambda: plan({**ab, "extra": True}), "invalid grant fields")
        refused(lambda: plan({**ab, "from": "b"}), "self grant")
        refused(lambda: plan(ab, ab), "duplicate grant")
        source.write_text('{"from":"a","from":"b","to":"b","via":"ssh"}', encoding="utf-8")
        refused(lambda: fleet.grant_plan(root), "duplicate JSON field")
        source.write_text(json.dumps([ab]), encoding="utf-8")
        refused(lambda: fleet.grant_plan(root), "invalid grant fields")
        source.write_text(json.dumps(ab) + "\n\n", encoding="utf-8")
        refused(lambda: fleet.grant_plan(root), "invalid grant JSON")
        settings = root / fleet.SETTINGS
        original = (ROOT / fleet.SETTINGS).read_text(encoding="utf-8").strip()
        for bad in ("", original + "\n" + original, json.dumps(json.loads(original), indent=2)):
            settings.write_text(bad, encoding="utf-8")
            refused(lambda: fleet.settings(root), "exactly one settings line")
        settings.write_text('{"a":{"b":1,"b":2}}', encoding="utf-8")
        refused(lambda: fleet.settings(root), "duplicate JSON field")
        refused(lambda: fleet.row_of({**a, "grants": [ab]}, 1), "fields differ")
        with (root / fleet.FLEET).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(c) + "\n")
        assert plan(ab) == {**first, "c-ssh": empty}
        both = plan(cb, bc, ab)
        assert both == plan(ab, bc, cb) == {
            "b-ssh": {"terminal_refs": ["a", "c"], "authorized_keys": [a["ssh_key"], c["ssh_key"]]},
            "c-ssh": {"terminal_refs": ["b"], "authorized_keys": [b["ssh_key"]]}}
        assert plan(bc) == {"b-ssh": empty, "c-ssh": both["c-ssh"]}
        assert plan() == {"b-ssh": empty, "c-ssh": empty}
    finally:
        shutil.rmtree(root.parent)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tofu", type=Path)
    arguments = parser.parse_args()
    if arguments.tofu is not None:
        validate(arguments.tofu)
        return
    test_grants()
    # No file, an empty file and blank lines are all a fleet of no terminal.
    empty = Path(tempfile.mkdtemp(prefix="envs-fleet-test-"))
    try:
        assert fleet.rows(empty) == []
    finally:
        shutil.rmtree(empty)
    for lines in ([], ["", "  "]):
        root = temporary(lines)
        try:
            assert fleet.rows(root) == [] and fleet.declared(root, "example.test", ["a.example.test"]) == []
        finally:
            shutil.rmtree(root.parent)

    # The settings are exactly the shape the reader knows: a kind, a key or a value of another shape is refused.
    decided = json.loads((ROOT / fleet.SETTINGS).read_text(encoding="utf-8"))
    assert fleet.settings_of(json.loads(json.dumps(decided))) == decided == fleet.settings(ROOT)
    assert fleet.sealed_path("a.b") == "a.b" + decided["sealed"]["suffix"]
    # The first three are the changes checks/test_join.ps1 makes: the join refuses what this reader refuses.
    for change in (
        lambda value: value.update(kind="envs.fleetSettings.v2"),
        lambda value: value.update(extra=1),
        lambda value: value["origins"]["ssh"].update(windows="2222"),
        lambda value: value.pop("join"),
        lambda value: value["join"].update(dir=".."),
        lambda value: value["join"].update(dir="a/b"),
        lambda value: value["join"].update(root="x"),
        lambda value: value.update(binaries={}),
        lambda value: value["binaries"].update(macos=value["binaries"]["windows"]),
        lambda value: value["binaries"]["windows"].pop("sops"),
        lambda value: value["binaries"]["windows"].update(git=value["binaries"]["windows"]["sops"]),
        lambda value: value["binaries"]["windows"]["age"].update(sha256="0" * 63),
        lambda value: value["binaries"]["windows"]["age"].update(sha256="A" * 64),
        lambda value: value["binaries"]["windows"]["age"].update(url="http://example.test/a.zip"),
        lambda value: value["binaries"]["windows"]["age"].update(url="https://example.test/a b.zip"),
        lambda value: value["binaries"]["windows"]["age"].update(version="1"),
        lambda value: value.pop("sealed"),
        lambda value: value.pop("zone"),
        lambda value: value.pop("service_token_duration"),
        lambda value: value.update(service_token_duration=8760),
        lambda value: value.update(service_token_duration="8760"),
        lambda value: value.update(service_token_duration="365d"),
        lambda value: value.update(service_token_duration="525600m"),
        lambda value: value.update(service_token_duration="8760H"),
        lambda value: value.update(service_token_duration="0h"),
        lambda value: value.update(service_token_duration="8760h "),
        lambda value: value.update(service_token_duration="1h"),
        lambda value: value.update(zone="Example.test"),
        lambda value: value.update(zone="test"),
        lambda value: value.update(zone=["example.test"]),
        lambda value: value["sealed"].update(ref="refs/tags/fleet"),
        lambda value: value["sealed"].update(ref="fleet"),
        lambda value: value["sealed"].update(suffix="sops.yaml"),
        lambda value: value["sealed"].update(suffix="/x.yaml"),
        lambda value: value["sealed"].update(path="x"),
        lambda value: value.update(origins={}),
        lambda value: value["origins"].update(Ssh={"nixos": 1, "windows": 2}),
        # A word the connector is not known here to serve is refused before any plan or apply.
        lambda value: value["origins"].update(web={"nixos": 1, "windows": 2}),
        lambda value: value["origins"]["ssh"].update(windows=0),
        lambda value: value["origins"]["ssh"].update(windows=65536),
        lambda value: value["origins"]["ssh"].update(windows=True),
        lambda value: value["origins"].update(tcp={"nixos": 1}),
    ):
        bad = json.loads(json.dumps(decided))
        change(bad)
        try:
            fleet.settings_of(bad)
        except fleet.FleetError:
            continue
        raise AssertionError(f"settings accepted: {bad}")

    # A row is exactly its fields, with public values of their exact shapes.
    place, client = row("alpha"), row("beta.one", entrances=[], system="nixos")
    root = written(place, client)
    try:
        assert fleet.rows(root) == [place, client]
        # A place publishes one label per entrance; a dot in the id is a hyphen in the label; a client publishes none.
        assert fleet.names([place, client], "example.test") == ["alpha-ssh.example.test"]
        assert fleet.label("beta.one", "ssh") == "beta-one-ssh"
        assert fleet.declared(root, "example.test", ["other.example.test"]) == ["alpha-ssh.example.test"]
        # A name a root already declares has one declaration, and it is the root's.
        refused(lambda: fleet.declared(root, "example.test", ["alpha-ssh.example.test"]), "a root already declares")
    finally:
        shutil.rmtree(root.parent)

    def bad(change, pattern: str, base: dict | None = None) -> None:
        value = dict(row("alpha") if base is None else base)
        change(value)
        target = written(value)
        try:
            refused(lambda: fleet.rows(target), pattern)
        finally:
            shutil.rmtree(target.parent)

    bad(lambda value: value.update(token="x"), "fields differ")
    bad(lambda value: value.pop("ssh_key"), "fields differ")
    bad(lambda value: value.update(kind="envs.target.v1"), "kind is not")
    # The host key belongs to exactly the rows that offer an entrance.
    bad(lambda value: value.pop("host_key"), "host_key is declared exactly by a row that offers an entrance")
    bad(lambda value: value.update(host_key=ssh_key()), "host_key is declared exactly by a row that offers an entrance",
        base=row("alpha", entrances=[]))
    # So does the login: the account a place is entered under, in a shape a row can carry.
    bad(lambda value: value.pop("login"), "login is declared exactly by a row that offers an entrance")
    bad(lambda value: value.update(login="user0"), "login is declared exactly by a row that offers an entrance",
        base=row("alpha", entrances=[]))
    for value in ("-user", ".user", "a b", "", "x" * 33, "dom\\user", "user@host", None, 7):
        bad(lambda item, value=value: item.update(login=value), "login is not one account name")
    for value in (ssh_key() + " host", "ssh-rsa AAAA", None):
        bad(lambda item, value=value: item.update(host_key=value), "host_key is not one ed25519 public key")
    # A client can become a place without changing its id, even for the longest logical word.
    boundary = "a" * 20 + "." + "b" * 20 + "." + "c" * 10
    word = "x" * 10
    assert fleet.WORD.fullmatch(word) and not fleet.WORD.fullmatch(word + "x")
    assert len(fleet.label(boundary, word).encode("ascii")) == 63
    for entrances in ([], ["ssh"]):
        valid = row(boundary, entrances=entrances)
        assert fleet.row_of(valid, 1) == valid
        for suffix in ("c", "\n"):
            bad(lambda item: item.update(id=boundary + suffix), "id shape is invalid", base=valid)
    # An id is dot-joined labels without a hyphen, so two ids never derive one label.
    for identity in ("alpha-one", "Alpha", "", "a..b", ".a", "a.b.c.d", "a_b", 7):
        bad(lambda value, identity=identity: value.update(id=identity), "id shape is invalid")
    bad(lambda value: value.update(os="linux"), "os is not one of")
    for entrances in (["http"], ["ssh", "ssh"], "ssh", [1], None):
        bad(lambda value, entrances=entrances: value.update(entrances=entrances), "entrances are not")
    # Only the public halves fit: an identity, a private key's header, a comment or a second line do not.
    for value in ("AGE-SECRET-" + "KEY-1" + "Q" * 58, "age1short", recipient().upper(), recipient() + "\n", ["age1"], None):
        bad(lambda item, value=value: item.update(recipient=value), "recipient is not one age public recipient")
    for value in ("-----BEGIN OPENSSH " + "PRIVATE KEY-----", ssh_key() + " someone@host", "ssh-rsa AAAA", ssh_key() + "\n",
                  None):
        bad(lambda item, value=value: item.update(ssh_key=value), "ssh_key is not one ed25519 public key")
    for text, pattern in (("{", "invalid JSON"), ("[]", "row is not an object")):
        target = temporary([text])
        try:
            refused(lambda: fleet.rows(target), pattern)
        finally:
            shutil.rmtree(target.parent)
    # One id, one recipient and one key each name one terminal.
    first = row("alpha")
    for change, pattern in ((lambda value: value.update(id="alpha"), "an id is declared twice"),
                            (lambda value: value.update(recipient=first["recipient"]), "one recipient is declared for two"),
                            (lambda value: value.update(ssh_key=first["ssh_key"]), "one key is declared twice"),
                            (lambda value: value.update(host_key=first["host_key"]), "one key is declared twice"),
                            (lambda value: value.update(ssh_key=first["host_key"]), "one key is declared twice")):
        second = row("beta")
        change(second)
        target = written(first, second)
        try:
            refused(lambda: fleet.rows(target), pattern)
        finally:
            shutil.rmtree(target.parent)

    # This tree: with the fleet as it stands, the read's declaration is the two roots' names and the fleet's, each once.
    roots = sorted(set(read.ingress_names((ROOT / read.VERSA_ROOT).read_text(encoding="utf-8")))
                   | set(read.ingress_names((ROOT / read.RENT_ROOT).read_text(encoding="utf-8"))))
    zone = read.zone_of(roots)
    # The zone is written once: the settings' is the one the roots' names share.
    assert zone == fleet.ZONE == fleet.settings(ROOT)["zone"]
    current = fleet.rows(ROOT)
    sources, names = read.declared(ROOT)
    assert names == sorted(roots + fleet.names(current, zone)) and len(set(names)) == len(names)
    # A fleet that declares no name leaves the receipt's declaration and its sources as the two roots made them.
    expected_sources = [read.VERSA_ROOT.as_posix(), read.RENT_ROOT.as_posix()]
    assert sources == expected_sources + ([fleet.FLEET.as_posix()] if fleet.names(current, zone) else [])

    # Adding a terminal is adding one row: on a copy of this tree, one more place and one more client pass the whole
    # repository inspection with no other file changed, and the read declares the place's name at once.
    copy = Path(tempfile.mkdtemp(prefix="envs-fleet-test-")) / "repo"
    try:
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".worktrees"))
        before = repository.relative_files(copy)
        taken = {item["id"] for item in current}
        new_place = next(name for name in (f"probe{number}" for number in range(1000)) if name not in taken)
        new_client = new_place + ".user"
        with (copy / fleet.FLEET).open("a", encoding="utf-8") as stream:
            for value in (row(new_place), row(new_client, entrances=[], system="nixos")):
                stream.write(json.dumps(value, separators=(",", ":")) + "\n")
        assert repository.inspect(copy)["status"] == "PASS"
        legacy = copy / fleet.SETTINGS.with_suffix(".json")
        assert json.loads(legacy.read_bytes()) == fleet.settings(copy)
        legacy.write_bytes(legacy.read_bytes() + b" ")
        refused(lambda: repository.inspect(copy), "legacy settings mirror differs")
        shutil.copyfile(copy / fleet.SETTINGS, legacy)
        assert repository.relative_files(copy) == before
        sources, joined = read.declared(copy)
        assert sources == expected_sources + [fleet.FLEET.as_posix()]
        assert joined == sorted(names + [f"{new_place}-ssh.{zone}"])
        # A tree whose settings name another zone than its declared names share does not pass.
        decided = (copy / fleet.SETTINGS).read_text(encoding="utf-8")
        assert decided.count(f'"{zone}"') == 1
        (copy / fleet.SETTINGS).write_text(decided.replace(f'"{zone}"', '"other.example"'), encoding="utf-8")
        try:
            refused(lambda: repository.inspect(copy), "not in the zone the fleet's settings decide")
        finally:
            (copy / fleet.SETTINGS).write_text(decided, encoding="utf-8")
        # The same rows under every plain step of check: a test that pins this tree's declaration to today's rows would
        # make the next terminal a change to that test, and this is where it fails. This file is left out (it would copy
        # the copy). The checker's own fixture suite is held to the result it has on this tree: a row must not change it.
        check = (ROOT / ".github/workflows/check.yml").read_text(encoding="utf-8")
        steps = sorted({line.split()[-1] for line in check.splitlines()
                        if line.startswith("        run: python3 checks/test_") and len(line.split()) == 3})
        assert "checks/test_versa_ingress_read.py" in steps and "checks/test_fleet.py" in steps, steps
        for step in steps:
            if step == "checks/test_fleet.py":
                continue
            result = subprocess.run([sys.executable, step], cwd=copy, capture_output=True, text=True, timeout=1800)
            expected = 0
            if step == "checks/test_repository.py":
                expected = subprocess.run([sys.executable, step], cwd=ROOT, capture_output=True, text=True,
                                          timeout=1800).returncode
            assert result.returncode == expected, (step, expected, result.stdout[-2000:], result.stderr[-2000:])
        # A new entrance word is one line of the settings (and, the first time the connector's scheme is used, one word
        # in the reader): on a second copy, the word and a row that offers it pass the whole inspection with no other
        # file changed.
        wider = copy.parent / "wider"
        shutil.copytree(copy, wider, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        decided = json.loads((wider / fleet.SETTINGS).read_text(encoding="utf-8"))
        decided["origins"] = dict(sorted({**decided["origins"], "tcp": {system: 8000 + index for index, system
                                                                      in enumerate(fleet.SYSTEMS)}}.items()))
        (wider / fleet.SETTINGS).write_text(json.dumps(decided) + "\n", encoding="utf-8")
        shutil.copyfile(wider / fleet.SETTINGS, wider / fleet.SETTINGS.with_suffix(".json"))
        # The connector's schemes are the reader's knowledge, not a decided value: a word first used is admitted there.
        reader = (wider / "adapters/fleet.py").read_text(encoding="utf-8")
        assert reader.count('(r"^(?:ssh)$")') == 1
        (wider / "adapters/fleet.py").write_text(reader.replace('(r"^(?:ssh)$")', '(r"^(?:ssh|tcp)$")'), encoding="utf-8")
        with (wider / fleet.FLEET).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({**row(new_place + "x"), "entrances": ["ssh", "tcp"]}, separators=(",", ":")) + "\n")
        assert repository.inspect(wider)["status"] == "PASS"
        assert repository.relative_files(wider) == before
        (wider / fleet.GRANTS).write_text(json.dumps({"from": new_place, "to": new_place + "x", "via": "tcp"}),
                                          encoding="utf-8")
        refused(lambda: repository.inspect(wider), "unknown entrance")
        # A reader holds its own tree's settings: this tree's reader refuses the word only the copy's settings hold.
        refused(lambda: read.declared(wider), "the fleet's rows are not a declaration")
        # A row's name that no dispatch has applied yet is pending, not a difference; once the world holds it, it is
        # neither. A root's name the world lacks stays a difference, and so does a name the world holds without a row.
        # A fleet name the world holds one half of is an apply that stopped half way: a difference, not pending.
        place_name = f"{new_place}-ssh.{zone}"

        def world(apps: list[str], records: list[str]):
            def api(method: str, path: str, token: str, body: object):
                rows = ([{"type": "self_hosted", "domain": name} for name in apps] if "/access/apps" in path else
                        [{"type": "CNAME", "name": name, "content": "t" + read.TUNNEL_SUFFIX} for name in records])
                return 200, {"success": True, "result": rows,
                             "result_info": {"page": 1, "count": len(rows), "total_count": len(rows)}}
            return read.read(copy, api, {"account": "0" * 32, "zone": "0" * 32}, "stand-in")

        value = world(names, names)
        assert value["status"] == "GREEN" and value["fleet_pending"] == [place_name], value["difference"]
        assert value["difference"] == {"published_not_declared": [], "declared_not_published": [], "fleet_partial": []}
        value = world(names + [place_name], names + [place_name])
        assert value["status"] == "GREEN" and value["fleet_pending"] == []
        rest = [name for name in names if name != roots[0]]
        value = world(rest, rest)
        assert value["status"] == "RED" and value["fleet_pending"] == [place_name]
        assert value["difference"]["declared_not_published"] == [roots[0]]
        for apps, records in ((names + [place_name], names), (names, names + [place_name])):
            value = world(apps, records)
            assert value["fleet_pending"] == [] and value["status"] == "RED", value["difference"]
            assert value["difference"] == {"published_not_declared": [], "declared_not_published": [],
                                           "fleet_partial": [place_name]}
            assert {"name": place_name, "access_application": place_name in apps,
                    "dns": "tunnel" if place_name in records else "none"} in value["entrances"]
        stray = f"{new_place}x-ssh.{zone}"
        value = world(names + [stray], names + [stray])
        assert value["status"] == "RED" and value["difference"]["published_not_declared"] == [stray]
        assert read.receipt(names, names, names)["fleet_pending"] == []
        # Only the fleet's names are asked for both halves: a root's entrance may be an application alone.
        alone = read.receipt(names, names, [name for name in names if name != roots[0]], None, zone, [place_name])
        assert alone["difference"]["fleet_partial"] == []
        # A row the reader refuses is refused by the read and by the inspection, not skipped.
        with (copy / fleet.FLEET).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({**row("probe.bad"), "os": "linux"}, separators=(",", ":")) + "\n")
        refused(lambda: read.declared(copy), "the fleet's rows are not a declaration")
        refused(lambda: repository.inspect(copy), "os is not one of")
    finally:
        shutil.rmtree(copy.parent)
    print("FLEET_TEST=PASS")


if __name__ == "__main__":
    main()
