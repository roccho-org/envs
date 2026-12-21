#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
import http.server
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# The Jev self-test's fixture store, toolchain manifest and environment helpers are shared, not copied.
SPEC = importlib.util.spec_from_file_location("envs_jev_fixtures", ROOT / "checks/test_jev_api.py")
assert SPEC is not None and SPEC.loader is not None
fixtures = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixtures)
jev = fixtures.jev
TOOLS = fixtures.TOOLS

# Every live value is generated per run, so its bytes never appear in tracked source.
RECIPIENT = fixtures.RECIPIENT
REF_TOKEN = "ref-token-" + secrets.token_urlsafe(24)


def email(role: str) -> str:
    return f"{role}-{secrets.token_hex(6)}@versa.invalid"


# The owner alone, and the owner with two invited people (comma, LF and CRLF lists, with blanks around entries).
OWNER = email("owner")
INVITED = [OWNER, email("guest"), email("peer")]
LISTS = {
    "single": (OWNER, [OWNER]),
    "comma": (",".join(INVITED), INVITED),
    "comma-spaced": (" " + " , ".join(INVITED) + "\t", INVITED),
    "lf": ("\n".join(INVITED), INVITED),
    "crlf": ("\r\n".join(INVITED), INVITED),
}
VALUES = {
    "ENVS_EFFECT_TOOLCHAIN": fixtures.MANIFEST,
    "VERSA_STATE_PASSPHRASE": secrets.token_hex(32),
    "VERSA_ACCESS_EMAILS": OWNER,
    "CLOUDFLARE_ACCOUNT_ID": fixtures.ACCOUNT_ID,
    "CLOUDFLARE_ZONE_ID": secrets.token_hex(16),
    "VERSA_SERVICE_TOKEN_DURATION": f"{secrets.randbelow(90000) + 10000}h",  # duration_hours
    "VERSA_HANDOFF_AGE_RECIPIENT": RECIPIENT,
    jev.ROOT_STATE_GIT_TOKEN: REF_TOKEN,
}
# The issuing entry's inputs (design plan §3 段 0, (0b)): the issuer token, the passphrase the root's state is encrypted
# with (the same Environment value the versa root uses, not a second one), the zone the token is scoped to, and the one
# recipient its envelope is sealed for.
ZONE_VALUES = {
    "ENVS_EFFECT_TOOLCHAIN": fixtures.MANIFEST,
    jev.ZONE_READ_ISSUER: "cf-" + secrets.token_urlsafe(24),
    "VERSA_STATE_PASSPHRASE": secrets.token_hex(32),
    "CLOUDFLARE_ACCOUNT_ID": fixtures.ACCOUNT_ID,
    "CLOUDFLARE_ZONE_ID": secrets.token_hex(16),
    jev.ZONE_READ_RECIPIENT: RECIPIENT,
    jev.ROOT_STATE_GIT_TOKEN: REF_TOKEN,
}
ZONE_TOKEN = "cf-" + secrets.token_urlsafe(30)
TOKEN = secrets.token_urlsafe(180)
CLIENT_ID = secrets.token_hex(16) + ".access"
CLIENT_SECRET = secrets.token_hex(32)
# The fleet's apply token, which the versa root takes from that token root's state: no Environment value.
FLEET_TOKEN = "cf-" + secrets.token_urlsafe(30)
PRIVATE = [*(VALUES[name] for name in jev.VERSA_SECRETS), *INVITED, REF_TOKEN, TOKEN, CLIENT_ID, CLIENT_SECRET,
           ZONE_TOKEN, FLEET_TOKEN, ZONE_VALUES[jev.ZONE_READ_ISSUER], ZONE_VALUES["VERSA_STATE_PASSPHRASE"]]
COMMIT = secrets.token_hex(20)


def held(token: str | None = FLEET_TOKEN, declared: list[str] | None = None) -> bytes:
    # What the fleet's token root answers to `tofu output -json`: the token and the declaration it was issued for.
    words = list(jev.FLEET_TOKEN_DECLARED) if declared is None else declared
    return json.dumps({"fleet_apply": {"sensitive": True, "type": "object",
                                       "value": {"token": token, "declared": words}}}).encode()


def world_rows() -> dict[str, list[dict]]:
    # The objects the first apply made, one per VERSA_ADOPT row and muse's token, each under its own generated id.
    tunnel = secrets.token_hex(16)
    rows: dict[str, list[dict]] = {"tunnel": [{"id": tunnel, "name": "versa"}], "dns": [], "access_apps": [],
                                   "access_policies": [], "service_tokens": [{"id": secrets.token_hex(16), "name": "muse"}]}
    for _, scope, name, host, _ in jev.VERSA_ADOPT:
        if scope == "dns":
            rows["dns"].append({"id": secrets.token_hex(16), "name": host, "type": "CNAME",
                                "content": f"{tunnel}.cfargotunnel.com"})
        elif scope == "access_apps":
            rows["access_apps"].append({"id": secrets.token_hex(16), "name": name, "domain": host, "type": "self_hosted",
                                        "aud": secrets.token_hex(32)})
        elif scope != "tunnel":
            rows[scope].append({"id": secrets.token_hex(16), "name": name})
    # The undeclared token the world's ssh policy also admits (the second adopt plan's `other`).
    rows["service_tokens"].append({"id": secrets.token_hex(16), "name": "other-" + secrets.token_hex(4)})
    return rows


def ssh_includes(world: dict[str, list[dict]], *names: str) -> list[dict]:
    # The ssh policy's include list as the world has it: one service-token rule per token, by name.
    ids = {row["name"]: row["id"] for row in world["service_tokens"]}
    other = next(name for name in ids if name.startswith("other-"))
    return [{"service_token": {"token_id": ids[other if name == "other" else name]}, "email": None} for name in names]


def world_ids(world: dict[str, list[dict]]) -> dict[str, str]:
    # What each VERSA_ADOPT address is in that world, found as the entry finds it, and muse's token under MUSE.
    found = {MUSE: next(row["id"] for row in world["service_tokens"] if row["name"] == "muse")}
    for address, scope, name, host, _ in jev.VERSA_ADOPT:
        found[address], = [row["id"] for row in world[scope]
                           if (row.get("name") == name if scope in ("tunnel", "service_tokens", "access_policies")
                               else row["name"] == host if scope == "dns"
                               else row["name"] == name and row["domain"] == host)]
    return found


# The adopt's inventories, by the path each is read at.
# The key world_ids gives muse's token under (it is found by name, never adopted).
MUSE = "muse"
ADOPT_PATHS = (("tunnel", "/cfd_tunnel?"), ("dns", "/dns_records?"), ("access_apps", "/access/apps?"),
               ("access_policies", "/access/policies?"), ("service_tokens", "/access/service_tokens?"))


class FleetApi:
    # The fleet token's own GETs (verify, then each route): one status for every route, or one route refused. A paged
    # read (the adopt's inventories) answers that inventory of world, whole, on one page.
    def __init__(self, status: int = 200, refuse: str | None = None, world: dict[str, list[dict]] | None = None) -> None:
        self.status, self.refuse, self.calls = status, refuse, []
        self.world = world_rows() if world is None else world

    def __call__(self, method: str, path: str, token: str, body: object) -> tuple[int, object]:
        self.calls.append((method, path, token))
        assert method == "GET" and body is None and token == FLEET_TOKEN, (method, path)
        if self.refuse is not None and self.refuse in path:
            return self.status, {}
        if "&page=" in path or "?page=" in path:
            scope, = [scope for scope, part in ADOPT_PATHS if part in path]
            rows = self.world[scope]
            return 200, {"success": True, "result": rows,
                         "result_info": {"page": 1, "count": len(rows), "total_count": len(rows)}}
        return 200, {"success": True, "result": {"status": "active"} if path == "/user/tokens/verify" else []}


def credentials() -> bytes:
    return json.dumps({"tunnel_token": TOKEN, "service_token_id": CLIENT_ID, "service_token_value": CLIENT_SECRET}).encode()


def envelope(recipients: tuple[str, ...] = (RECIPIENT,), keys: tuple[str, ...] = jev.VERSA_KEYS,
             data: str = "fixture") -> bytes:
    # The closure sops' own layout (3.13.2): the encrypted age file is the first key of the age list item and the
    # recipient is the second, so the recipient line carries no leading `-`. A fake that wrote `- recipient:` was green
    # on a reading the real output does not produce.
    body = "".join(f"{key}: ENC[AES256_GCM,data:{data}]\n" for key in keys)
    age = "".join("    age:\n        - enc: |\n            -----BEGIN AGE ENCRYPTED FILE-----\n"
                  f"            {data}\n          recipient: {item}\n" for item in recipients)
    return (body + "sops:\n" + age).encode()


def fresh_root() -> Path:
    # Both planes before their first handoff, whatever the checkout holds: the envelopes arrive with their handoffs, so a
    # test that models "nothing sealed yet" removes them from its copy rather than assuming a branch without them.
    root = fixtures.copy_root()
    (root / jev.VERSA_CIPHERTEXT).unlink(missing_ok=True)
    (root / jev.ZONE_READ_CIPHERTEXT).unlink(missing_ok=True)
    jev.set_dev_active(root, False, (jev.VERSA_PLANE,))
    jev.validate_contracts(root)
    return root


def retained_root() -> Path:
    # A previous handoff's envelope and ACTIVE plane, which a failure before the write leaves byte-identical.
    root = fresh_root()
    (root / jev.VERSA_CIPHERTEXT).parent.mkdir(parents=True, exist_ok=True)
    (root / jev.VERSA_CIPHERTEXT).write_bytes(envelope(data="prior"))
    jev.set_dev_active(root, True, (jev.VERSA_PLANE,))
    jev.validate_contracts(root)
    return root


def snapshot(root: Path) -> dict[str, bytes]:
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in jev.repository_files(root)}


class Children:
    # Fake git, OpenTofu and sops. ref is the ls-remote exit; fail names one step that returns non-zero; zone_outputs
    # is one answer per `tofu output -json zone_read`, so a root can be made to answer a value twice or not at all.
    # fleet is the fleet token root's whole output; nth is which occurrence of the failing step fails (the fleet token
    # root's init comes before the versa root's).
    def __init__(self, ref: int = 2, fail: str | None = None, output: bytes | None = None,
                 recipient: str | None = None, plan_exit: int = 0,
                 zone_outputs: list[bytes] | None = None, show: bytes = b"{}", fleet: bytes | None = None,
                 nth: int = 1, stderr: bytes = b"synthetic", state: bytes = b'{"format_version":"1.0"}') -> None:
        # state: what `tofu show -json` of the state answers (none held by default); imports: the import blocks the
        # root's scratch held when each plan ran.
        self.stderr, self.state, self.imports = stderr, state, []
        self.ref, self.fail, self.output, self.recipient = ref, fail, credentials() if output is None else output, recipient
        self.plan_exit, self.show, self.fleet, self.nth = plan_exit, show, held() if fleet is None else fleet, nth
        self.zone_outputs = [] if zone_outputs is None else list(zone_outputs)
        self.calls: list[tuple[list[str], bytes | None, dict[str, str]]] = []

    @staticmethod
    def step(argv: list[str]) -> str:
        return argv[3] if argv[0] == TOOLS["git"] else argv[2] if argv[0] == TOOLS["tofu"] else "sops"

    def __call__(self, argv, input_data, env):
        argv, env = list(argv), dict(env or {})
        self.calls.append((argv, input_data, env))
        assert not any(value in item for value in PRIVATE for item in argv), argv
        assert jev.ROOT_STATE_GIT_TOKEN not in env, "the ref principal reached a non-backend child"
        step = self.step(argv)
        seen = sum(1 for call, _, _ in self.calls if self.step(call) == step)
        code = self.ref if step == "ls-remote" else 1 if step == self.fail and seen == self.nth else 0
        if step == "plan":
            code = self.plan_exit
            imports = Path(argv[1][len("-chdir="):]) / jev.VERSA_IMPORTS_FILE
            self.imports.append(imports.read_text(encoding="utf-8") if imports.is_file() else "")
        name = argv[4] if argv[0] == TOOLS["tofu"] and argv[2] == "output" and len(argv) > 4 else ""
        if step == "output" and len(argv) == 4:
            zone = self.fleet
        elif step == "output" and name != "credentials":
            zone = self.zone_outputs.pop(0) if self.zone_outputs else json.dumps({"token": ZONE_TOKEN}).encode() + b"\n"
        else:
            zone = b""
        body = {"commit-tree": COMMIT.encode() + b"\n", "show": self.state if len(argv) == 4 else self.show,
                "output": self.output if name == "credentials" else zone,
                "sops": envelope((self.recipient or env.get("SOPS_AGE_RECIPIENTS", ""),),
                                 keys=(jev.VERSA_INGRESS_TOKEN,)
                                 if input_data and jev.VERSA_INGRESS_TOKEN.encode() in input_data
                                 else jev.VERSA_KEYS)}.get(step, b"")
        return subprocess.CompletedProcess(argv, code, stdout=body if code == 0 else b"", stderr=self.stderr)

    def steps(self) -> list[str]:
        return [self.step(argv) for argv, _, _ in self.calls]


class Backend:
    # A fake loopback upstream child: its GET reply decides PRESENT/ABSENT/UNKNOWN; stop is recorded.
    # skip: how many GETs answer (204, b"") before reply does (the fleet token root's backend starts first).
    def __init__(self, reply: tuple[int, bytes] = (204, b""), skip: int = 0) -> None:
        self.reply, self.skip, self.spawned, self.gets, self.stopped = reply, skip, [], [], False

    def spawn(self, argv, env):
        self.spawned.append((list(argv), dict(env)))
        backend = self

        class Process:
            def poll(self):
                return None

            def terminate(self):
                backend.stopped = True

            def wait(self, timeout=None):
                return 0

            kill = terminate

        return Process()

    def get(self, url):
        self.gets.append(url)
        return (204, b"") if len(self.gets) <= self.skip else self.reply


def operate(root: Path, children: Children, backend: Backend, values: dict[str, str],
            api: FleetApi | None = None) -> tuple[dict | None, str]:
    progress: dict[str, str] = {}
    result = None
    with fixtures.environment(values):
        try:
            result = jev.versa_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                                    sleep=lambda _: None, api=FleetApi() if api is None else api, progress=progress)
        except jev.EnvsError as exc:
            assert not any(value in str(exc) for value in PRIVATE), str(exc)
    assert not {"import", "destroy", "force-unlock"} & set(children.steps()), children.steps()
    assert not backend.spawned or backend.stopped, "the loopback backend outlived its operation"
    return result, progress["stage"]


def test_apply() -> None:
    # First handoff and a later one, on a missing and an existing state ref: the same converging operation.
    for make, ref in ((fresh_root, 2), (retained_root, 2), (fresh_root, 0), (retained_root, 0)):
        root, children, backend, api = make(), Children(ref=ref), Backend(), FleetApi()
        before = {row["id"]: row for row in jev.load_jsonl(root / jev.ENVIRONMENTS)}
        result, stage = operate(root, children, backend, VALUES, api)
        assert result == {"kind": "envs.versaRootResult.v1", "status": "PASS",
                          "ciphertext": jev.VERSA_CIPHERTEXT.as_posix(), "recipient_count": 1,
                          "target_apply": "NOT_RUN", "client_access": "UNPROVED"}, result
        assert stage == "write"
        created = ["commit-tree", "push"] if ref == 2 else []
        assert children.steps() == ["init", "output", "ls-remote", *created, "init", "show", "plan", "show", "apply",
                                    "output", "sops"], children.steps()
        git = [call for call in children.calls if call[0][0] == TOOLS["git"]]
        url = "https://github.com/roccho-org/envs.git"
        assert git[0][0][1:] == ["-C", str(root), "ls-remote", "--exit-code", url, "refs/heads/tofu-state"]
        if ref == 2:
            assert git[1][0][3:] == ["commit-tree", jev.EMPTY_TREE, "-m", "tofu-state"]
            assert git[2][0][3:] == ["push", "--force-with-lease=refs/heads/tofu-state:", url,
                                     f"{COMMIT}:refs/heads/tofu-state"]
        for _, _, env in git:
            assert set(env) - {"TMPDIR", "LANG", "LC_ALL", "CI"} == {"PATH", "HOME", *jev.STATE_REF_AUTHOR}, sorted(env)
        # Only the backend children hold the ref principal: the fleet token root's state first, then the versa state path.
        fleet_backend, (argv, env) = backend.spawned
        assert fleet_backend[1][jev.ROOT_STATE_GIT_TOKEN] == REF_TOKEN
        assert "state=state%2Fdev-fleet-token.json" in backend.gets[0], backend.gets[0]
        backend.gets.pop(0)
        assert argv[:2] == [TOOLS["terraform_backend_git"], "--address"] and env[jev.ROOT_STATE_GIT_TOKEN] == REF_TOKEN
        assert set(env) - {"TMPDIR", "LANG", "LC_ALL", "CI"} == {"PATH", "HOME", "GIT_USERNAME", jev.ROOT_STATE_GIT_TOKEN}
        assert backend.gets[0].startswith(f"http://{argv[2]}/?type=git&repository=https%3A%2F%2Fgithub.com%2Froccho-org"
                                          "%2Fenvs.git&ref=tofu-state&state=state%2Fdev-versa-cloudflare-v2.json")
        tofu = [call for call in children.calls if call[0][0] == TOOLS["tofu"]]
        # The fleet's token root answers by init and output alone, under its own key and with no Cloudflare token.
        fleet, tofu = tofu[:2], tofu[2:]
        assert [argv[2:4] for argv, _, _ in fleet] == [["init", "-input=false"], ["output", "-json"]], fleet
        assert "-lock=true" in fleet[0][0] and len(fleet[1][0]) == 4
        for _, stdin, env in fleet:
            assert stdin is None and set(env) - {"TMPDIR", "LANG", "LC_ALL", "CI"} == {
                "PATH", "HOME", "TF_ENCRYPTION", "TF_IN_AUTOMATION", "TF_INPUT"}, sorted(env)
            assert env["TF_ENCRYPTION"] == jev.encryption_config(jev.FLEET_TOKEN_ROOT_KEY, VALUES["VERSA_STATE_PASSPHRASE"])
        routes = len(jev.FLEET_TOKEN_ROUTES) + 1
        assert [path for _, path, _ in api.calls[:routes]] == ["/user/tokens/verify", *(
            path.format(account=VALUES["CLOUDFLARE_ACCOUNT_ID"], zone=VALUES["CLOUDFLARE_ZONE_ID"])
            for _, path in jev.FLEET_TOKEN_ROUTES)], api.calls
        # Then the adopt's inventories, one each, read whole.
        assert len(api.calls) == routes + len(ADOPT_PATHS) and all("&page=1" in path for _, path, _ in api.calls[routes:])
        assert tofu[0][0][3:] == ["-input=false", "-no-color", "-lock=true", *jev.root_backend_config(backend.gets[0])]
        assert tofu[1][0][2:] == ["show", "-json"]
        planned = tofu[2][0][-1][len("-out="):]
        assert tofu[2][0][2:] == ["plan", "-input=false", "-no-color", "-lock=true", "-refresh=true", f"-out={planned}"]
        assert tofu[3][0][2:] == ["show", "-json", planned]
        # The apply applies the plan it read, and nothing else.
        assert tofu[4][0][2:] == ["apply", "-input=false", "-no-color", "-lock=true", planned]
        assert tofu[5][0][3:] == ["-json", "credentials"]
        assert not Path(planned).exists() and not (Path(planned).parent / jev.VERSA_IMPORTS_FILE).exists()
        # An empty state: every declared object is imported, each by the id the world has it under.
        ids = world_ids(api.world)
        coordinates = {"account": VALUES["CLOUDFLARE_ACCOUNT_ID"], "zone": VALUES["CLOUDFLARE_ZONE_ID"]}
        assert children.imports == ["\n".join(
            f'import {{\n  to = {address}\n  id = "{template.format(**coordinates, id=ids[address])}"\n}}\n'
            for address, _, _, _, template in jev.VERSA_ADOPT)], children.imports
        for _, stdin, env in tofu:
            assert stdin is None and set(env) - {"TMPDIR", "LANG", "LC_ALL", "CI"} == {
                "PATH", "HOME", "CLOUDFLARE_API_TOKEN", "TF_ENCRYPTION", "TF_VAR_account_id", "TF_VAR_zone_id",
                "TF_VAR_access_emails", "TF_VAR_service_token_duration", "TF_VAR_muse_token_id", "TF_IN_AUTOMATION",
                "TF_INPUT"}, sorted(env)
            assert env["TF_VAR_muse_token_id"] == ids[MUSE]
            assert env["TF_ENCRYPTION"] == jev.encryption_config("k0", VALUES["VERSA_STATE_PASSPHRASE"])
            assert env["CLOUDFLARE_API_TOKEN"] == FLEET_TOKEN
            assert env["TF_VAR_access_emails"] == json.dumps([OWNER])
            # The shared coordinates and the own token lifetime reach OpenTofu under their native names, from one name.
            assert (env["TF_VAR_account_id"], env["TF_VAR_zone_id"], env["TF_VAR_service_token_duration"]) == (
                VALUES["CLOUDFLARE_ACCOUNT_ID"], VALUES["CLOUDFLARE_ZONE_ID"], VALUES["VERSA_SERVICE_TOKEN_DURATION"])
        (_, stdin, env), = [call for call in children.calls if call[0][0] == TOOLS["sops"]]
        assert set(env) <= {"HOME", "TMPDIR", "LANG", "LC_ALL", "CI", "PATH", "SOPS_AGE_RECIPIENTS"}
        assert env["SOPS_AGE_RECIPIENTS"] == RECIPIENT
        assert json.loads(stdin) == dict(zip(jev.VERSA_KEYS, (TOKEN, CLIENT_ID, CLIENT_SECRET)))
        assert (root / jev.VERSA_CIPHERTEXT).read_bytes() == envelope()
        after = {row["id"]: row for row in jev.load_jsonl(root / jev.ENVIRONMENTS)}
        assert after.pop(jev.VERSA_PLANE)["migration_state"] == "ACTIVE" and before.pop(jev.VERSA_PLANE) and after == before
        assert not any(value.encode() in data for value in PRIVATE for data in snapshot(root).values())
        assert not any(value in json.dumps(result) for value in PRIVATE)


def test_plan() -> None:
    # The plan says what an apply would change and writes nothing: no git child (no state ref made or pushed), no lock
    # (init and plan with -lock=false), no apply, no output, no seal, the tree byte-identical, and the plan file gone.
    # Its receipt is addresses, actions and attribute names: a value before or after (a secret among them) never.
    planned = {"resource_changes": [
        # A change nested in the tunnel's config is its leaf's path: only versa-base's service moves, the rules around it
        # (and the access block under it) do not, and an id unknown until the apply is its own leaf (N1).
        {"address": "cloudflare_zero_trust_tunnel_cloudflared_config.versa", "change": {
            "actions": ["update"],
            "before": {"account_id": VALUES["CLOUDFLARE_ACCOUNT_ID"], "config": {"ingress": [
                {"hostname": "versa-ssh.example", "service": "ssh://127.0.0.1:22"},
                {"hostname": "versa-base.example", "service": "http://127.0.0.1:7824",
                 "origin_request": {"access": {"required": True, "aud_tag": ["aud"]}}},
                {"service": "http_status:404"}]}},
            "after": {"account_id": VALUES["CLOUDFLARE_ACCOUNT_ID"], "config": {"ingress": [
                {"hostname": "versa-ssh.example", "service": "ssh://127.0.0.1:22"},
                {"hostname": "versa-base.example", "service": "unix:/run/atlas-tunnel/tunnel.sock",
                 "origin_request": {"access": {"required": True, "aud_tag": ["aud"]}}},
                {"service": "http_status:404"}]}},
            "after_unknown": {"config": {"ingress": [{}, {}, {"id": True}]}}}},
        # A sensitive value nested in a block: its path, never its value.
        {"address": "cloudflare_zero_trust_tunnel_cloudflared.versa", "change": {
            "actions": ["update"], "before": {"secret": {"value": CLIENT_SECRET}}, "after": {"secret": {"value": TOKEN}},
            "before_sensitive": {"secret": {"value": True}}, "after_sensitive": {"secret": {"value": True}}}},
        {"address": "cloudflare_zero_trust_access_service_token.muse", "change": {
            "actions": ["delete", "create"], "before": {"client_secret": CLIENT_SECRET, "name": "muse"},
            "after": {"client_secret": None, "name": "muse"}, "after_unknown": {"client_secret": True}}},
        {"address": 'cloudflare_dns_record.this["versa-base"]', "change": {"actions": ["no-op"], "before": {}, "after": {}}},
    ]}
    for make, ref in ((retained_root, 0), (fresh_root, 2)):
        root, children, backend = make(), Children(ref=ref, show=json.dumps(planned).encode()), Backend()
        before = snapshot(root)
        progress: dict[str, str] = {}
        with fixtures.environment(VALUES):
            result = jev.versa_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                                    sleep=lambda _: None, api=FleetApi(), progress=progress, plan=True)
        # While the adopt runs, none of these three is a change it admits (another leaf, a secret's, a replace), so the
        # receipt is RED and names them; the plan still says everything it found.
        refused = ["cloudflare_zero_trust_tunnel_cloudflared_config.versa", "cloudflare_zero_trust_tunnel_cloudflared.versa",
                   "cloudflare_zero_trust_access_service_token.muse"]
        assert result == {"kind": "envs.versaRootPlan.v1", "status": "RED", "writes": "NONE", "changes": [
            {"address": "cloudflare_zero_trust_tunnel_cloudflared_config.versa", "actions": ["update"],
             "attributes": ["config.ingress[1].service", "config.ingress[2].id"], "import": False,
             "kinds": {"config.ingress[1].service": "changed", "config.ingress[2].id": "computed"}},
            {"address": "cloudflare_zero_trust_tunnel_cloudflared.versa", "actions": ["update"], "attributes": ["secret.value"],
             "import": False, "kinds": {"secret.value": "changed"}},
            {"address": "cloudflare_zero_trust_access_service_token.muse", "actions": ["delete", "create"],
             "attributes": ["client_secret"], "import": False, "kinds": {"client_secret": "computed"}}],
            "adopt": {"imports": len(jev.VERSA_ADOPT), "refused": refused}}, result
        assert children.steps() == ["init", "output", "init", "show", "plan", "show"], children.steps()
        tofu = [argv[2:] for argv, _, _ in children.calls]
        # The fleet token root's init takes no lock either, and its output is the whole state's, read and not planned.
        assert tofu[0][:4] == ["init", "-input=false", "-no-color", "-lock=false"] and tofu[1] == ["output", "-json"], tofu
        assert children.calls[2][2]["CLOUDFLARE_API_TOKEN"] == FLEET_TOKEN
        tofu = tofu[2:]
        assert tofu[0][:4] == ["init", "-input=false", "-no-color", "-lock=false"], tofu[0]
        assert tofu[1] == ["show", "-json"], tofu[1]
        tofu = [tofu[0], *tofu[2:]]
        assert tofu[1][:5] == ["plan", "-input=false", "-no-color", "-lock=false", "-refresh=true"] and len(tofu[1]) == 6
        assert tofu[1][5].startswith("-out=") and tofu[2] == ["show", "-json", tofu[1][5][len("-out="):]]
        assert not Path(tofu[1][5][len("-out="):]).exists(), "the plan file outlived the entry"
        assert not (Path(tofu[1][5][len("-out="):]).parent / jev.VERSA_IMPORTS_FILE).exists()
        assert len(children.imports) == 1 and children.imports[0].count("import {") == len(jev.VERSA_ADOPT)
        assert not any("-auto-approve" in argv or "apply" in argv for argv in tofu), tofu
        assert backend.stopped and snapshot(root) == before, "a plan wrote to the tree"
        assert not any(value in json.dumps(result) for value in (*PRIVATE, CLIENT_SECRET, TOKEN, "7824", "tunnel.sock"))
    # Without plan the same entry applies (test_apply): the choice is the caller's, and the default is the apply's
    # entry only when the dispatch names it (the workflow's choice, checks/repository.py).
    # A plan whose action is not one of the closed ones, or whose attribute name is not a name, is refused at show.
    for bad in ({"resource_changes": [{"address": "a.b", "change": {"actions": ["forget"]}}]},
                {"resource_changes": [{"address": "a.b", "change": {"actions": ["update"], "before": {"x y": 1}, "after": {}}}]},
                {"resource_changes": [{"address": "a.b", "change": {"actions": ["update"], "before": {"m": {"x@example.invalid": 1}},
                                                                    "after": {"m": {}}}}]},
                {"resource_changes": [{"address": "a.b[\"x@example.invalid\"]", "change": {"actions": ["update"]}}]}):
        root, children, backend = retained_root(), Children(ref=0, show=json.dumps(bad).encode()), Backend()
        progress = {}
        with fixtures.environment(VALUES):
            try:
                jev.versa_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                               sleep=lambda _: None, api=FleetApi(), progress=progress, plan=True)
            except jev.EnvsError:
                pass
            else:
                raise AssertionError(f"a plan that is not closed was accepted: {bad}")
        assert progress["stage"] == "show" and backend.stopped, progress


def adopted_plan(world: dict[str, list[dict]], extra: list[dict] | None = None, leaf: str = "service") -> bytes:
    # The plan of a first adopting run: every address imported and unchanged, but the tunnel's configuration, whose
    # versa-base rule (ingress[1], in the order the world serves) moves its origin, and the provider fills in the three
    # leaves it computes; the import ids are the world's, so a receipt that kept one would show.
    ids = world_ids(world)
    changes = []
    for address, *_ in jev.VERSA_ADOPT:
        change = {"actions": ["no-op"], "before": {"id": ids[address]}, "after": {"id": ids[address]},
                  "importing": {"id": f"{VALUES['CLOUDFLARE_ACCOUNT_ID']}/{ids[address]}"}}
        if address == "cloudflare_zero_trust_tunnel_cloudflared_config.versa":
            rules = [{"service": "ssh://127.0.0.1:22"}, {"service": "x"}, {"service": "http://127.0.0.1:2280"}]
            moved = [dict(rule) for rule in rules]
            moved[1][leaf] = "unix:/run/atlas-tunnel/tunnel.sock"
            before = {"config": {"ingress": rules}, "created_at": "t", "source": "cloudflare", "version": 3}
            change.update(actions=["update"], before=before, after={"config": {"ingress": moved}},
                          after_unknown={"created_at": True, "source": True, "version": True})
        if address == "cloudflare_zero_trust_access_policy.ssh":
            # Kept as the world has it (ignore_changes): the undeclared token, then muse.
            include = ssh_includes(world, "other", "muse")
            change.update(before={"id": ids[address], "include": include}, after={"id": ids[address], "include": include})
        changes.append({"address": address, "change": change})
    return json.dumps({"resource_changes": [*changes, *(extra or [])]}).encode()


def held_state(world: dict[str, list[dict]], addresses: list[str], moved: str | None = None) -> bytes:
    # `tofu show -json` of a state that holds these addresses; `moved` holds its object under another id.
    ids = world_ids(world)
    resources = []
    for address in addresses:
        kind = address.split(".", 1)[0]
        value = secrets.token_hex(16) if address == moved else ids[address]
        values = {"tunnel_id": value} if kind == "cloudflare_zero_trust_tunnel_cloudflared_config" else {"id": value}
        resources.append({"address": address, "mode": "managed", "type": kind, "values": values})
    resources.append({"address": "data.cloudflare_zero_trust_tunnel_cloudflared_token.versa", "mode": "data",
                      "type": "cloudflare_zero_trust_tunnel_cloudflared_token", "values": {"token": TOKEN}})
    return json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": resources}}}).encode()


def adopt_run(root: Path, children: Children, api: FleetApi, plan: bool = False) -> tuple[dict | None, dict[str, str]]:
    backend, progress, result = Backend(), {}, None
    with fixtures.environment(VALUES):
        try:
            result = jev.versa_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                                    sleep=lambda _: None, api=api, progress=progress, plan=plan)
        except jev.EnvsError as exc:
            assert not any(value in str(exc) for value in PRIVATE), str(exc)
    assert backend.stopped, "the loopback backend outlived its operation"
    return result, progress


def test_adopt() -> None:
    addresses = [row[0] for row in jev.VERSA_ADOPT]
    # The adopt's addresses are exactly what the root declares: each resource block, each record's name from its locals
    # and each rent application's key.
    module = jev.source_module("versa_ingress_read")
    source = (ROOT / jev.VERSA_CONFIG).read_text(encoding="utf-8")
    blocks = re.findall(r'(?m)^resource "([a-z_]+)" "([a-z_]+)" \{', source)
    hosts = module.ingress_names(source)
    expected = []
    for kind, name in blocks:
        if (kind, name) == ("cloudflare_dns_record", "versa"):
            expected += [f'{kind}.{name}["{host}"]' for host in hosts]
        elif (kind, name) == ("cloudflare_zero_trust_access_application", "rent"):
            expected += [f'{kind}.{name}["{key}"]' for key in ("oci", "sandbox")]
        else:
            expected.append(f"{kind}.{name}")
    assert sorted(addresses) == sorted(expected) and len(addresses) == len(set(addresses)), (addresses, expected)
    # muse's token is neither adopted nor read by the root: its id is an input the entry finds.
    assert "cloudflare_zero_trust_access_service_token" not in source and 'variable "muse_token_id"' in source
    for _, scope, name, host, _ in jev.VERSA_ADOPT:
        assert host == "" or host in hosts, host
        assert name == "" or f'"{name}"' in source or (name.startswith("rent-") and '"rent-${each.key}"' in source), name
    # The admitted plan: every import unchanged, versa-base's origin moved. The apply applies that plan; the muse token,
    # read and never managed, has no secret in the state, so nothing is sealed and the envelope a handoff left stays byte for byte.
    for secret in (None, ""):
        root, api = retained_root(), FleetApi()
        before = snapshot(root)
        output = json.dumps({"tunnel_token": TOKEN, "service_token_id": CLIENT_ID, "service_token_value": secret}).encode()
        children = Children(ref=0, show=adopted_plan(api.world), output=output)
        result, progress = adopt_run(root, children, api)
        assert result == {"kind": "envs.versaRootResult.v1", "status": "PASS", "ciphertext": "KEPT", "recipient_count": 0,
                          "target_apply": "NOT_RUN", "client_access": "UNPROVED"}, (result, progress)
        assert progress["stage"] == "kept" and snapshot(root) == before, "an adopt resealed or wrote"
        assert children.steps() == [*TOOK, "ls-remote", "init", *PLANNED, "apply", "output"], children.steps()
    # The same plan, read: PASS, each import named as one, and no id anywhere in the receipt.
    root, api = retained_root(), FleetApi()
    children = Children(ref=0, show=adopted_plan(api.world))
    result, progress = adopt_run(root, children, api, plan=True)
    assert result is not None and result["status"] == "PASS" and result["adopt"] == {
        "imports": len(addresses), "refused": []}, result
    assert [row["import"] for row in result["changes"]] == [True] * len(addresses)
    assert [row["attributes"] for row in result["changes"]
            if row["actions"] == ["update"]] == [["config.ingress[1].service", "created_at", "source", "version"]], result
    update, = [row for row in result["changes"] if row["actions"] == ["update"]]
    assert update["kinds"] == {"config.ingress[1].service": "changed", "created_at": "computed", "source": "computed",
                               "version": "computed"}, update
    ids = list(world_ids(api.world).values())
    for text in (json.dumps(result), json.dumps(progress)):
        assert not any(value in text for value in (*ids, VALUES["CLOUDFLARE_ACCOUNT_ID"], VALUES["CLOUDFLARE_ZONE_ID"]))
    # A plan with anything else is refused before the apply: a leaf other than the origin, a create, a replace, an
    # address the adopt does not know. Nothing is applied, sealed or written.
    extra = {"address": "cloudflare_zero_trust_access_application.extra",
             "change": {"actions": ["create"], "before": None, "after": {"name": "x"}}}
    replace = {"address": "cloudflare_zero_trust_access_service_token.muse",
               "change": {"actions": ["delete", "create"], "before": {"name": "muse"}, "after": {"name": "muse"}}}
    for show, address in ((adopted_plan(world_rows(), leaf="hostname"), "cloudflare_zero_trust_tunnel_cloudflared_config.versa"),
                          (None, "cloudflare_zero_trust_access_application.extra"),
                          (None, "cloudflare_zero_trust_access_service_token.muse")):
        root, api = retained_root(), FleetApi()
        before = snapshot(root)
        if show is None:
            # muse's token is read, not adopted: a plan that manages it at all (here, replacing it) is refused.
            show = adopted_plan(api.world, [extra] if address.endswith("extra") else [replace])
        children = Children(ref=0, show=show)
        result, progress = adopt_run(root, children, api)
        assert result is None and progress["stage"] == "refuse" and progress["reason"] == f"change {address}", progress
        assert children.steps() == [*TOOK, "ls-remote", "init", *PLANNED], children.steps()
        assert snapshot(root) == before
        result, _ = adopt_run(retained_root(), Children(ref=0, show=show), FleetApi(world=api.world), plan=True)
        assert result is not None and result["status"] == "RED" and address in result["adopt"]["refused"], result
    # A leaf the adopt lets the provider compute is refused when it is a change instead: `source` moving to another value
    # is not `source` filled in after the import.
    world = world_rows()
    plan = json.loads(adopted_plan(world))
    config, = [item for item in plan["resource_changes"]
               if item["address"] == "cloudflare_zero_trust_tunnel_cloudflared_config.versa"]
    config["change"]["after"]["source"] = "local"
    del config["change"]["after_unknown"]["source"]
    result, _ = adopt_run(retained_root(), Children(ref=0, show=json.dumps(plan).encode()), FleetApi(world=world),
                          plan=True)
    assert result is not None and result["adopt"]["refused"] == [config["address"]], result
    row, = [row for row in result["changes"] if row["address"] == config["address"]]
    assert row["kinds"]["source"] == "changed", row
    # The ssh policy's includes as the world has them, one closed word each and never a name or an id: muse, rent's own
    # token (its root's locals name), a fleet terminal's, one of another name, one the account no longer has, and a rule
    # that is not a service token. The policy is refused all the same: the adopt drops nothing.
    world = world_rows()
    muse = world_ids(world)[MUSE]
    rent, fleet, other, gone = (secrets.token_hex(16) for _ in range(4))
    # Of another name: expired a day ago, last seen an hour ago (two closed facts, never the times).
    hour = 3600
    stamp = lambda seconds: datetime.fromtimestamp(time.time() + seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    world["service_tokens"] += [{"id": rent, "name": "windows-rent-ssh"}, {"id": fleet, "name": "fleet-a1"},
                                {"id": other, "name": "someone-" + secrets.token_hex(4),
                                 "expires_at": stamp(-24 * hour), "last_seen_at": stamp(-hour)}]
    include = [{"service_token": {"token_id": value}, "email": None} for value in (rent, muse, fleet, other, gone)]
    policy = {"address": "cloudflare_zero_trust_access_policy.ssh", "change": {
        "actions": ["update"], "before": {"include": [*include, {"service_token": None, "email": {"email": "x"}}]},
        "after": {"include": [{"service_token": {"token_id": muse}, "email": None}]},
        "importing": {"id": "x"}}}
    plan = json.loads(adopted_plan(world))
    plan["resource_changes"] = [policy if item["address"] == policy["address"] else item
                                for item in plan["resource_changes"]]
    result, _ = adopt_run(retained_root(), Children(ref=0, show=json.dumps(plan).encode()), FleetApi(world=world),
                          plan=True)
    row, = [row for row in result["changes"] if row["address"] == policy["address"]]
    assert row["includes"] == ["rent", "muse", "fleet", "other", "gone", "not_token"], row
    assert row["include_facts"] == [{"expired": None, "seen_recently": None}, None,
                                    {"expired": None, "seen_recently": None},
                                    {"expired": True, "seen_recently": True}, None, None], row
    assert result["adopt"]["refused"] == [policy["address"]], result
    assert not any(value in json.dumps(result) for value in (rent, muse, fleet, other, gone, "windows-rent-ssh", "fleet-a1",
                                                              world["service_tokens"][-1]["expires_at"][:10]))
    # The ssh policy is kept as the world has it only while that is the list the adopt read: the undeclared token, then
    # muse. Any other list (one more, one less, another order) is refused, so nothing is adopted unread.
    world = world_rows()
    for names, admitted in ((("other", "muse"), True), (("muse",), False), (("muse", "other"), False),
                            (("other", "other", "muse"), False)):
        plan = json.loads(adopted_plan(world))
        for item in plan["resource_changes"]:
            if item["address"] == "cloudflare_zero_trust_access_policy.ssh":
                item["change"]["before"]["include"] = item["change"]["after"]["include"] = ssh_includes(world, *names)
        result, _ = adopt_run(retained_root(), Children(ref=0, show=json.dumps(plan).encode()), FleetApi(world=world),
                              plan=True)
        assert result is not None and (result["adopt"]["refused"] == []) == admitted, (names, result["adopt"])
        assert result["status"] == ("PASS" if admitted else "RED"), (names, result["status"])
    # A state that holds some of the objects already (an adopt that stopped half way): only the others get a block, and
    # one the state holds under another id than the world's is refused before any plan.
    world = world_rows()
    for count in (1, 7, len(addresses)):
        children = Children(ref=0, state=held_state(world, addresses[:count]), show=b"{}")
        result, progress = adopt_run(retained_root(), children, FleetApi(world=world), plan=True)
        assert result is not None and result["adopt"] == {"imports": len(addresses) - count, "refused": []}, result
        assert children.imports[0].count("import {") == len(addresses) - count
        assert not any(f"to = {address}\n" in children.imports[0] for address in addresses[:count])
    for address in (addresses[0], addresses[5], addresses[-1]):
        children = Children(ref=0, state=held_state(world, addresses, moved=address))
        result, progress = adopt_run(retained_root(), children, FleetApi(world=world))
        assert result is None and (progress["stage"], progress["reason"]) == ("adopt", f"moved {address}"), progress
        assert children.steps() == [*TOOK, "ls-remote", "init", "show"], children.steps()
    # The world: a declared object it lacks is missing, two that answer to it are ambiguous (a fleet policy of the same
    # name among them), and a name that only contains the declared one is not it. Each stops before any plan.
    def changed(edit) -> dict[str, list[dict]]:
        value = world_rows()
        edit(value)
        return value
    cases = (
        (lambda w: w["dns"].pop(1), "missing", 'cloudflare_dns_record.versa["ssh-relay.roccho.com"]'),
        (lambda w: w["tunnel"].append({"id": secrets.token_hex(16), "name": "versa"}), "ambiguous",
         "cloudflare_zero_trust_tunnel_cloudflared.versa"),
        (lambda w: w["tunnel"].__setitem__(0, {**w["tunnel"][0], "deleted_at": "2026-01-01T00:00:00Z"}), "missing",
         "cloudflare_zero_trust_tunnel_cloudflared.versa"),
        (lambda w: w["access_policies"].append({"id": secrets.token_hex(16), "name": "versa-ssh"}), "ambiguous",
         "cloudflare_zero_trust_access_policy.ssh"),
        (lambda w: w["access_apps"].append({**w["access_apps"][-1], "id": secrets.token_hex(16)}), "ambiguous",
         "cloudflare_zero_trust_access_application.http"),
        (lambda w: w["access_apps"].__setitem__(0, {**w["access_apps"][0], "id": "not/an id"}), "identifier",
         "cloudflare_zero_trust_access_application.ssh"),
    )
    for edit, reason, address in cases:
        for plan in (False, True):
            children = Children(ref=0)
            result, progress = adopt_run(retained_root(), children, FleetApi(world=changed(edit)), plan=plan)
            assert result is None and (progress["stage"], progress["reason"]) == ("adopt", f"{reason} {address}"), \
                (reason, address, progress)
            assert children.steps() == [*TOOK, *([] if plan else ["ls-remote"]), "init", "show"], children.steps()
            assert not children.imports
    # muse's token, found by name for its id (never adopted): none, one only containing the name, two, or a malformed id
    # stop at muse before any scratch backend, init or plan, in both modes.
    for edit, reason in ((lambda w: w["service_tokens"].clear(), "missing"),
                         (lambda w: w["service_tokens"].__setitem__(0, {**w["service_tokens"][0], "name": "muse-old"}), "missing"),
                         (lambda w: w["service_tokens"].append({"id": secrets.token_hex(16), "name": "muse"}), "ambiguous"),
                         (lambda w: w["service_tokens"].__setitem__(0, {**w["service_tokens"][0], "id": "not/an id"}), "identifier")):
        for plan in (False, True):
            children = Children(ref=0)
            result, progress = adopt_run(retained_root(), children, FleetApi(world=changed(edit)), plan=plan)
            assert result is None and (progress["stage"], progress["reason"]) == ("muse", reason), (reason, progress)
            assert children.steps() == [*TOOK], children.steps()


def test_emails() -> None:
    # One email or several (comma, LF or CRLF separated, blanks trimmed) reach OpenTofu as one JSON list, in order.
    for label, (raw, expected) in LISTS.items():
        root, children, backend = fresh_root(), Children(ref=0), Backend()
        result, stage = operate(root, children, backend, {**VALUES, "VERSA_ACCESS_EMAILS": raw})
        assert result is not None and result["status"] == "PASS" and stage == "write", (label, stage)
        tofu = [env for argv, _, env in children.calls if argv[0] == TOOLS["tofu"] and "TF_VAR_access_emails" in env]
        assert len(tofu) == 6 and all(env["TF_VAR_access_emails"] == json.dumps(expected) for env in tofu), label
        assert json.loads(tofu[0]["TF_VAR_access_emails"]) == expected, label
        assert not any(value.encode() in data for value in [raw, *expected] for data in snapshot(root).values()), label
    # Empty lists, empty entries (a stray comma, a blank line, a trailing newline), invalid addresses and duplicates
    # (case-insensitive) are RED at gate before any child, and the message names no entry.
    guest = INVITED[1]
    for raw in ("", " ", ",", "\n", f"{OWNER},", f",{OWNER}", f"{OWNER},,{guest}", f"{OWNER}\n", f"{OWNER}\n\n{guest}",
                f"{OWNER}, ,{guest}", f"{OWNER}\r\n", "owner@versa", "owner versa@x.invalid", "a@b@versa.invalid",
                "@versa.invalid", "owner@", "owner@.invalid", "owner@versa..invalid", "own\x01er@versa.invalid",
                f"{OWNER}\r{guest}", f"{OWNER};{guest}", f"{OWNER},{guest},{OWNER}", f"{OWNER},{OWNER.upper()}"):
        root, children, backend = fresh_root(), Children(), Backend()
        before = snapshot(root)
        assert operate(root, children, backend, {**VALUES, "VERSA_ACCESS_EMAILS": raw}) == (None, "gate"), repr(raw)
        assert not children.calls and not backend.spawned and snapshot(root) == before, repr(raw)
        try:
            jev.versa_access_emails(raw)
        except jev.EnvsError as exc:
            assert not any(value in str(exc) for value in (OWNER, guest)) and (raw.strip() == "" or raw not in str(exc))
        else:
            raise AssertionError(f"accepted {raw!r}")
    # One invited address of the list in a tracked file is RED at gate, although the whole Secret is nowhere in Git.
    for leaked in INVITED:
        for raw in (LISTS["comma"][0], LISTS["lf"][0]):
            root, children, backend = fresh_root(), Children(), Backend()
            (root / "contracts/note.txt").write_text(f"invite {leaked}\n")
            assert raw.encode() not in (root / "contracts/note.txt").read_bytes()
            assert operate(root, children, backend, {**VALUES, "VERSA_ACCESS_EMAILS": raw}) == (None, "gate")
            assert not children.calls and not backend.spawned
            try:
                jev.reject_live_values(root, jev.VERSA_EMAILS, [raw, *jev.versa_access_emails(raw)])
            except jev.EnvsError as exc:
                assert leaked not in str(exc) and "contracts/note.txt" in str(exc)
            else:
                raise AssertionError("an invited email stored in Git was accepted")


# What every run takes first: the fleet token root's init and output. After the versa root's init: its state read, the
# saved plan and that plan read back.
TOOK = ["init", "output"]
PLANNED = ["show", "plan", "show"]


def test_red() -> None:
    # Every refusal names its stage, stops the backend it started and leaves envelope and plane state unchanged.
    cases = (
        ({"VERSA_ACCESS_EMAILS": ""}, Children(), Backend(), "gate", []),
        ({"VERSA_ACCESS_EMAILS": f"{OWNER},"}, Children(), Backend(), "gate", []),
        ({"VERSA_ACCESS_EMAILS": "owner@versa"}, Children(), Backend(), "gate", []),
        ({"VERSA_ACCESS_EMAILS": f"{OWNER}\n{OWNER}"}, Children(), Backend(), "gate", []),
        ({"VERSA_STATE_PASSPHRASE": "z" * 64}, Children(), Backend(), "gate", []),
        ({"VERSA_HANDOFF_AGE_RECIPIENT": RECIPIENT + "," + RECIPIENT}, Children(), Backend(), "gate", []),
        ({jev.ROOT_STATE_GIT_TOKEN: ""}, Children(), Backend(), "gate", []),
        # The fleet's apply token: its state's backend, init and output, then the token itself, each stop before the
        # versa root is touched (no state ref, no lock, nothing sealed).
        ({}, Children(), Backend((500, b"")), "token_backend", []),
        ({}, Children(fail="init"), Backend(), "token_init", ["init"]),
        ({}, Children(fleet=b"{}"), Backend(), "token", ["init", "output"]),
        ({}, Children(fleet=held(token=None)), Backend(), "token", ["init", "output"]),
        ({}, Children(fleet=held(declared=list(jev.FLEET_TOKEN_DECLARED)[:-1])), Backend(), "token", ["init", "output"]),
        ({}, Children(ref=128), Backend(), "state_ref", [*TOOK, "ls-remote"]),
        ({}, Children(fail="push"), Backend(), "state_ref", [*TOOK, "ls-remote", "commit-tree", "push"]),
        ({}, Children(), Backend((500, b""), skip=1), "backend", [*TOOK, "ls-remote", "commit-tree", "push"]),
        ({}, Children(ref=0, fail="init", nth=2), Backend(), "init", [*TOOK, "ls-remote", "init"]),
        # A held lock (or any apply failure) refuses; nothing is unlocked or retried.
        ({}, Children(ref=0, fail="show"), Backend(), "state", [*TOOK, "ls-remote", "init", "show"]),
        ({}, Children(ref=0, plan_exit=1), Backend(), "plan", [*TOOK, "ls-remote", "init", "show", "plan"]),
        ({}, Children(ref=0, fail="show", nth=2), Backend(), "show", [*TOOK, "ls-remote", "init", "show", "plan", "show"]),
        ({}, Children(ref=0, fail="apply"), Backend(), "apply", [*TOOK, "ls-remote", "init", *PLANNED, "apply"]),
        ({}, Children(ref=0, output=b'{"tunnel_token":"x"}'), Backend(), "output",
         [*TOOK, "ls-remote", "init", *PLANNED, "apply", "output"]),
        ({}, Children(ref=0, fail="sops"), Backend(), "seal", [*TOOK, "ls-remote", "init", *PLANNED, "apply", "output", "sops"]),
        ({}, Children(ref=0, recipient=fixtures.OCI_OTHER), Backend(), "seal",
         [*TOOK, "ls-remote", "init", *PLANNED, "apply", "output", "sops"]),
    )
    for make in (fresh_root, retained_root):
        for overrides, children, backend, stage, steps in cases:
            root = make()
            before = snapshot(root)
            children.calls.clear()
            backend.spawned.clear()
            backend.gets.clear()
            backend.stopped = False
            result, actual = operate(root, children, backend, {**VALUES, **overrides})
            assert result is None and actual == stage and children.steps() == steps, (stage, actual, children.steps())
            assert snapshot(root) == before, f"a refusal at {stage} changed a data file"
    # A token a route refuses stops the run at that route's closed reason, for the apply and for the plan alike.
    for route, status in (("verify", 401), ("access/service_tokens", 403), ("dns_records", 404)):
        for plan in (False, True):
            root, children, backend = retained_root(), Children(ref=0), Backend()
            before = snapshot(root)
            progress: dict[str, str] = {}
            with fixtures.environment(VALUES):
                try:
                    jev.versa_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                                   sleep=lambda _: None, api=FleetApi(status, route), progress=progress, plan=plan)
                except jev.EnvsError:
                    pass
                else:
                    raise AssertionError(f"a token refused at {route} was used")
            label = {"verify": "verify", "access/service_tokens": "service_tokens", "dns_records": "dns"}[route]
            assert progress["stage"] == f"cloudflare_{label}_{jev.ROOT_CLOUDFLARE_HTTP[status]}", progress
            assert children.steps() == TOOK and backend.stopped and snapshot(root) == before, children.steps()


def test_contract() -> None:
    # The plane is ACTIVE exactly with its one-recipient envelope; a Variable value in Git is RED before any child.
    def red(mutate) -> None:
        root = fresh_root()
        mutate(root)
        try:
            jev.validate_contracts(root)
        except jev.EnvsError:
            return
        raise AssertionError("an invalid versa plane state was accepted")

    red(lambda root: (root / jev.VERSA_CIPHERTEXT).write_bytes(envelope()))
    red(lambda root: jev.set_dev_active(root, True, (jev.VERSA_PLANE,)))
    for data in (envelope((RECIPIENT, fixtures.OCI_OTHER)), envelope(keys=jev.VERSA_KEYS[:2]),
                 envelope(keys=(*jev.VERSA_KEYS, "EXTRA"))):
        red(lambda root, data=data: ((root / jev.VERSA_CIPHERTEXT).write_bytes(data),
                                     jev.set_dev_active(root, True, (jev.VERSA_PLANE,))))
    root = fresh_root()
    (root / "contracts/note.txt").write_text(VALUES["VERSA_HANDOFF_AGE_RECIPIENT"])
    children, backend = Children(), Backend()
    assert operate(root, children, backend, VALUES) == (None, "gate") and not children.calls and not backend.spawned
    # The lifetime is a non-secret policy in a closed shape (duration_hours): the shape is checked, and the same number
    # anywhere in the tree (the fleet's settings, a fixture, a note) is not a stored value.
    root = fresh_root()
    (root / "contracts/note.txt").write_text(VALUES["VERSA_SERVICE_TOKEN_DURATION"])
    with fixtures.environment(VALUES):
        jev.gate(root, jev.validate_contracts(root), jev.VERSA_PLANE)
    for bad in ("0h", "8760", "8760h ", "1d", "87600000h"):
        progress: dict[str, str] = {}
        with fixtures.environment({**VALUES, "VERSA_SERVICE_TOKEN_DURATION": bad}):
            try:
                jev.gate(root, jev.validate_contracts(root), jev.VERSA_PLANE, progress=progress)
            except jev.EnvsError:
                pass
            else:
                raise AssertionError(f"a lifetime outside the closed shape was accepted: {bad!r}")
        assert (progress["input"], progress["reason"]) == ("VERSA_SERVICE_TOKEN_DURATION", "shape"), (bad, progress)
    # The versa account may be the Workers target's public account, which source already names.
    with fixtures.environment({**VALUES, "CLOUDFLARE_ACCOUNT_ID": jev.WORKER_GO_TARGET["account_id"]}):
        jev.gate(fresh_root(), jev.validate_contracts(fresh_root()), jev.VERSA_PLANE)


# R1-min: the versa root reads the two shared dev-projection coordinates under their one name; their retired VERSA_
# copies must not be read.
SHARED = {"CLOUDFLARE_ACCOUNT_ID": "VERSA_CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_ZONE_ID": "VERSA_CLOUDFLARE_ZONE_ID"}
# The service token lifetime is a per-token security policy and stays versa's own Variable; a would-be shared
# CLOUDFLARE_ promotion of it must not be read.
OWN = {"VERSA_SERVICE_TOKEN_DURATION": "CLOUDFLARE_SERVICE_TOKEN_DURATION"}
NATIVE = {"CLOUDFLARE_ACCOUNT_ID": "TF_VAR_account_id", "CLOUDFLARE_ZONE_ID": "TF_VAR_zone_id",
          "VERSA_SERVICE_TOKEN_DURATION": "TF_VAR_service_token_duration"}


class ZoneApi:
    # The two GETs the read takes, answered from one page each: the scope check the issuing entry runs before sealing.
    def __init__(self, status: int = 200) -> None:
        self.status, self.paths = status, []

    def __call__(self, method: str, path: str, token: str, body: object) -> tuple[int, object]:
        assert method == "GET" and token.startswith("cf-"), (method, token[:4])
        self.paths.append(path.split("?")[0])
        if self.status != 200:
            return self.status, {"success": False, "errors": [{"code": 9109}]}
        # One empty page: the shape the read's inventory expects, and nothing to compare.
        return 200, {"success": True, "result": [], "result_info": {"page": 1, "count": 0, "total_count": 0}}


def operate_zone(root: Path, children: Children, backend: Backend, values: dict[str, str],
                 api: ZoneApi | None = None) -> tuple[dict | None, str]:
    progress: dict[str, str] = {}
    result = None
    with fixtures.environment(values):
        try:
            result = jev.versa_zone_read_token(root, api=api or ZoneApi(), runner=children, spawn=backend.spawn,
                                              local_get=backend.get, sleep=lambda _: None, progress=progress)
        except jev.EnvsError as exc:
            assert not any(value in str(exc) for value in PRIVATE), str(exc)
    assert not {"import", "destroy", "force-unlock"} & set(children.steps()), children.steps()
    assert not backend.spawned or backend.stopped, "the loopback backend outlived its operation"
    return result, progress["stage"]


def test_zone_read_token() -> None:
    # The issuing entry (design plan §3 段 0, (0b) and (iv)): its own root, its own state path on the same ref, the
    # issuer reaching OpenTofu alone, a refresh-only plan after the apply, and one envelope for one recipient.
    for make, ref in ((fresh_root, 2), (retained_root, 0)):
        root, children, backend, api = make(), Children(ref=ref), Backend(), ZoneApi()
        before = {row["id"]: row for row in jev.load_jsonl(root / jev.ENVIRONMENTS)}
        assert not (root / jev.ZONE_READ_CIPHERTEXT).exists()
        result, stage = operate_zone(root, children, backend, ZONE_VALUES, api)
        assert result == {"kind": "envs.zoneReadTokenResult.v1", "status": "PASS",
                          "ciphertext": jev.ZONE_READ_CIPHERTEXT.as_posix(), "recipient_count": 1,
                          "read_scope": "PASS", "issued_permissions": "DECLARATION", "token_source": "STATE",
                          "state_ref": jev.ZONE_READ_STATE_BACKEND["ref"]}, result
        assert stage == "write_zone_read", stage
        created = ["commit-tree", "push"] if ref == 2 else []
        assert children.steps() == ["ls-remote", *created, "init", "apply", "output", "plan", "sops"], children.steps()
        # The issuer reaches the OpenTofu children under the provider's name and nothing else; the zone is the one
        # declared coordinate, and the state is encrypted with the passphrase the plane declares.
        tofu = [(argv, env) for argv, _, env in children.calls if argv[0] == TOOLS["tofu"]]
        assert tofu and all(env["CLOUDFLARE_API_TOKEN"] == ZONE_VALUES[jev.ZONE_READ_ISSUER]
                            and env["TF_VAR_zone_id"] == ZONE_VALUES["CLOUDFLARE_ZONE_ID"]
                            and env["TF_VAR_account_id"] == ZONE_VALUES["CLOUDFLARE_ACCOUNT_ID"]
                            and f'key_provider "pbkdf2" "{jev.ZONE_READ_ROOT_KEY}"' in env["TF_ENCRYPTION"]
                            for _, env in tofu), tofu
        assert all("CLOUDFLARE_API_TOKEN" not in env for argv, _, env in children.calls if argv[0] != TOOLS["tofu"])
        # The read's two GETs, then versa-base's edge (the gate's [edge_drift] ③): the applications again and the named
        # tunnel. An empty world has no tunnel and no application, so neither the configuration nor a policy is asked.
        assert sorted(api.paths) == ["/accounts/" + ZONE_VALUES["CLOUDFLARE_ACCOUNT_ID"] + "/access/apps",
                                      "/accounts/" + ZONE_VALUES["CLOUDFLARE_ACCOUNT_ID"] + "/access/apps",
                                      "/accounts/" + ZONE_VALUES["CLOUDFLARE_ACCOUNT_ID"] + "/cfd_tunnel",
                                      "/zones/" + ZONE_VALUES["CLOUDFLARE_ZONE_ID"] + "/dns_records"], api.paths
        plan, = [argv for argv, _, _ in children.calls if argv[0] == TOOLS["tofu"] and argv[2] == "plan"]
        assert "-refresh=true" in plan and "-detailed-exitcode" in plan, plan
        sealed = (root / jev.ZONE_READ_CIPHERTEXT).read_bytes()
        assert sealed and ZONE_TOKEN.encode() not in sealed, sealed
        jev.validate_zone_read_ciphertext(sealed, ZONE_TOKEN.encode(), RECIPIENT)
        # A checkout that already carries the envelope (after its handoff) converges: the apply is a no-op, the value is
        # the state's, and the seal writes the file again. The checkout's own envelope is not this run's answer to keep.
        kept = fixtures.copy_root()
        try:
            kept_before = (kept / jev.ZONE_READ_CIPHERTEXT).read_bytes() \
                if (kept / jev.ZONE_READ_CIPHERTEXT).is_file() else b""
            jev.validate_contracts(kept)
            again, again_stage = operate_zone(kept, Children(), Backend(), ZONE_VALUES, api)
            assert again["status"] == "PASS" and again_stage == "write_zone_read", (again, again_stage)
            kept_after = (kept / jev.ZONE_READ_CIPHERTEXT).read_bytes()
            assert kept_after != kept_before or not kept_before, "the checkout's envelope was left as it was"
            jev.validate_zone_read_ciphertext(kept_after, ZONE_TOKEN.encode(), RECIPIENT)
        finally:
            shutil.rmtree(kept.parent, ignore_errors=True)
        # What the entry writes is its envelope and its plane's state; the plane's record itself is unchanged.
        assert {row["id"]: row for row in jev.load_jsonl(root / jev.ENVIRONMENTS)} == before
        jev.validate_contracts(root)


def test_zone_read_token_replace() -> None:
    # A dispatch is the operator's whole retry path, so a second one finishes a first that stopped after the apply. The
    # state keeps the token's value (the failed run's own `output` step returned it, and stopped later), and only a value
    # that is not there any more makes the entry replace the token: the old one is destroyed and the new one's value is
    # taken, then the same read, plan and seal follow. With a value in state the apply is the plain no-op (above).
    root, backend = fresh_root(), Backend()
    children = Children(zone_outputs=[json.dumps({"token": None}).encode() + b"\n",
                                      json.dumps({"token": ZONE_TOKEN}).encode() + b"\n"])
    progress: dict[str, str] = {}
    with fixtures.environment(ZONE_VALUES):
        result = jev.versa_zone_read_token(root, api=ZoneApi(), runner=children, spawn=backend.spawn,
                                           local_get=backend.get, sleep=lambda _: None, progress=progress)
    assert result["status"] == "PASS" and result["token_source"] == "REPLACED", result
    assert progress["stage"] == "write_zone_read", progress
    applies = [argv for argv, _, _ in children.calls if argv[0] == TOOLS["tofu"] and argv[2] == "apply"]
    assert len(applies) == 2, applies
    assert applies[0][3:] == ["-input=false", "-auto-approve", "-no-color", "-lock=true"], applies[0]
    assert applies[1][3:] == [*applies[0][3:], f"-replace={jev.ZONE_READ_RESOURCE}"], applies[1]
    sealed = (root / jev.ZONE_READ_CIPHERTEXT).read_bytes()
    assert ZONE_TOKEN.encode() not in sealed, sealed
    jev.validate_zone_read_ciphertext(sealed, ZONE_TOKEN.encode(), RECIPIENT)
    # A root that answers no token even after the replace stops at `output`, and writes no envelope.
    root, backend = fresh_root(), Backend()
    children = Children(zone_outputs=[json.dumps({"token": None}).encode() + b"\n"] * 2)
    progress = {}
    with fixtures.environment(ZONE_VALUES):
        try:
            jev.versa_zone_read_token(root, api=ZoneApi(), runner=children, spawn=backend.spawn,
                                      local_get=backend.get, sleep=lambda _: None, progress=progress)
        except jev.EnvsError:
            pass
        else:
            raise AssertionError("a root with no token output was finished")
    assert progress["stage"] == "output" and not (root / jev.ZONE_READ_CIPHERTEXT).exists(), progress


class BadRows:
    # The two routes answer one row each: a self-hosted application on one name, and a record without its content, which
    # the read refuses at its own route.
    def __init__(self, record_row: dict) -> None:
        self.record_row, self.paths = record_row, []

    def __call__(self, method: str, path: str, token: str, body) -> tuple[int, dict]:
        assert method == "GET" and body is None
        self.paths.append(path)
        rows = [{"type": "self_hosted", "domain": "a.roccho.com"}] if "access/apps" in path else [self.record_row]
        return 200, {"success": True, "result": rows, "result_info": {"page": 1, "count": 1, "total_count": 1}}


def test_zone_read_token_read_refusal() -> None:
    # A refusal from the read reaches the issuing entry as its own scope and reason, which is the stage the failure line
    # prints and the reason the daily receipt carries — the same pair on both surfaces, and never one word over the
    # whole inventory (round 3's `VERSA_ZONE_READ_TOKEN=RED: envs at inventory`).
    root, children, backend = fresh_root(), Children(), Backend()
    result, stage = operate_zone(root, children, backend, ZONE_VALUES,
                                 BadRows({"name": "a.roccho.com", "type": "CNAME"}))
    assert result is None and stage == "dns_row", stage
    assert not (root / jev.ZONE_READ_CIPHERTEXT).exists(), "a refused read sealed an envelope"


def test_zone_read_token_gate() -> None:
    # Fail-closed with no fallback: any one of the four inputs unset or empty is RED at gate, before any child runs,
    # and a token whose policies the API no longer matches (a plan that would change something) stops at its stage.
    row = jev.validate_contracts(fresh_root())["environments"][jev.ZONE_READ_PLANE]
    names = [entry["name"] for entry in row["required_secrets"] + row["required_variables"]]
    assert names == [jev.ZONE_READ_ISSUER, "VERSA_STATE_PASSPHRASE", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_ZONE_ID",
                     jev.ZONE_READ_RECIPIENT], names
    for declared in names:
        for value in ("", None):
            values = {key: item for key, item in ZONE_VALUES.items() if key != declared}
            if value is not None:
                values[declared] = value
            root, children, backend = fresh_root(), Children(), Backend()
            before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
            assert operate_zone(root, children, backend, values) == (None, "gate"), (declared, value)
            assert not children.calls and not backend.spawned, declared
            assert {path: path.read_bytes() for path in root.rglob("*") if path.is_file()} == before, declared
    # A declaration the API no longer matches is a drift: the refresh-only plan would change something (exit 2).
    root, children, backend = fresh_root(), Children(plan_exit=2), Backend()
    assert operate_zone(root, children, backend, ZONE_VALUES) == (None, "issued_permissions")
    assert not (root / jev.ZONE_READ_CIPHERTEXT).exists(), "a drifted token was sealed anyway"
    # A token whose scope is too narrow cannot read what the read must: the two GETs fail closed, at the route's stage,
    # and no envelope is written — so the read never runs with a token that cannot do its job.
    for status, stage_name in ((403, "access_apps_http_auth"), (401, "access_apps_http_auth")):
        root, children, backend = fresh_root(), Children(), Backend()
        assert operate_zone(root, children, backend, ZONE_VALUES, ZoneApi(status)) == (None, stage_name)
        assert not (root / jev.ZONE_READ_CIPHERTEXT).exists(), "an unreadable token was sealed anyway"


def test_zone_read_token_gate_account_home() -> None:
    # The one input whose value is also in the tree. Every other test passes an account id generated per run, so it is in
    # no file and a gate that refuses the value the Environment actually holds stays green: that is how the issuing
    # dispatch failed at gate (VERSA_ZONE_READ_TOKEN=RED: envs at gate) while this file passed. The value's home is read
    # from the tree here, not named, and the same value outside its home is still RED.
    root = fresh_root()
    account = jev.WORKER_GO_TARGET["account_id"]
    holders = sorted(path.relative_to(root).as_posix() for path in jev.repository_files(root)
                     if account.encode() in path.read_bytes())
    assert holders == ["adapters/jev_api.py", jev.BINDINGS.as_posix()], holders
    contracts = jev.validate_contracts(root)
    names = [entry["name"] for entry in contracts["environments"][jev.ZONE_READ_PLANE]["required_secrets"]
             + contracts["environments"][jev.ZONE_READ_PLANE]["required_variables"]]
    values = {**ZONE_VALUES, "CLOUDFLARE_ACCOUNT_ID": account}
    with fixtures.environment(values):
        assert sorted(jev.gate(root, contracts, jev.ZONE_READ_PLANE)) == sorted(names), "the tree's own account is refused"
    readme = root / "README.md"
    readme.write_bytes(readme.read_bytes() + f"\n{account}\n".encode())
    with fixtures.environment(values):
        try:
            jev.gate(root, contracts, jev.ZONE_READ_PLANE)
        except jev.EnvsError:
            pass
        else:
            raise AssertionError("an account id outside its home is accepted")


def test_zone_read_token_gate_names_the_input() -> None:
    # The two dispatch runs stopped at `VERSA_ZONE_READ_TOKEN=RED: envs at gate`: a stage, and nothing about which of the
    # six inputs the entry reads was wrong, so nobody could say which Secret to place again. A refusal that is about an
    # input now names it and one closed reason, and carries nothing else: no value, part of one, or its length (the run's
    # log is public). A failure that is not about an input is the stage's (`contracts`, `toolchain`) and carries no fact.
    base = dict(ZONE_VALUES)
    issuer, passphrase = base[jev.ZONE_READ_ISSUER], base["VERSA_STATE_PASSPHRASE"]
    recipient, zone = base[jev.ZONE_READ_RECIPIENT], base["CLOUDFLARE_ZONE_ID"]

    def line(root: Path, values: dict[str, str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with fixtures.environment(values), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = jev.main(["--root", str(root), "versa-zone-read-token"])
        return code, out.getvalue(), err.getvalue()

    def appended(text: str):
        def mutate(root: Path) -> None:
            readme = root / "README.md"
            readme.write_bytes(readme.read_bytes() + f"\n{text}\n".encode())

        return mutate

    cases = []
    for name in (jev.ZONE_READ_ISSUER, "VERSA_STATE_PASSPHRASE", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_ZONE_ID",
                 jev.ZONE_READ_RECIPIENT, jev.ROOT_STATE_GIT_TOKEN):
        cases.append((None, {key: item for key, item in base.items() if key != name}, name, "missing"))
    cases += [
        (None, {**base, "CLOUDFLARE_ACCOUNT_ID": base["CLOUDFLARE_ACCOUNT_ID"][:-1]}, "CLOUDFLARE_ACCOUNT_ID", "shape"),
        (None, {**base, "CLOUDFLARE_ZONE_ID": "zone"}, "CLOUDFLARE_ZONE_ID", "shape"),
        (None, {**base, jev.ZONE_READ_RECIPIENT: "age1short"}, jev.ZONE_READ_RECIPIENT, "shape"),
        (None, {**base, "VERSA_STATE_PASSPHRASE": "abc"}, "VERSA_STATE_PASSPHRASE", "shape"),
        (None, {**base, jev.ZONE_READ_ISSUER: f" {issuer}"}, jev.ZONE_READ_ISSUER, "shape"),
        (appended(jev.WORKER_GO_TARGET["account_id"]),
         {**base, "CLOUDFLARE_ACCOUNT_ID": jev.WORKER_GO_TARGET["account_id"]}, "CLOUDFLARE_ACCOUNT_ID", "stored"),
        (appended(zone), base, "CLOUDFLARE_ZONE_ID", "stored"),
        (appended(recipient), base, jev.ZONE_READ_RECIPIENT, "stored"),
        (appended(issuer), base, jev.ZONE_READ_ISSUER, "stored"),
        (appended(REF_TOKEN), base, jev.ROOT_STATE_GIT_TOKEN, "stored"),
    ]
    for mutate, values, name, reason in cases:
        root = fresh_root()
        if mutate is not None:
            mutate(root)
        code, out, err = line(root, values)
        assert (code, out, err) == (1, "", f"VERSA_ZONE_READ_TOKEN=RED: envs at gate: {name} {reason}\n"), (name, reason, err)
        assert not any(value and value in err for value in values.values()), (name, reason, err)
    # A failure that is not about an input names the stage it is in, and carries no fact.
    root = fresh_root()
    (root / "contracts/environments.jsonl").write_text("", encoding="utf-8")
    assert line(root, base) == (1, "", "VERSA_ZONE_READ_TOKEN=RED: envs at contracts\n"), line(root, base)
    assert line(fresh_root(), {key: item for key, item in base.items() if key != "ENVS_EFFECT_TOOLCHAIN"}) == \
        (1, "", "VERSA_ZONE_READ_TOKEN=RED: envs at toolchain\n")
    # `target` is the fourth reason: a well-formed account that is not the one its binding declares. This entry's binding
    # target is a Pages project, so it cannot reach it; the Worker's plane is where that refusal is made, and it names
    # the input there too.
    progress: dict[str, str] = {}
    worker = {"SOPS_AGE_KEY": fixtures.AGE_KEY, "PI_CLOUDFLARE_API_TOKEN": "fixture",
              "CLOUDFLARE_ACCOUNT_ID": jev.WORKER_GO_TARGET["account_id"][:-1] + ("0" if jev.WORKER_GO_TARGET["account_id"][-1] != "0" else "1")}
    with fixtures.environment(worker):
        try:
            jev.gate(fresh_root(), jev.validate_contracts(fresh_root()), jev.WORKER_GO_PLANE, progress=progress)
        except jev.EnvsError:
            pass
        else:
            raise AssertionError("a worker account that is not its target's was accepted")
    assert progress == {"input": "CLOUDFLARE_ACCOUNT_ID", "reason": "target"}, progress


def test_zone_read_token_gate_second_issue() -> None:
    # The first issue after the envelope's handoff stopped at `ZONE_READ_AGE_RECIPIENT stored`: the envelope the issue before
    # sealed names its one recipient in its metadata, as every envelope here does, and the gate read that line as the value
    # stored in Git. The recipient line of the read's own envelope is metadata; the same value anywhere else is still stored.
    recipient = ZONE_VALUES[jev.ZONE_READ_RECIPIENT]
    root = fresh_root()
    (root / jev.ZONE_READ_CIPHERTEXT).write_bytes(envelope((recipient,), keys=("VERSA_ZONE_READ_TOKEN",)))
    jev.reject_live_values(root, jev.ZONE_READ_RECIPIENT, [recipient])
    (root / jev.ZONE_READ_CIPHERTEXT).write_bytes(envelope((recipient,), keys=("VERSA_ZONE_READ_TOKEN",), data=recipient))
    progress: dict[str, str] = {}
    try:
        jev.reject_live_values(root, jev.ZONE_READ_RECIPIENT, [recipient], progress=progress)
    except jev.EnvsError:
        pass
    else:
        raise AssertionError("the recipient stored in the envelope's body was accepted")
    assert progress == {"input": jev.ZONE_READ_RECIPIENT, "reason": "stored"}, progress


def test_seal_names_its_check() -> None:
    # The seal's refusals carry which check it was, from a closed set, and never a value, a recipient or a plaintext:
    # the line says `at seal: metadata`, the way the gate's says `at gate: NAME reason`. This is the stage the fifth
    # dispatch stopped at (a real envelope refused by a hand-written reading of the recipient line), so a refusal here
    # has to say which check it was.
    root = fresh_root()
    tools = {"sops": TOOLS["sops"]}

    def sops_answer(body: bytes, code: int = 0):
        def runner(argv, input_data, env):
            return subprocess.CompletedProcess(argv, code, stdout=body if code == 0 else b"", stderr=b"synthetic")

        return runner

    other = "age1" + "q" * 58
    for label, token, recipient, runner, expected in (
            ("token", "", RECIPIENT, sops_answer(envelope()), "token"),
            ("recipient", ZONE_TOKEN, "age1short", sops_answer(envelope()), "recipient"),
            ("sops", ZONE_TOKEN, RECIPIENT, sops_answer(b"", 1), "sops"),
            ("plaintext", ZONE_TOKEN, RECIPIENT,
             sops_answer(f"{jev.VERSA_INGRESS_TOKEN}: {ZONE_TOKEN}\nsops:\n".encode()), "plaintext"),
            ("metadata", ZONE_TOKEN, RECIPIENT,
             sops_answer(envelope((other,), keys=(jev.VERSA_INGRESS_TOKEN,))), "metadata")):
        progress: dict[str, str] = {}
        try:
            jev.seal_zone_read_output(root, tools, token, recipient, str(root.parent), runner, progress)
        except jev.EnvsError:
            pass
        else:
            raise AssertionError(f"{label}: a refused envelope was written")
        assert progress == {"stage": "seal", "reason": expected}, (label, progress)
        assert expected in jev.SEAL_REASONS and not (root / jev.ZONE_READ_CIPHERTEXT).exists(), label
    # A value already in a tracked file is refused before sops runs, with its own reason.
    (root / "README.md").write_bytes((root / "README.md").read_bytes() + f"\n{ZONE_TOKEN}\n".encode())
    progress = {}
    try:
        jev.seal_zone_read_output(root, tools, ZONE_TOKEN, RECIPIENT, str(root.parent), sops_answer(envelope()),
                                  progress)
    except jev.EnvsError:
        pass
    else:
        raise AssertionError("a live token was sealed")
    assert progress == {"stage": "seal", "reason": "live"}, progress


def test_zone_read_token_root() -> None:
    # The token's root is its own file, declares the token by permission-group name (never a hand-copied id), and the
    # versa root does not declare it: the separation the closed plan depends on.
    source = (ROOT / jev.ZONE_READ_CONFIG).read_text(encoding="utf-8")
    versa = (ROOT / jev.VERSA_CONFIG).read_text(encoding="utf-8")
    assert 'resource "cloudflare_api_token" "zone_read"' in source
    assert 'data "cloudflare_api_token_permission_groups_list" "all"' in source
    assert 'group.name == "DNS Read"' in source and 'group.name == "Access: Apps and Policies Read"' in source
    assert 'group.name == "Cloudflare Tunnel Read"' in source, "the token cannot read versa-base's tunnel"
    # No permission group is written as an id: both are read from the provider by name, so the declaration says what
    # the token may do in words and the ids come from the API.
    assert source.count("group.id") == 3 and source.count("permission_groups = [{ id =") == 2, source
    assert "cloudflare_api_token" not in versa, "the versa root still declares the read's token"
    assert '"DNS Read"' not in versa and "Zone Read" not in versa, "the versa root still names the read's permissions"


def test_shared_variables() -> None:
    # The plane declares exactly the shared coordinates and its own VERSA_ boundary, never a retired or promoted copy.
    row = jev.validate_contracts(fresh_root())["environments"][jev.VERSA_PLANE]
    assert [entry["name"] for entry in row["required_variables"]] == [*SHARED, *OWN, jev.VERSA_RECIPIENT], row
    assert [entry["name"] for entry in row["required_secrets"]] == list(jev.VERSA_SECRETS), row
    for declared, other in (*SHARED.items(), *OWN.items()):
        # Fail-closed with no fallback: a declared name unset (or empty) is RED at gate before any child, even when the
        # other name (a retired VERSA_ copy, or the unpromoted shared slot) holds a valid value.
        for value in ("", None):
            values = {key: item for key, item in VALUES.items() if key != declared}
            if value is not None:
                values[declared] = value
            values[other] = VALUES[declared]
            assert value is not None or declared not in os.environ, "the unset case needs the name absent"
            root, children, backend = fresh_root(), Children(), Backend()
            before = snapshot(root)
            assert operate(root, children, backend, values) == (None, "gate"), (declared, value)
            assert not children.calls and not backend.spawned and snapshot(root) == before, declared
        # The other name set beside the declared one is never read: OpenTofu gets the declared name's value.
        root, children, backend = fresh_root(), Children(ref=0), Backend()
        decoy = {"CLOUDFLARE_ACCOUNT_ID": secrets.token_hex(16), "CLOUDFLARE_ZONE_ID": secrets.token_hex(16),
                 "VERSA_SERVICE_TOKEN_DURATION": "1h"}[declared]
        result, stage = operate(root, children, backend, {**VALUES, other: decoy})
        assert result is not None and result["status"] == "PASS" and stage == "write", declared
        tofu = [env for argv, _, env in children.calls if argv[0] == TOOLS["tofu"] and "TF_VAR_access_emails" in env]
        assert tofu and all(env[NATIVE[declared]] == VALUES[declared] and other not in env for env in tofu), declared
    # The shared account may be the OpenCode Worker's public account already in source, for versa as for that plane;
    # any other occurrence of the value in a tracked file stays RED.
    account = jev.WORKER_GO_TARGET["account_id"]
    root = fresh_root()
    with fixtures.environment({**VALUES, "CLOUDFLARE_ACCOUNT_ID": account}):
        assert jev.gate(root, jev.validate_contracts(root), jev.VERSA_PLANE)["CLOUDFLARE_ACCOUNT_ID"] == account
    (root / "contracts/note.txt").write_text(account)
    with fixtures.environment({**VALUES, "CLOUDFLARE_ACCOUNT_ID": account}):
        try:
            jev.gate(root, jev.validate_contracts(root), jev.VERSA_PLANE)
        except jev.EnvsError as exc:
            assert "contracts/note.txt" in str(exc)
        else:
            raise AssertionError("the shared account stored outside its declared places was accepted")


def test_tofu_reason() -> None:
    # A refused init, plan or apply names one closed word for why, from the captured output, which is never printed:
    # a state the passphrase cannot open says `decryption`, anything unrecognised `unknown`.
    words = ((b"Error: decrypting the state failed: cipher: message authentication failed", "decryption"),
             (b"Error: something else entirely", "unknown"))
    for plan, step in ((True, "init"), (True, "plan"), (False, "init"), (False, "apply")):
        for stderr, word in words:
            root, backend = retained_root(), Backend()
            # A plan step answers by plan_exit (a plan with changes exits 0 here), so its refusal is set there.
            children = Children(ref=0, fail=step, nth=2 if step == "init" else 1, stderr=stderr,
                                plan_exit=1 if step == "plan" else 0)
            progress: dict[str, str] = {}
            with fixtures.environment(VALUES):
                try:
                    jev.versa_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                                   sleep=lambda _: None, api=FleetApi(), progress=progress, plan=plan)
                except jev.EnvsError:
                    pass
                else:
                    raise AssertionError(f"a refused {step} was accepted")
            assert (progress["stage"], progress["reason"]) == (step, word), (plan, step, progress)
            assert "input" not in progress and backend.stopped, progress
    # An unknown failure that ends in one of the known error summaries (with or without the diagnostic box) is named by
    # it; the attribute, the value and any other summary never leave.
    secret = secrets.token_hex(16)
    for stderr, word in (
            ("│ Error: Provider produced invalid object\n│\n│ .service_token_id: was null, but now "
             f'cty.StringVal("{secret}").\n'.encode(), "diagnostic_invalid_object"),
            (f"Error: failed to find exactly one result\n\n  with data.x.muse,\n2 found {secret}\n".encode(),
             "diagnostic_not_one"),
            (f"Error: Provider produced invalid object {secret}\n".encode(), "unknown")):
        root, backend = retained_root(), Backend()
        children = Children(ref=0, fail="plan", nth=1, stderr=stderr, plan_exit=1)
        progress = {}
        with fixtures.environment(VALUES):
            try:
                jev.versa_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                               sleep=lambda _: None, api=FleetApi(), progress=progress, plan=True)
            except jev.EnvsError:
                pass
        assert (progress["stage"], progress["reason"]) == ("plan", word), progress
        assert secret not in json.dumps(progress) and "service_token_id" not in json.dumps(progress), progress



def test_main() -> None:
    # The entry prints only a closed kind and stage on failure.
    root = fresh_root()
    # A refused input is named with one closed reason (missing, shape, stored), never its value; the plan says so too.
    note = root / "contracts/note.txt"
    cases = (("VERSA_ACCESS_EMAILS", "", "missing"), ("VERSA_ACCESS_EMAILS", f"{OWNER},{INVITED[1]},", "shape"),
             ("VERSA_ACCESS_EMAILS", f"{OWNER}\n{OWNER}", "shape"), ("VERSA_STATE_PASSPHRASE", "z" * 64, "shape"),
             ("VERSA_HANDOFF_AGE_RECIPIENT", "age1", "shape"), ("VERSA_ACCESS_EMAILS", OWNER, "stored"))
    for name, raw, reason in cases:
        note.write_text(OWNER if reason == "stored" else "", encoding="utf-8")
        for argv, label in ((["versa-root"], "VERSA_ROOT"), (["versa-root", "--plan"], "VERSA_ROOT_PLAN")):
            out, err = io.StringIO(), io.StringIO()
            with fixtures.environment({**VALUES, name: raw}), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                code = jev.main(["--root", str(root), *argv])
            expected = f"{label}=RED: envs at gate: {name} {reason}\n"
            assert (code, out.getvalue(), err.getvalue()) == (1, "", expected), (code, err.getvalue(), expected)
            assert not raw or raw not in err.getvalue()
    note.unlink()
    # A plan receipt the adopt refuses is printed whole and the run is red: the addresses are read from it.
    original = jev.versa_root
    for status, code in (("RED", 1), ("PASS", 0)):
        receipt = {"kind": "envs.versaRootPlan.v1", "status": status, "writes": "NONE", "changes": [],
                   "adopt": {"imports": 0, "refused": ["a.b"] if status == "RED" else []}}
        jev.versa_root = lambda root, progress, plan, receipt=receipt: receipt
        try:
            out, err = io.StringIO(), io.StringIO()
            with fixtures.environment(VALUES), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                actual = jev.main(["--root", str(root), "versa-root", "--plan"])
        finally:
            jev.versa_root = original
        assert (actual, json.loads(out.getvalue())) == (code, receipt), (actual, out.getvalue())
        assert err.getvalue() == ("VERSA_ROOT_PLAN=RED: refused at adopt\n" if code else ""), err.getvalue()


class GitServer(http.server.BaseHTTPRequestHandler):
    # Smart-HTTP Git for the loopback roundtrip: each request runs the closure's own `git http-backend`.
    git, project = "", ""

    def handle_one(self) -> None:
        path, _, query = self.path.partition("?")
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        env = {"GIT_PROJECT_ROOT": self.project, "GIT_HTTP_EXPORT_ALL": "1", "REMOTE_USER": "fixture",
               "PATH_INFO": path, "QUERY_STRING": query, "REQUEST_METHOD": self.command,
               "CONTENT_TYPE": self.headers.get("Content-Type", ""), "CONTENT_LENGTH": str(len(body)),
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
               "HTTP_GIT_PROTOCOL": self.headers.get("Git-Protocol", ""), "PATH": os.path.dirname(self.git)}
        reply = subprocess.run([self.git, "http-backend"], input=body, env=env, capture_output=True, check=True).stdout
        head, _, payload = reply.partition(b"\r\n\r\n")
        lines = [line.decode().split(": ", 1) for line in head.split(b"\r\n") if line]
        status = next((int(value.split()[0]) for name, value in lines if name.lower() == "status"), 200)
        self.send_response(status)
        for name, value in lines:
            if name.lower() != "status":
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = handle_one

    def log_message(self, *args) -> None:
        pass


ROOT_FIXTURE = """terraform {
  backend "http" {}

  encryption {
    state {
      enforced = true
    }
    plan {
      enforced = true
    }
  }
}

variable "credentials" {
  type      = object({ tunnel_token = string, service_token_id = string, service_token_value = string })
  sensitive = true
}

output "credentials" {
  sensitive = true
  value     = var.credentials
}

output "access_rules" {
  sensitive = true
  value     = [for e in var.access_emails : { email = { email = e } }]
}
"""


def access_variable() -> str:
    # The exact access_emails declaration of the versa root (type, sensitivity and validation), not a copy.
    source = (ROOT / jev.VERSA_CONFIG).read_text(encoding="utf-8")
    start = source.index('variable "access_emails" {\n')
    return source[start:source.index("\n}\n", start) + 3]


def real_versa_root(tools: dict[str, str], work: Path, home: Path) -> None:
    # The versa root itself under the closure tofu and its bundled cloudflare/cloudflare 5.21.1 with every network route
    # closed: init and validate as check does, then a refresh-free plan on a local scratch backend (the partial HTTP
    # backend line dropped) whose saved, encrypted plan shows one email include rule per listed address. Empty lists and
    # empty entries are refused by the variable's own validation.
    root = work / "versa-root"
    root.mkdir()
    source = (ROOT / jev.VERSA_CONFIG).read_text(encoding="utf-8")
    assert source.count('  backend "http" {}\n') == 1 and 'version = "5.21.1"' in source
    (root / "main.tf").write_text(source.replace('  backend "http" {}\n', ""), encoding="utf-8")
    closed = {"HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    env = jev.clean_env(tools, {
        **closed, "HOME": str(home), "TF_IN_AUTOMATION": "1", "TF_INPUT": "0",
        "TF_ENCRYPTION": jev.encryption_config(jev.ROOT_KEY_NAME, secrets.token_hex(32)),
        "CLOUDFLARE_API_TOKEN": "cf-" + secrets.token_urlsafe(30), "TF_VAR_account_id": secrets.token_hex(16),
        "TF_VAR_zone_id": secrets.token_hex(16), "TF_VAR_service_token_duration": "8760h",
        "TF_VAR_muse_token_id": secrets.token_hex(16)})
    jev.tofu(tools, root, env, jev.default_runner, "init", "-input=false", "-no-color")
    jev.tofu(tools, root, env, jev.default_runner, "validate", "-no-color")
    # The adopt's import blocks, as the entry writes them, are blocks this tofu reads against this root: every `to` is
    # an address the root declares. They are removed before the closed plans, which could not import offline.
    coordinates = {"account": env["TF_VAR_account_id"], "zone": env["TF_VAR_zone_id"]}
    found = {row[0]: secrets.token_hex(16) for row in jev.VERSA_ADOPT}
    (root / jev.VERSA_IMPORTS_FILE).write_text(jev.versa_adopt_imports(found, {}, coordinates, {}), encoding="utf-8")
    jev.tofu(tools, root, env, jev.default_runner, "validate", "-no-color")
    (root / jev.VERSA_IMPORTS_FILE).unlink()
    lock = (root / ".terraform.lock.hcl").read_text(encoding="utf-8")
    assert 'provider "registry.opentofu.org/cloudflare/cloudflare" {\n  version     = "5.21.1"' in lock, "provider is not 5.21.1"
    for label, (_, expected) in LISTS.items():
        plan = root / f"{label}.tfplan"
        vars_env = {**env, "TF_VAR_access_emails": json.dumps(expected)}
        jev.tofu(tools, root, vars_env, jev.default_runner, "plan", "-input=false", "-no-color", "-refresh=false",
                 "-lock=false", f"-out={plan}")
        shown = json.loads(jev.tofu(tools, root, vars_env, jev.default_runner, "show", "-json", "-no-color", str(plan)))
        http, = [change["change"] for change in shown["resource_changes"]
                 if change["address"] == "cloudflare_zero_trust_access_policy.http"]
        assert http["actions"] == ["create"] and http["after"]["decision"] == "allow", label
        # The provider schema lists every rule kind and keeps include as a set: exactly the email kind is set, one rule
        # per listed address (order is the provider's own).
        include = http["after"]["include"]
        assert sorted(rule["email"]["email"] for rule in include) == sorted(expected), label
        assert all(value is None for rule in include for kind, value in rule.items() if kind != "email"), label
        plan.unlink()
    for bad in ([], [""], [OWNER, " "]):
        refused = run([tools["tofu"], f"-chdir={root}", "plan", "-input=false", "-no-color", "-refresh=false",
                       "-lock=false"], {**env, "TF_VAR_access_emails": json.dumps(bad)})
        assert refused.returncode != 0 and b"access_emails must hold at least one email" in refused.stderr, bad
    assert not (root / "terraform.tfstate").exists(), "a plan wrote state"


def run(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)


def real_zone_read_token(tools: dict[str, str], work: Path) -> None:
    # The token's root under the closure tofu with every network route closed: init and validate as the toolchain job
    # runs them. It is not in the closed plan — its permission groups are a data-source read — and that is asserted as
    # the negative: with the network closed a plan cannot resolve them, which is why the issuing dispatch plans it
    # online instead (design plan §3 段 0, (i)).
    root = work / "zone-read-token"
    root.mkdir()
    source = (ROOT / jev.ZONE_READ_CONFIG).read_text(encoding="utf-8")
    assert source.count('  backend "http" {}\n') == 1 and 'version = "5.21.1"' in source
    (root / "main.tf").write_text(source.replace('  backend "http" {}\n', ""), encoding="utf-8")
    closed = {"HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    home = work / "zone-read-home"
    home.mkdir(mode=0o700)
    env = jev.clean_env(tools, {**closed, "HOME": str(home), "TF_IN_AUTOMATION": "1", "TF_INPUT": "0"})
    jev.tofu(tools, root, env, jev.default_runner, "init", "-input=false", "-no-color")
    jev.tofu(tools, root, env, jev.default_runner, "validate", "-no-color")
    lock = (root / ".terraform.lock.hcl").read_text(encoding="utf-8")
    assert 'provider "registry.opentofu.org/cloudflare/cloudflare" {\n  version     = "5.21.1"' in lock, \
        "the token root's provider is not 5.21.1"
    try:
        jev.tofu(tools, root, env, jev.default_runner, "plan", "-input=false", "-no-color", "-refresh=false",
                 "-lock=false")
    except jev.EnvsError:
        pass
    else:
        raise AssertionError("the closed plan resolved the API; the exclusion from it would not be needed")


def real_zone_read_seal(tools: dict[str, str], keygen: str, work: Path, base: dict[str, str]) -> None:
    # The seal under the closure sops and a throwaway age identity: one key, one recipient, opened by the identity the
    # recipient belongs to and by no other, and then the handoff's own staging (`git add` and `git diff --cached
    # --check`) on the sealed file. The entry's own tests answer with a fake sops; this is the only place the real
    # output is what the seal reads.
    home = work / "zone-read-seal-home"
    home.mkdir(mode=0o700)
    root = work / "zone-read-seal"
    (root / "ciphertexts").mkdir(parents=True)
    assert run([tools["git"], "init", "-q", str(root)], base).returncode == 0
    identity, other = work / "zone-read-seal.key", work / "zone-read-seal-other.key"
    for key in (identity, other):
        assert run([keygen, "-o", str(key)], base).returncode == 0
    recipient = run([keygen, "-y", str(identity)], base).stdout.decode().strip()
    token = "cf-" + secrets.token_urlsafe(24)
    progress: dict[str, str] = {}
    sealed = jev.seal_zone_read_output(root, tools, token, recipient, str(home), jev.default_runner, progress)
    assert sealed == jev.ZONE_READ_CIPHERTEXT.as_posix() and progress["stage"] == "write_zone_read", progress
    data = (root / jev.ZONE_READ_CIPHERTEXT).read_bytes()
    jev.validate_zone_read_ciphertext(data, token.encode(), recipient)
    text = data.decode()
    assert text.count("recipient:") == 1 and "- recipient:" not in text, "the closure sops' own layout differs"
    for key, ok in ((identity, True), (other, False)):
        opened = run([tools["sops"], "--decrypt", "--input-type", "yaml", "--output-type", "json",
                      str(root / jev.ZONE_READ_CIPHERTEXT)], {**base, "SOPS_AGE_KEY_FILE": str(key)})
        assert (opened.returncode == 0) == ok
        assert not ok or json.loads(opened.stdout) == {jev.VERSA_INGRESS_TOKEN: token}
    for argv in ([tools["git"], "-C", str(root), "add", jev.ZONE_READ_CIPHERTEXT.as_posix()],
                 [tools["git"], "-C", str(root), "diff", "--cached", "--check"]):
        assert run(argv, base).returncode == 0, argv
    print("real zone read seal: the closure sops, one throwaway identity, opened only by it, and the handoff's own "
          "staging: PASS")


def real_roundtrip(bin_dir: str, keygen_bin: str) -> None:
    # The closure git, terraform-backend-git, tofu and sops against a loopback Git server: the production functions
    # create the missing ref once, serve it, keep only encrypted state on it, release the lock and seal the envelope.
    tools = {name: os.path.realpath(os.path.join(bin_dir, binary)) for name, binary in (
        ("git", "git"), ("tofu", "tofu"), ("sops", "sops"), ("terraform_backend_git", "terraform-backend-git"))}
    keygen = os.path.realpath(keygen_bin)
    for path in (*tools.values(), keygen):
        assert path.startswith("/nix/store/") and os.access(path, os.X_OK), f"not a locked store tool: {path}"
    work = Path(tempfile.mkdtemp(prefix="envs-versa-root-real-"))
    base = {"PATH": os.path.dirname(tools["git"]), "HOME": str(work)}
    bare = work / "srv" / "roccho-org" / "envs.git"
    for argv in ([tools["git"], "init", "-q", "--bare", str(bare)],
                 [tools["git"], "--git-dir", str(bare), "symbolic-ref", "HEAD", "refs/heads/proposals"]):
        assert run(argv, base).returncode == 0, argv
    GitServer.git, GitServer.project = tools["git"], str(work / "srv")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = jev.STATE_GIT_HOST
    jev.STATE_GIT_HOST = f"http://127.0.0.1:{server.server_address[1]}"
    root = fresh_root()
    assert run([tools["git"], "init", "-q", str(root)], base).returncode == 0
    home = work / "home"
    home.mkdir(mode=0o700)
    backend = jev.VERSA_STATE_BACKEND

    def refs() -> dict[str, str]:
        listed = run([tools["git"], "--git-dir", str(bare), "for-each-ref", "--format=%(refname) %(objectname)"], base)
        return dict(line.split(" ") for line in listed.stdout.decode().splitlines())

    try:
        assert jev.ensure_state_ref(root, tools, jev.default_runner, home, backend) == "CREATED"
        created = refs()
        assert set(created) == {"refs/heads/tofu-state"}
        assert jev.ensure_state_ref(root, tools, jev.default_runner, home, backend) == "PRESENT" and refs() == created
        real_versa_root(tools, work, home)
        real_zone_read_token(tools, work)
        fixture = work / "root"
        fixture.mkdir()
        (fixture / "main.tf").write_text(ROOT_FIXTURE + "\n" + access_variable(), encoding="utf-8")
        env = jev.clean_env(tools, {
            "HOME": str(home), "TF_IN_AUTOMATION": "1", "TF_INPUT": "0", "TF_VAR_credentials": credentials().decode(),
            "TF_VAR_access_emails": json.dumps(INVITED),
            "TF_ENCRYPTION": jev.encryption_config(jev.ROOT_KEY_NAME, secrets.token_hex(32))})
        states = []
        for _ in range(2):
            process, url, state = jev.start_root_backend(tools, home, REF_TOKEN, jev.default_spawn,
                                                         jev.default_local_get, time.sleep, backend)
            states.append(state)
            try:
                jev.tofu(tools, fixture, env, jev.default_runner, "init", "-input=false", "-no-color", "-reconfigure",
                         "-lock=true", *jev.root_backend_config(url))
                jev.tofu(tools, fixture, env, jev.default_runner, "apply", "-input=false", "-auto-approve", "-no-color",
                         "-lock=true")
                value = jev.output(tools, fixture, env, jev.default_runner, "credentials", jev.PROBE_CREDENTIALS)
                rules = json.loads(jev.tofu(tools, fixture, env, jev.default_runner, "output", "-json", "access_rules"))
                assert rules == [{"email": {"email": item}} for item in INVITED], "access rules differ"
            finally:
                jev.stop(process)
        assert states == ["ABSENT", "PRESENT"], states
        # Only the state ref remains (the lock ref is released), and no plaintext is anywhere in its history.
        assert set(refs()) == {"refs/heads/tofu-state"}, refs()
        stored = run([tools["git"], "--git-dir", str(bare), "show", "tofu-state:" + backend["state_path"]], base)
        history = run([tools["git"], "--git-dir", str(bare), "log", "-p", "--all"], base)
        assert stored.returncode == 0 and "encrypted_data" in json.loads(stored.stdout), "state ref is not encrypted"
        assert not any(value_.encode() in history.stdout for value_ in (TOKEN, CLIENT_ID, CLIENT_SECRET, *INVITED)), \
            "plaintext state"
        assert not (fixture / "terraform.tfstate").exists(), "state was kept locally"
        # The production sealer turns the real output into the envelope that only its one identity opens.
        identities = {}
        for name in ("own", "other"):
            key = work / f"{name}.key"
            assert run([keygen, "-o", str(key)], base).returncode == 0
            identities[name] = (key, run([keygen, "-y", str(key)], base).stdout.decode().strip())
        result = jev.seal_versa_output(root, tools, value, identities["own"][1], str(home), jev.default_runner, {})
        assert result["status"] == "PASS"
        real_zone_read_seal(tools, keygen, work, base)
        sealed = root / jev.VERSA_CIPHERTEXT
        for name, ok in (("own", True), ("other", False)):
            opened = run([tools["sops"], "--decrypt", "--input-type", "yaml", "--output-type", "json", str(sealed)],
                         {**base, "SOPS_AGE_KEY_FILE": str(identities[name][0])})
            assert (opened.returncode == 0) == ok
            assert not ok or json.loads(opened.stdout) == dict(zip(jev.VERSA_KEYS, (TOKEN, CLIENT_ID, CLIENT_SECRET)))
    finally:
        server.shutdown()
        jev.STATE_GIT_HOST = host
        # Only the throwaway private identities are removed; the rest stays in the runner's temporary space.
        for name in ("own", "other"):
            key = work / f"{name}.key"
            if key.is_file() and not key.is_symlink():
                key.unlink()
    print("real versa root plan with an email list (cloudflare 5.21.1), state ref and envelope: PASS "
          f"(git, terraform-backend-git, tofu and sops from {bin_dir})")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tools")
    parser.add_argument("--age-keygen")
    args = parser.parse_args()
    assert (args.tools is None) == (args.age_keygen is None), "--tools and --age-keygen go together"
    try:
        jev.validate_contracts(ROOT)
        test_apply()
        test_plan()
        test_adopt()
        test_emails()
        test_red()
        test_contract()
        test_shared_variables()
        test_zone_read_token_root()
        test_zone_read_token()
        test_zone_read_token_replace()
        test_zone_read_token_read_refusal()
        test_seal_names_its_check()
        test_zone_read_token_gate()
        test_zone_read_token_gate_account_home()
        test_zone_read_token_gate_names_the_input()
        test_zone_read_token_gate_second_issue()
        test_tofu_reason()
        test_main()
        if args.tools is None:
            print("real versa roundtrip: NOT RUN (the check workflow runs it with --tools and --age-keygen)")
        else:
            real_roundtrip(args.tools, args.age_keygen)
    finally:
        shutil.rmtree(fixtures.STORE, ignore_errors=True)
    print("versa root self-test: PASS")


if __name__ == "__main__":
    main()
