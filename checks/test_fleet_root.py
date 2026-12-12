#!/usr/bin/env python3
"""The fleet root's entry: one apply for every row, one seal per row for that row's recipient, one commit on the sealed ref.

And the entry before it, which issues the apply's token while the issuer is placed and otherwise proves the one the
token root's state holds: the apply takes its token from that state and from nowhere else.

The children (git, OpenTofu, sops) are fakes that record what they were given; `--tools` runs the sealing and the
publishing again with the closure's own git and sops against a local repository and throwaway age identities.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# The Jev self-test's fixture store, toolchain manifest and environment helpers are shared, not copied.
SPEC = importlib.util.spec_from_file_location("envs_jev_fixtures", ROOT / "checks/test_jev_api.py")
assert SPEC is not None and SPEC.loader is not None
fixtures = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixtures)
jev = fixtures.jev
TOOLS = fixtures.TOOLS
fleet = jev.source_module("fleet")
ingress = jev.source_module("versa_ingress_read")

BECH32 = "023456789acdefghjklmnpqrstuvwxyz"
REF_TOKEN = "ref-token-" + secrets.token_urlsafe(24)
STATE_COMMIT, SEAL_COMMIT, TIP, TREE = (secrets.token_hex(20) for _ in range(4))
URL = "https://github.com/roccho-org/envs.git"
MESSAGE = fleet.SEALED_REF.rsplit("/", 1)[1]
AMBIENT = {"TMPDIR", "LANG", "LC_ALL", "CI"}


def recipient() -> str:
    return "age1" + "".join(secrets.choice(BECH32) for _ in range(58))


def public_key() -> str:
    # The wire form of an ed25519 public key over 32 random bytes: every value is this run's, none is anyone's key.
    return "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + secrets.token_bytes(32)).decode()


def row(identity: str, entrances: tuple[str, ...] = fleet.ENTRANCES, system: str = "windows", to: str | None = None) -> dict:
    value = {"id": identity, "kind": fleet.KIND, "os": system, "entrances": list(entrances),
             "recipient": recipient() if to is None else to, "ssh_key": public_key()}
    if entrances:
        value[fleet.HOST_KEY] = public_key()
        value[fleet.LOGIN] = "user0"
    return value


# Two places and one terminal that offers no entrance, in an order that is not the sealed tree's.
ROWS = [row("probe0"), row("probe1", system="nixos"), row("probe0.user", entrances=())]
# The apply's token as the token root's state holds it, and the issuer that only the token's entry may read.
APPLY_TOKEN = "cf-" + secrets.token_urlsafe(24)
ISSUER = "cf-" + secrets.token_urlsafe(24)


def held(token: str | None = APPLY_TOKEN, declared: list[str] | None = None) -> dict:
    words = list(jev.FLEET_TOKEN_DECLARED) if declared is None else declared
    return {"fleet_apply": {"sensitive": True, "type": "object", "value": {"token": token, "declared": words}}}


VALUES = {
    "ENVS_EFFECT_TOOLCHAIN": fixtures.MANIFEST,
    "VERSA_STATE_PASSPHRASE": secrets.token_hex(32),
    "CLOUDFLARE_ACCOUNT_ID": fixtures.ACCOUNT_ID,
    "CLOUDFLARE_ZONE_ID": secrets.token_hex(16),
    "VERSA_SERVICE_TOKEN_DURATION": f"{secrets.randbelow(90000) + 10000}h",
    jev.ROOT_STATE_GIT_TOKEN: REF_TOKEN,
}


def issued(rows: list[dict]) -> dict[str, dict]:
    return {item["id"]: {"service_token_id": secrets.token_hex(16) + ".access", "service_token_value": secrets.token_hex(32),
                         "tunnel_token": secrets.token_urlsafe(120) if item["entrances"] else None} for item in rows}


ISSUED = issued(ROWS)
PRIVATE = [*(VALUES[name] for name in jev.FLEET_SECRETS), REF_TOKEN, APPLY_TOKEN, ISSUER,
           *(value for entry in ISSUED.values() for value in entry.values() if value is not None)]


def envelope(to: str, keys: tuple[str, ...], data: str = "fixture") -> bytes:
    # The closure sops' own layout (see checks/test_versa_root.py): the recipient is the age item's second key.
    body = "".join(f"{key}: ENC[AES256_GCM,data:{data}]\n" for key in keys)
    age = ("    age:\n        - enc: |\n            -----BEGIN AGE ENCRYPTED FILE-----\n"
           f"            {data}\n          recipient: {to}\n")
    return (body + "sops:\n" + age).encode()


def fresh_root(rows: list[dict]) -> Path:
    # This revision's list is the test's own, whatever the checkout holds.
    root = fixtures.copy_root()
    (root / fleet.FLEET).write_text("".join(json.dumps(item, sort_keys=True) + "\n" for item in rows), encoding="utf-8")
    jev.validate_contracts(root)
    return root


def snapshot(root: Path) -> dict[str, bytes]:
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in jev.repository_files(root)}


class Children:
    # Fake git, OpenTofu and sops. state_ref and sealed_ref are each ref's ls-remote exit; fail names one step that
    # returns non-zero (fail_at: only its n-th call); to is a recipient the fake sops seals for instead of the one it
    # was given; token is what the token root's state answers, one value or one per `output` in turn.
    def __init__(self, credentials: dict | None = None, state_ref: int = 0, sealed_ref: int = 2,
                 fail: str | None = None, to: str | None = None, token: dict | list | None = None,
                 fail_at: int | None = None) -> None:
        self.credentials = ISSUED if credentials is None else credentials
        self.state_ref, self.sealed_ref, self.fail, self.to = state_ref, sealed_ref, fail, to
        self.token, self.fail_at, self.failing = held() if token is None else token, fail_at, 0
        self.calls: list[tuple[list[str], bytes | None, dict[str, str]]] = []

    @staticmethod
    def step(argv: list[str]) -> str:
        return argv[3] if argv[0] == TOOLS["git"] else argv[2] if argv[0] == TOOLS["tofu"] else "sops"

    def __call__(self, argv, input_data, env):
        argv, env = list(argv), dict(env or {})
        self.calls.append((argv, input_data, env))
        assert not any(value in item for value in PRIVATE for item in argv), "a value reached an argument"
        assert jev.ROOT_STATE_GIT_TOKEN not in env, "the ref principal reached a non-backend child"
        step = self.step(argv)
        code = 0
        if step == self.fail:
            self.failing += 1
            code = 1 if self.fail_at in (None, self.failing) else 0
        if step == "ls-remote":
            code = self.state_ref if argv[-1] == jev.FLEET_STATE_BACKEND["ref"] else self.sealed_ref
        body = b""
        if step == "commit-tree":
            body = (STATE_COMMIT if argv[-1] == "tofu-state" else SEAL_COMMIT).encode() + b"\n"
        elif step == "rev-parse":
            body = TIP.encode() + b"\n"
        elif step == "hash-object":
            body = hashlib.sha1(input_data or b"").hexdigest().encode() + b"\n"
        elif step == "mktree":
            body = TREE.encode() + b"\n"
        elif step == "output" and argv[-1] == "credentials":
            body = json.dumps(self.credentials).encode() + b"\n"
        elif step == "output":
            # The token root's `output -json`: every output of its state at once.
            assert argv[3:] == ["-json"], argv
            body = json.dumps(self.token.pop(0) if isinstance(self.token, list) else self.token).encode() + b"\n"
        elif step == "sops":
            body = envelope(self.to or env.get("SOPS_AGE_RECIPIENTS", ""), tuple(json.loads(input_data)))
        return subprocess.CompletedProcess(argv, code, stdout=body if code == 0 else b"", stderr=b"synthetic")

    def steps(self) -> list[str]:
        return [self.step(argv) for argv, _, _ in self.calls]

    def of(self, tool: str, step: str | None = None) -> list[tuple[list[str], bytes | None, dict[str, str]]]:
        return [call for call in self.calls if call[0][0] == TOOLS[tool] and (step is None or self.step(call[0]) == step)]


class Backend:
    # A fake loopback upstream child: its GET reply decides PRESENT/ABSENT/UNKNOWN; stop is recorded.
    def __init__(self, reply: tuple[int, bytes] = (204, b"")) -> None:
        self.reply, self.spawned, self.gets, self.stopped = reply, [], [], False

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
        return self.reply


def operate(root: Path, children: Children, backend: Backend, values: dict[str, str]) -> tuple[dict | None, dict[str, str]]:
    progress: dict[str, str] = {}
    result = None
    with fixtures.environment(values):
        try:
            result = jev.fleet_root(root, runner=children, spawn=backend.spawn, local_get=backend.get,
                                    sleep=lambda _: None, progress=progress)
        except jev.EnvsError as exc:
            assert not any(value in str(exc) for value in PRIVATE), "a refusal carries a value"
    assert not {"import", "destroy", "force-unlock"} & set(children.steps()), children.steps()
    assert not backend.spawned or backend.stopped, "the loopback backend outlived its operation"
    return result, progress


def test_apply() -> None:
    # No row and three rows, on a missing and an existing state ref, onto a missing and an existing sealed ref.
    ref = fleet.SEALED_REF
    for rows in ([], ROWS):
        credentials = {item["id"]: ISSUED[item["id"]] for item in rows}
        for state_ref, sealed_ref in ((2, 2), (0, 2), (0, 0), (2, 0)):
            root, backend = fresh_root(rows), Backend()
            children = Children(credentials, state_ref=state_ref, sealed_ref=sealed_ref)
            before = snapshot(root)
            result, progress = operate(root, children, backend, VALUES)
            ids = sorted(item["id"] for item in rows)
            assert result == {"kind": "envs.fleetRootResult.v1", "status": "PASS", "sealed_ref": ref, "sealed": ids,
                              "recipients_per_seal": 1, "commit": SEAL_COMMIT, "parent": TIP if sealed_ref == 0 else None,
                              "state_ref": "refs/heads/tofu-state", "target_apply": "NOT_RUN",
                              "client_access": "UNPROVED"}, result
            assert progress == {"stage": "publish"}, progress
            # Nothing in the tree is written: no envelope, no plane change, so no handoff follows an apply.
            assert snapshot(root) == before, "the entry wrote in the tree"
            assert children.steps() == [
                "init", "output",
                "ls-remote", *(["commit-tree", "push"] if state_ref == 2 else []), "init", "apply", "output",
                *["sops"] * len(rows), "ls-remote", *(["fetch", "rev-parse"] if sealed_ref == 0 else []),
                *["hash-object"] * len(rows), "mktree", "commit-tree", "push"], children.steps()
            for _, _, env in children.of("git"):
                assert set(env) - AMBIENT == {"PATH", "HOME", *jev.STATE_REF_AUTHOR}, sorted(env)
            # Only the backend children hold the ref principal: one serves the token root's state path, for the read of
            # the apply's token, and then one serves the fleet's own.
            assert len(backend.spawned) == 2
            for argv, env in backend.spawned:
                assert env[jev.ROOT_STATE_GIT_TOKEN] == REF_TOKEN
                assert set(env) - AMBIENT == {"PATH", "HOME", "GIT_USERNAME", jev.ROOT_STATE_GIT_TOKEN}
            assert backend.gets[0].endswith("&ref=tofu-state&state=state%2Fdev-fleet-token.json"), backend.gets[0]
            assert backend.gets[1].endswith("&ref=tofu-state&state=state%2Fdev-fleet-cloudflare.json"), backend.gets[1]
            # The apply's token is read from the token root's state by `init` and `output` alone, in a scratch that
            # holds that root and no more, with the state's encryption and no Cloudflare token at all: nothing is
            # planned and no provider is asked.
            reading, tofu = children.of("tofu")[:2], children.of("tofu")[2:]
            token_work = Path(reading[0][0][1].removeprefix("-chdir="))
            assert [path.name for path in token_work.iterdir() if path.is_file()] == ["main.tf"]
            assert (token_work / "main.tf").read_bytes() == (root / jev.FLEET_TOKEN_CONFIG).read_bytes()
            assert reading[0][0][2:] == ["init", "-input=false", "-no-color", "-lock=true",
                                         *jev.root_backend_config(backend.gets[0])]
            assert reading[1][0][2:] == ["output", "-json"]
            for _, stdin, env in reading:
                assert stdin is None and set(env) - AMBIENT == {
                    "PATH", "HOME", "TF_ENCRYPTION", "TF_IN_AUTOMATION", "TF_INPUT"}, sorted(env)
                assert env["TF_ENCRYPTION"] == jev.encryption_config("kt", VALUES["VERSA_STATE_PASSPHRASE"])
            # OpenTofu runs in a scratch that holds the root, the list and the settings, each where the root reads it,
            # and no more.
            work = Path(tofu[0][0][1].removeprefix("-chdir="))
            scratch = work.parents[1]
            assert work == scratch / jev.FLEET_CONFIG.parent
            assert sorted(path.relative_to(scratch).as_posix() for path in scratch.rglob("*") if path.is_file()) == [
                fleet.SETTINGS.as_posix(), fleet.FLEET.as_posix(), jev.FLEET_CONFIG.as_posix()]
            assert (scratch / fleet.SETTINGS).read_bytes() == (ROOT / fleet.SETTINGS).read_bytes()
            assert (work / "main.tf").read_bytes() == (root / jev.FLEET_CONFIG).read_bytes()
            assert (scratch / fleet.FLEET).read_bytes() == (root / fleet.FLEET).read_bytes()
            assert tofu[0][0][3:] == ["-input=false", "-no-color", "-lock=true", *jev.root_backend_config(backend.gets[1])]
            assert tofu[1][0][3:] == ["-input=false", "-auto-approve", "-no-color", "-lock=true"]
            assert tofu[2][0][3:] == ["-json", "credentials"]
            zone = ingress.zone_of(ingress.declared(root)[1])
            for _, stdin, env in tofu:
                assert stdin is None and set(env) - AMBIENT == {
                    "PATH", "HOME", "CLOUDFLARE_API_TOKEN", "TF_ENCRYPTION", "TF_VAR_account_id", "TF_VAR_zone_id",
                    "TF_VAR_zone", "TF_VAR_service_token_duration", "TF_IN_AUTOMATION", "TF_INPUT"}, sorted(env)
                # Its own key name on the shared passphrase; the zone is the one the declared names share.
                assert env["TF_ENCRYPTION"] == jev.encryption_config("kf", VALUES["VERSA_STATE_PASSPHRASE"])
                assert env["CLOUDFLARE_API_TOKEN"] == APPLY_TOKEN
                assert (env["TF_VAR_account_id"], env["TF_VAR_zone_id"], env["TF_VAR_zone"],
                        env["TF_VAR_service_token_duration"]) == (
                    VALUES["CLOUDFLARE_ACCOUNT_ID"], VALUES["CLOUDFLARE_ZONE_ID"], zone,
                    VALUES["VERSA_SERVICE_TOKEN_DURATION"])
            # One seal per row, for that row's recipient alone; the Tunnel's token only where the row offers an entrance.
            sealed = {}
            for item, (_, stdin, env) in zip(rows, children.of("sops"), strict=True):
                assert set(env) - AMBIENT <= {"PATH", "HOME", "SOPS_AGE_RECIPIENTS"}
                assert env["SOPS_AGE_RECIPIENTS"] == item["recipient"]
                entry = ISSUED[item["id"]]
                expected = {"FLEET_ACCESS_CLIENT_ID": entry["service_token_id"],
                            "FLEET_ACCESS_CLIENT_SECRET": entry["service_token_value"]}
                if item["entrances"]:
                    expected["FLEET_TUNNEL_TOKEN"] = entry["tunnel_token"]
                assert json.loads(stdin) == expected and list(json.loads(stdin)) == list(expected)
                sealed[fleet.sealed_path(item["id"])] = envelope(item["recipient"], tuple(expected))
            # The sealed ref's tree is exactly one file per row, and its commit's one parent is the tip that was read.
            git = children.of("git")
            publish = git[3 if state_ref == 2 else 1:]
            assert publish[0][0][1:] == ["-C", str(root), "ls-remote", "--exit-code", URL, ref]
            if sealed_ref == 0:
                assert publish[1][0][3:] == ["fetch", "--quiet", "--no-tags", URL, ref]
                assert publish[2][0][3:] == ["rev-parse", "--verify", "FETCH_HEAD^{commit}"]
            assert [stdin for _, stdin, _ in children.of("git", "hash-object")] == [sealed[name] for name in sorted(sealed)]
            (argv, listing, _), = children.of("git", "mktree")
            assert listing == "".join(f"100644 blob {hashlib.sha1(sealed[name]).hexdigest()}\t{name}\n"
                                      for name in sorted(sealed)).encode()
            assert sorted(sealed) == [f"{identity}.sops.yaml" for identity in ids]
            assert publish[-2][0][3:] == ["commit-tree", TREE, *(["-p", TIP] if sealed_ref == 0 else []), "-m", MESSAGE]
            assert publish[-1][0][3:] == ["push", f"--force-with-lease={ref}:{TIP if sealed_ref == 0 else ''}", URL,
                                         f"{SEAL_COMMIT}:{ref}"]
            assert not any(value in json.dumps(result) for value in PRIVATE)


def test_red() -> None:
    # Every refusal names its stage, stops the backend it started, publishes nothing and changes nothing in the tree.
    took = ["init", "output"]
    head = [*took, "ls-remote", "init", "apply", "output"]
    swapped = {**ISSUED, "probe0.user": {**ISSUED["probe0.user"], "tunnel_token": ISSUED["probe0"]["tunnel_token"]}}
    absent = {**ISSUED, "probe1": {**ISSUED["probe1"], "tunnel_token": None}}
    cases = (
        ({"VERSA_STATE_PASSPHRASE": "z" * 64}, Children(), Backend(), "gate", []),
        # The apply's token is the token root's state's: a state that holds none, one without its value, one that is
        # not a token or one issued for another declaration stops before the fleet root's own state is touched.
        ({}, Children(token={}), Backend(), "token", took),
        ({}, Children(token=held(None)), Backend(), "token", took),
        ({}, Children(token=held("two words")), Backend(), "token", took),
        ({}, Children(token=held(declared=list(jev.FLEET_TOKEN_DECLARED)[:-1])), Backend(), "token", took),
        ({}, Children(token=held(declared=[*jev.FLEET_TOKEN_DECLARED, "Zone Write@com.cloudflare.api.account.zone"])),
         Backend(), "token", took),
        ({}, Children(fail="output", fail_at=1), Backend(), "token_output", took),
        ({"CLOUDFLARE_ZONE_ID": "not-a-zone"}, Children(), Backend(), "gate", []),
        ({jev.ROOT_STATE_GIT_TOKEN: ""}, Children(), Backend(), "gate", []),
        ({}, Children(state_ref=128), Backend(), "state_ref", [*took, "ls-remote"]),
        ({}, Children(state_ref=2, fail="push"), Backend(), "state_ref", [*took, "ls-remote", "commit-tree", "push"]),
        ({}, Children(), Backend((500, b"")), "token_backend", []),
        ({}, Children(fail="init"), Backend(), "token_init", took[:1]),
        ({}, Children(fail="init", fail_at=2), Backend(), "init", head[:4]),
        # A held lock (or any apply failure) refuses; nothing is unlocked or retried.
        ({}, Children(fail="apply"), Backend(), "apply", head[:5]),
        # The output is one entry per row: an id without a row, or a row without an entry, is refused before any seal.
        ({}, Children({**ISSUED, "probe9": ISSUED["probe0"]}), Backend(), "output", head),
        ({}, Children({key: value for key, value in ISSUED.items() if key != "probe1"}), Backend(), "output", head),
        # A Tunnel token for a terminal that offers no entrance, or none for one that does: refused where it is seen.
        ({}, Children(swapped), Backend(), "seal", [*head, "sops", "sops"]),
        ({}, Children(absent), Backend(), "seal", [*head, "sops"]),
        ({}, Children(fail="sops"), Backend(), "seal", [*head, "sops"]),
        # A seal for another recipient than its row's is refused, and no seal of this run is published.
        ({}, Children(to=recipient()), Backend(), "seal", [*head, "sops"]),
        ({}, Children(sealed_ref=128), Backend(), "publish", [*head, *["sops"] * 3, "ls-remote"]),
        ({}, Children(sealed_ref=0, fail="fetch"), Backend(), "publish", [*head, *["sops"] * 3, "ls-remote", "fetch"]),
        ({}, Children(fail="mktree"), Backend(), "publish",
         [*head, *["sops"] * 3, "ls-remote", *["hash-object"] * 3, "mktree"]),
        # A sealed ref that moved since it was read refuses the leased push; nothing is forced.
        ({}, Children(sealed_ref=0, fail="push"), Backend(), "publish",
         [*head, *["sops"] * 3, "ls-remote", "fetch", "rev-parse", *["hash-object"] * 3, "mktree", "commit-tree", "push"]),
    )
    for overrides, children, backend, stage, steps in cases:
        root = fresh_root(ROWS)
        before = snapshot(root)
        result, progress = operate(root, children, backend, {**VALUES, **overrides})
        assert result is None and progress["stage"] == stage and children.steps() == steps, (
            stage, progress, children.steps())
        assert snapshot(root) == before, f"a refusal at {stage} changed a data file"
        pushes = [argv for argv, _, _ in children.of("git", "push") if argv[-1].endswith(fleet.SEALED_REF)]
        assert stage == "publish" and steps[-1] == "push" or not pushes, f"a refusal at {stage} published"
    # A missing input is named with its closed reason, before any child.
    for name in ("VERSA_STATE_PASSPHRASE", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_ZONE_ID",
                 "VERSA_SERVICE_TOKEN_DURATION"):
        root, children, backend = fresh_root(ROWS), Children(), Backend()
        values = {key: value for key, value in VALUES.items() if key != name}
        saved = os.environ.pop(name, None)
        try:
            result, progress = operate(root, children, backend, values)
        finally:
            if saved is not None:
                os.environ[name] = saved
        assert result is None and progress == {"stage": "gate", "input": name, "reason": "missing"}, progress
        assert not children.calls and not backend.spawned
    # A row that is not a fleet row stops the entry before any input is read.
    root, children, backend = fresh_root(ROWS), Children(), Backend()
    with (root / fleet.FLEET).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({**row("probe2"), "note": "x"}) + "\n")
    result, progress = operate(root, children, backend, VALUES)
    assert result is None and progress == {"stage": "rows"} and not children.calls and not backend.spawned, progress
    # The zone is written once: a tree whose settings name another zone than its declared names share is refused by
    # the entry before any input is read.
    root, children, backend = fresh_root(ROWS), Children(), Backend()
    decided = (root / fleet.SETTINGS).read_text(encoding="utf-8")
    assert decided.count(f'"{fleet.ZONE}"') == 1
    (root / fleet.SETTINGS).write_text(decided.replace(f'"{fleet.ZONE}"', '"other.example"'), encoding="utf-8")
    result, progress = operate(root, children, backend, VALUES)
    assert result is None and progress == {"stage": "rows"} and not children.calls and not backend.spawned, progress
    # A Secret's value in a tracked file is refused at gate.
    root, children, backend = fresh_root(ROWS), Children(), Backend()
    (root / "contracts/note.txt").write_text(VALUES["VERSA_STATE_PASSPHRASE"])
    result, progress = operate(root, children, backend, VALUES)
    assert result is None and progress["stage"] == "gate" and not children.calls and not backend.spawned, progress
    # The apply's token in a tracked file is refused where it is taken, before the fleet root's state is touched.
    root, children, backend = fresh_root(ROWS), Children(), Backend()
    (root / "contracts/note.txt").write_text(APPLY_TOKEN)
    result, progress = operate(root, children, backend, VALUES)
    assert result is None and progress["stage"] == "token" and children.steps() == took, progress
    # The issuer is not the apply's: a run that is given one does not pass it to any child.
    root, children, backend = fresh_root(ROWS), Children(), Backend()
    result, progress = operate(root, children, backend, {**VALUES, jev.FLEET_TOKEN_ISSUER: ISSUER})
    assert result is not None and result["status"] == "PASS"
    assert not any(ISSUER in value for _, _, env in children.calls for value in env.values())
    assert not any(ISSUER in value for _, env in backend.spawned for value in env.values())


class Reach:
    # The token's own verify and the four routes, each answered 200; `refuse` names one route that answers 403.
    def __init__(self, refuse: str | None = None, status: str = "active") -> None:
        self.refuse, self.status, self.paths = refuse, status, []

    def __call__(self, method: str, path: str, token: str, body: object) -> tuple[int, object]:
        assert method == "GET" and body is None and token == APPLY_TOKEN, (method, path)
        self.paths.append(path)
        if self.refuse is not None and self.refuse in path:
            return 403, {"success": False, "errors": [{"code": 9109}]}
        if path == "/user/tokens/verify":
            return 200, {"success": True, "result": {"status": self.status}}
        return 200, {"success": True, "result": []}


def operate_token(root: Path, children: Children, backend: Backend, values: dict[str, str],
                  api: Reach) -> tuple[dict | None, dict[str, str]]:
    progress: dict[str, str] = {}
    result = None
    with fixtures.environment(values):
        try:
            result = jev.fleet_token(root, api=api, runner=children, spawn=backend.spawn, local_get=backend.get,
                                     sleep=lambda _: None, progress=progress)
        except jev.EnvsError as exc:
            assert not any(value in str(exc) for value in PRIVATE), "a refusal carries a value"
    assert not {"import", "destroy", "force-unlock"} & set(children.steps()), children.steps()
    assert not backend.spawned or backend.stopped, "the loopback backend outlived its operation"
    if result is not None:
        assert not any(value in json.dumps(result) for value in PRIVATE)
    return result, progress


def test_token() -> None:
    # The token's entry, with the issuer placed and without it. Nothing in the tree is written either way.
    account, zone = VALUES["CLOUDFLARE_ACCOUNT_ID"], VALUES["CLOUDFLARE_ZONE_ID"]
    routes = ["/user/tokens/verify", f"/accounts/{account}/cfd_tunnel?per_page=5",
              f"/accounts/{account}/access/apps?per_page=5", f"/accounts/{account}/access/service_tokens?per_page=5",
              f"/zones/{zone}/dns_records?per_page=5"]
    placed, absent = {**VALUES, jev.FLEET_TOKEN_ISSUER: ISSUER}, {**VALUES, jev.FLEET_TOKEN_ISSUER: ""}
    passed = {"kind": "envs.fleetTokenResult.v1", "status": "PASS", "reach": "PASS", "state_ref": "refs/heads/tofu-state"}
    # With the issuer: the root is applied on its own state path (created when the ref is missing), the token is read
    # back, it reaches its routes, and a refresh-only plan answers that the API holds the declared policies.
    for state_ref in (0, 2):
        root, children, backend, api = fresh_root(ROWS), Children(state_ref=state_ref), Backend(), Reach()
        before = snapshot(root)
        result, progress = operate_token(root, children, backend, placed, api)
        assert result == {**passed, "token_source": "ISSUED", "issued_permissions": "DECLARATION"}, result
        assert progress == {"stage": "done"} and snapshot(root) == before, progress
        assert children.steps() == ["ls-remote", *(["commit-tree", "push"] if state_ref == 2 else []), "init", "apply",
                                    "output", "plan"], children.steps()
        assert api.paths == routes, api.paths
        (argv, env), = backend.spawned
        assert env[jev.ROOT_STATE_GIT_TOKEN] == REF_TOKEN
        assert backend.gets[0].endswith("&ref=tofu-state&state=state%2Fdev-fleet-token.json"), backend.gets[0]
        tofu = children.of("tofu")
        work = Path(tofu[0][0][1].removeprefix("-chdir="))
        assert (work / "main.tf").read_bytes() == (root / jev.FLEET_TOKEN_CONFIG).read_bytes()
        assert tofu[1][0][2:] == ["apply", "-input=false", "-auto-approve", "-no-color", "-lock=true"]
        assert tofu[2][0][2:] == ["output", "-json"]
        assert tofu[3][0][2:] == ["plan", "-input=false", "-no-color", "-lock=false", "-refresh=true",
                                  "-detailed-exitcode"]
        for _, stdin, env in tofu:
            # The issuer reaches the OpenTofu children under the provider's name; the state has its own key name.
            assert stdin is None and set(env) - AMBIENT == {
                "PATH", "HOME", "CLOUDFLARE_API_TOKEN", "TF_ENCRYPTION", "TF_VAR_account_id", "TF_VAR_zone_id",
                "TF_IN_AUTOMATION", "TF_INPUT"}, sorted(env)
            assert env["CLOUDFLARE_API_TOKEN"] == ISSUER and env["TF_VAR_account_id"] == account
            assert env["TF_VAR_zone_id"] == zone
            assert env["TF_ENCRYPTION"] == jev.encryption_config("kt", VALUES["VERSA_STATE_PASSPHRASE"])
        assert all("CLOUDFLARE_API_TOKEN" not in env for _, _, env in children.of("git"))
    # A state that keeps the token but lost its value is finished by replacing the token, once.
    root, backend, api = fresh_root(ROWS), Backend(), Reach()
    children = Children(token=[held(None), held()])
    result, progress = operate_token(root, children, backend, placed, api)
    assert result == {**passed, "token_source": "REPLACED", "issued_permissions": "DECLARATION"}, result
    applies = [argv[2:] for argv, _, _ in children.of("tofu", "apply")]
    assert applies == [["apply", "-input=false", "-auto-approve", "-no-color", "-lock=true"],
                       ["apply", "-input=false", "-auto-approve", "-no-color", "-lock=true",
                        f"-replace={jev.FLEET_TOKEN_RESOURCE}"]], applies
    # Without the issuer: nothing is applied and nothing is planned. The state's token is taken as it is, and proved.
    root, children, backend, api = fresh_root(ROWS), Children(), Backend(), Reach()
    before = snapshot(root)
    result, progress = operate_token(root, children, backend, absent, api)
    assert result == {**passed, "token_source": "STATE", "issued_permissions": "NOT_READ"}, result
    assert children.steps() == ["ls-remote", "init", "output"] and api.paths == routes and snapshot(root) == before
    for _, stdin, env in children.of("tofu"):
        assert set(env) - AMBIENT == {"PATH", "HOME", "TF_ENCRYPTION", "TF_IN_AUTOMATION", "TF_INPUT"}, sorted(env)
    # The refusals: each names its stage and, where only the issuer can make it right, the issuer as the missing input.
    missing = {"input": jev.FLEET_TOKEN_ISSUER, "reason": "missing"}
    short = held(declared=list(jev.FLEET_TOKEN_DECLARED)[1:])
    cases = (
        # No token in the state, one without its value, or one issued for another declaration, and no issuer.
        (absent, Children(token={}), Reach(), {"stage": "output", **missing}, ["ls-remote", "init", "output"], 0),
        (absent, Children(token=held(None)), Reach(), {"stage": "output", **missing}, ["ls-remote", "init", "output"], 0),
        (absent, Children(token=short), Reach(), {"stage": "output", **missing}, ["ls-remote", "init", "output"], 0),
        # A token the API no longer lets in, or lets in at fewer routes than the apply uses.
        (absent, Children(), Reach("verify"), {"stage": "cloudflare_verify_http_auth", **missing},
         ["ls-remote", "init", "output"], 1),
        (absent, Children(), Reach("dns_records"), {"stage": "cloudflare_dns_http_auth", **missing},
         ["ls-remote", "init", "output"], 5),
        (absent, Children(), Reach(status="disabled"), {"stage": "cloudflare_verify_response", **missing},
         ["ls-remote", "init", "output"], 1),
        # With the issuer placed, a route that refuses is the declaration's (or the issuer's owner's): no input is named.
        (placed, Children(), Reach("service_tokens"), {"stage": "cloudflare_service_tokens_http_auth"},
         ["ls-remote", "init", "apply", "output"], 4),
        # A token that still has no value after the replace, or a state whose words differ after an apply.
        (placed, Children(token=[held(None), held(None)]), Reach(), {"stage": "output"},
         ["ls-remote", "init", "apply", "output", "apply", "output"], 0),
        (placed, Children(token=short), Reach(), {"stage": "output"}, ["ls-remote", "init", "apply", "output"], 0),
        # A token whose policies the API no longer matches: the refresh-only plan would change something.
        (placed, Children(fail="plan"), Reach(), {"stage": "issued_permissions"},
         ["ls-remote", "init", "apply", "output", "plan"], 5),
        (placed, Children(fail="apply"), Reach(), {"stage": "apply"}, ["ls-remote", "init", "apply"], 0),
        ({**VALUES, jev.FLEET_TOKEN_ISSUER: "two words"}, Children(), Reach(),
         {"stage": "gate", "input": jev.FLEET_TOKEN_ISSUER, "reason": "shape"}, [], 0),
        ({**absent, "VERSA_STATE_PASSPHRASE": "z" * 64}, Children(), Reach(),
         {"stage": "gate", "input": "VERSA_STATE_PASSPHRASE", "reason": "shape"}, [], 0),
    )
    for values, children, api, expected, steps, asked in cases:
        root, backend = fresh_root(ROWS), Backend()
        before = snapshot(root)
        result, progress = operate_token(root, children, backend, values, api)
        assert result is None and progress == expected and children.steps() == steps, (expected, progress, children.steps())
        assert len(api.paths) == asked and snapshot(root) == before, (expected, api.paths)
    # The issuer or the issued token in a tracked file is refused.
    for text, values, stage in ((ISSUER, placed, "gate"), (APPLY_TOKEN, absent, "output")):
        root, children, backend, api = fresh_root(ROWS), Children(), Backend(), Reach()
        (root / "contracts/note.txt").write_text(text)
        result, progress = operate_token(root, children, backend, values, api)
        assert result is None and progress["stage"] == stage and not api.paths, progress
    # The entry's failure is one closed line.
    root = fresh_root(ROWS)
    out, err = io.StringIO(), io.StringIO()
    saved = os.environ.pop("VERSA_STATE_PASSPHRASE", None)
    try:
        with fixtures.environment({key: value for key, value in absent.items() if key != "VERSA_STATE_PASSPHRASE"}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = jev.main(["--root", str(root), "fleet-token"])
    finally:
        if saved is not None:
            os.environ["VERSA_STATE_PASSPHRASE"] = saved
    assert code == 1 and out.getvalue() == "" \
        and err.getvalue() == "FLEET_TOKEN=RED: envs at gate: VERSA_STATE_PASSPHRASE missing\n", err.getvalue()


def test_contract() -> None:
    # The plane: the Environment's shared inputs and no other, its own state path, and never ACTIVE (it has no envelope
    # in this tree, so an apply changes no row).
    rows = {item["id"]: item for item in jev.load_jsonl(ROOT / jev.ENVIRONMENTS)}
    plane, versa = rows[jev.FLEET_PLANE], rows[jev.VERSA_PLANE]
    assert plane["github_environment"] == versa["github_environment"] and plane["target_kind"] == "sealed_ref"
    names = {entry["name"] for group in ("required_secrets", "required_variables") for entry in plane[group]}
    assert names < {entry["name"] for group in ("required_secrets", "required_variables") for entry in versa[group]}, \
        "the fleet root asks the Environment for a value the versa root does not already declare"
    assert not any("RECIPIENT" in name for name in names), "the fleet root takes a recipient from the Environment"
    assert plane["state_backend"] == jev.FLEET_STATE_BACKEND and jev.FLEET_STATE_BACKEND["ref"] == versa["state_backend"]["ref"]
    assert len({jev.FLEET_ROOT_KEY, jev.FLEET_TOKEN_ROOT_KEY, jev.ROOT_KEY_NAME, jev.ZONE_READ_ROOT_KEY}) == 4, \
        "two roots share one key name"
    # No Cloudflare token is an Environment value of the fleet: the apply's is issued by the token root, whose plane
    # declares the issuer (transient) and the same passphrase, on a state path of its own.
    token_plane = rows[jev.FLEET_TOKEN_PLANE]
    assert not any("API_TOKEN" in name or "ISSUER" in name for name in names), names
    assert [(entry["name"], entry["lifecycle"]) for entry in token_plane["required_secrets"]] == [
        (jev.FLEET_TOKEN_ISSUER, "transient"), ("VERSA_STATE_PASSPHRASE", "persistent")]
    assert token_plane["state_backend"] == jev.FLEET_TOKEN_STATE_BACKEND and token_plane["target_kind"] == "token_root"
    assert set(jev.FLEET_TOKEN_INPUTS) == {entry["name"] for group in ("required_secrets", "required_variables")
                                           for entry in token_plane[group]} - {jev.FLEET_TOKEN_ISSUER}
    assert jev.FLEET_TOKEN_STATE_BACKEND["state_path"] not in (
        jev.FLEET_STATE_BACKEND["state_path"], jev.ZONE_READ_STATE_BACKEND["state_path"])

    def red(mutate) -> None:
        root = fresh_root([])
        values = jev.load_jsonl(root / jev.ENVIRONMENTS)
        mutate(next(item for item in values if item["id"] == jev.FLEET_PLANE))
        jev.write_jsonl(root / jev.ENVIRONMENTS, values)
        try:
            jev.validate_contracts(root)
        except jev.EnvsError:
            return
        raise AssertionError("an invalid fleet plane was accepted")

    red(lambda item: item.update(migration_state="ACTIVE", active_github_environment="dev-projection"))
    red(lambda item: item.update(state_backend=jev.VERSA_STATE_BACKEND))
    red(lambda item: item.update(state_backend={**jev.FLEET_STATE_BACKEND, "lock_ref": jev.VERSA_STATE_BACKEND["lock_ref"]}))
    red(lambda item: item.update(target_kind="public_sops"))
    red(lambda item: item["required_variables"].append({"name": "FLEET_AGE_RECIPIENT", "type": "age_recipient",
                                                        "lifecycle": "persistent"}))
    red(lambda item: item["required_variables"].pop())
    # A seal is one recipient and exactly its keys.
    to, keys = recipient(), (*jev.FLEET_KEYS, jev.FLEET_TUNNEL_KEY)
    jev.validate_fleet_ciphertext(envelope(to, keys), None, to, keys)
    for data, expected in ((envelope(to, keys), jev.FLEET_KEYS), (envelope(to, jev.FLEET_KEYS), keys),
                           (envelope(recipient(), keys), keys), (envelope(to, (*keys, "EXTRA")), keys)):
        try:
            jev.validate_fleet_ciphertext(data, None, to, expected)
        except jev.EnvsError:
            continue
        raise AssertionError("an invalid fleet seal was accepted")


def test_main() -> None:
    # The entry's failure is one closed line: a kind, a stage and the refused input's name and reason; never a value.
    root = fresh_root(ROWS)
    name = "VERSA_STATE_PASSPHRASE"
    saved = os.environ.pop(name, None)
    out, err = io.StringIO(), io.StringIO()
    try:
        with fixtures.environment({key: value for key, value in VALUES.items() if key != name}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = jev.main(["--root", str(root), "fleet-root"])
    finally:
        if saved is not None:
            os.environ[name] = saved
    assert code == 1 and out.getvalue() == "" and err.getvalue() == f"FLEET_ROOT=RED: envs at gate: {name} missing\n", \
        err.getvalue()


def run(argv: list[str], env: dict[str, str], stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(argv, env=env, input=stdin, capture_output=True, check=False)


def real(bin_dir: str, keygen_bin: str) -> None:
    # The closure git and sops, throwaway age identities and a local repository in the repository's place: each seal is
    # opened by its own row's identity and by no other, and the sealed ref is created empty, then holds exactly one file
    # per row, then loses a removed row's file — each commit with the previous tip as its one parent.
    tools = {name: os.path.realpath(os.path.join(bin_dir, name)) for name in ("git", "sops")}
    keygen = os.path.realpath(keygen_bin)
    for path in (*tools.values(), keygen):
        assert path.startswith("/nix/store/") and os.access(path, os.X_OK), f"not a locked store tool: {path}"
    work = Path(tempfile.mkdtemp(prefix="envs-fleet-root-real-"))
    base = {"PATH": os.path.dirname(tools["git"]), "HOME": str(work)}
    bare, root, home = work / "srv" / "roccho-org" / "envs.git", work / "checkout", work / "home"
    home.mkdir(mode=0o700)
    for argv in ([tools["git"], "init", "-q", "--bare", str(bare)], [tools["git"], "init", "-q", str(root)]):
        assert run(argv, base).returncode == 0, argv
    host = jev.STATE_GIT_HOST
    jev.STATE_GIT_HOST = (work / "srv").as_uri()
    keys = {name: work / f"{name}.key" for name in ("probe0", "probe1", "probe0.user", "other")}
    ref = fleet.SEALED_REF

    def tree() -> list[str]:
        listed = run([tools["git"], "--git-dir", str(bare), "ls-tree", "-r", "--name-only", ref], base)
        assert listed.returncode == 0
        return listed.stdout.decode().split()

    def parents() -> list[str]:
        listed = run([tools["git"], "--git-dir", str(bare), "rev-list", "--parents", "-n", "1", ref], base)
        assert listed.returncode == 0
        return listed.stdout.decode().split()

    try:
        to = {}
        for name, key in keys.items():
            assert run([keygen, "-o", str(key)], base).returncode == 0
            to[name] = run([keygen, "-y", str(key)], base).stdout.decode().strip()
        rows = [row("probe0", to=to["probe0"]), row("probe1", system="nixos", to=to["probe1"]),
                row("probe0.user", entrances=(), to=to["probe0.user"])]
        values = issued(rows)
        tips: list[str] = []
        for now in ([], rows, rows[1:]):
            sealed = jev.seal_fleet_output(root, tools, now, {item["id"]: values[item["id"]] for item in now}, str(home),
                                           jev.default_runner)
            published = jev.publish_fleet_seals(root, tools, jev.default_runner, home, ref,
                                                {fleet.sealed_path(name): data for name, data in sealed.items()})
            assert tree() == sorted(fleet.sealed_path(item["id"]) for item in now), tree()
            assert parents() == [published["commit"], *tips[-1:]] and published["parent"] == (tips[-1] if tips else None)
            tips.append(published["commit"])
            for item in now:
                stored = run([tools["git"], "--git-dir", str(bare), "show", f"{ref}:{fleet.sealed_path(item['id'])}"], base)
                assert stored.returncode == 0 and stored.stdout == sealed[item["id"]]
                text = stored.stdout.decode()
                assert text.count("recipient:") == 1 and item["recipient"] in text
                file = work / "seal.sops.yaml"
                file.write_bytes(stored.stdout)
                entry = values[item["id"]]
                expected = {"FLEET_ACCESS_CLIENT_ID": entry["service_token_id"],
                            "FLEET_ACCESS_CLIENT_SECRET": entry["service_token_value"]}
                if item["entrances"]:
                    expected["FLEET_TUNNEL_TOKEN"] = entry["tunnel_token"]
                for name, key in keys.items():
                    opened = run([tools["sops"], "--decrypt", "--input-type", "yaml", "--output-type", "json", str(file)],
                                 {**base, "SOPS_AGE_KEY_FILE": str(key)})
                    assert (opened.returncode == 0) == (name == item["id"]), (item["id"], name)
                    assert name != item["id"] or json.loads(opened.stdout) == expected
        # A push leased on a tip the ref has left is refused: the ref stays where the other writer put it.
        stale = run([tools["git"], "-C", str(root), "push", f"--force-with-lease={ref}:{tips[0]}", jev.state_repository(
            jev.FLEET_STATE_BACKEND), f"{tips[1]}:{ref}"], base)
        assert stale.returncode != 0 and parents()[0] == tips[-1], "a stale lease moved the sealed ref"
        history = run([tools["git"], "--git-dir", str(bare), "log", "-p", "--all"], base)
        assert not any(value.encode() in history.stdout for entry in values.values() for value in entry.values()
                       if value is not None), "a value is on the sealed ref in the clear"
    finally:
        jev.STATE_GIT_HOST = host
        # Only the throwaway private identities are removed; the rest stays in the runner's temporary space.
        for key in keys.values():
            if key.is_file() and not key.is_symlink():
                key.unlink()
    print(f"real fleet seals and sealed ref: PASS (git and sops from {bin_dir})")


def real_token_root(bin_dir: str) -> None:
    # The token root under the closure tofu with every network route closed: init and validate, on the provider the
    # fleet root uses. It is not in a closed plan — its permission groups are a data-source read — and that is asserted
    # as the negative: with the network closed and both coordinates given, a plan cannot resolve them, which is why the
    # dispatch applies it online and only while the issuer is placed.
    tools = {"tofu": os.path.realpath(os.path.join(bin_dir, "tofu"))}
    assert tools["tofu"].startswith("/nix/store/") and os.access(tools["tofu"], os.X_OK), "not a locked store tool"
    work = Path(tempfile.mkdtemp(prefix="envs-fleet-token-real-"))
    root, home = work / "root", work / "home"
    root.mkdir()
    home.mkdir(mode=0o700)
    source = (ROOT / jev.FLEET_TOKEN_CONFIG).read_text(encoding="utf-8")
    assert source.count('  backend "http" {}\n') == 1 and 'version = "5.21.1"' in source
    (root / "main.tf").write_text(source.replace('  backend "http" {}\n', ""), encoding="utf-8")
    closed = {"HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    env = jev.clean_env(tools, {**closed, "HOME": str(home), "TF_IN_AUTOMATION": "1", "TF_INPUT": "0"})
    jev.tofu(tools, root, env, jev.default_runner, "init", "-input=false", "-no-color")
    jev.tofu(tools, root, env, jev.default_runner, "validate", "-no-color")
    lock = (root / ".terraform.lock.hcl").read_text(encoding="utf-8")
    assert 'provider "registry.opentofu.org/cloudflare/cloudflare" {\n  version     = "5.21.1"' in lock, \
        "the token root's provider is not 5.21.1"
    try:
        jev.tofu(tools, root, env, jev.default_runner, "plan", "-input=false", "-no-color", "-refresh=false",
                 "-lock=false", f"-var=account_id={secrets.token_hex(16)}", f"-var=zone_id={secrets.token_hex(16)}")
    except jev.EnvsError:
        pass
    else:
        raise AssertionError("the closed plan resolved the API; the exclusion from it would not be needed")
    print(f"real fleet token root: PASS (tofu from {bin_dir})")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tools")
    parser.add_argument("--age-keygen")
    args = parser.parse_args()
    assert (args.tools is None) == (args.age_keygen is None), "--tools and --age-keygen go together"
    try:
        jev.validate_contracts(ROOT)
        test_apply()
        test_red()
        test_token()
        test_contract()
        test_main()
        if args.tools is None:
            print("real fleet seals: NOT RUN (the check workflow runs it with --tools and --age-keygen)")
        else:
            real(args.tools, args.age_keygen)
            real_token_root(args.tools)
    finally:
        shutil.rmtree(fixtures.STORE, ignore_errors=True)
    print("FLEET_ROOT_TEST=PASS")


if __name__ == "__main__":
    main()
