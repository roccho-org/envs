#!/usr/bin/env python3
"""The fleet's state read, against a stand-in of the sealed ref in a local bare repository."""
from __future__ import annotations

import importlib.util
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "adapters" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


state = load("fleet_state")
fleet = state.fleet_module()
AGE = "023456789acdefghjklmnpqrstuvwxyz"
BASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def recipient() -> str:
    return "age1" + "".join(secrets.choice(AGE) for _ in range(58))


def key() -> str:
    return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "".join(secrets.choice(BASE) for _ in range(43))


def row(identity: str) -> dict:
    return {"id": identity, "kind": fleet.KIND, "os": fleet.SYSTEMS[0], "entrances": [], "recipient": recipient(),
            "ssh_key": key()}


def seal(*recipients: str) -> bytes:
    """The clear shape of a seal: what the sealing tool writes around the values, with stand-in ciphertext."""
    text = "FIELD: ENC[AES256_GCM,data:AA==,iv:AA==,tag:AA==,type:str]\nsops:\n    age:\n"
    for value in recipients:
        text += (f"        - recipient: {value}\n          enc: |\n            -----BEGIN AGE ENCRYPTED FILE-----\n"
                 "            -----END AGE ENCRYPTED FILE-----\n")
    return (text + "    lastmodified: \"2026-01-01T00:00:00Z\"\n    version: 3.13.2\n").encode()


def git(*arguments: str, cwd: Path | None = None) -> None:
    result = subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                             "-c", "init.defaultBranch=work", "-c", "commit.gpgsign=false", *arguments],
                            cwd=cwd, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (arguments, result.stderr[-800:])


def main() -> None:
    a, b, c = row("alpha"), row("beta.one"), row("gamma")
    rows = [a, b, c]
    stranger = recipient()
    files = {
        fleet.sealed_path("alpha"): seal(a["recipient"]),
        fleet.sealed_path("beta.one"): seal(stranger),
        fleet.sealed_path("delta"): seal(stranger),
    }
    expected = {"kind": state.KIND, "joined": "not_read", "sealed_tip": None, "seals_without_row": [fleet.sealed_path("delta")],
                "terminals": {"alpha": "sealed", "beta.one": "sealed_for_another", "gamma": "row"}}
    # The states, from rows and files alone.
    assert state.state(fleet, rows, files) == expected
    assert state.state(fleet, rows, {}) == {**expected, "seals_without_row": [],
                                            "terminals": {"alpha": "row", "beta.one": "row", "gamma": "row"}}
    assert state.state(fleet, [], {}) == {**expected, "seals_without_row": [], "terminals": {}}
    # A seal addressed to the row's recipient and to one more is not the row's alone; one that names none is no seal.
    for data in (seal(a["recipient"], stranger), seal(), b"not a seal\n"):
        assert state.state(fleet, [a], {fleet.sealed_path("alpha"): data})["terminals"] == {"alpha": "sealed_for_another"}

    # The same through git: a tree of this tree's shape, and a bare repository standing in for the public one.
    work = Path(tempfile.mkdtemp(prefix="envs-fleet-state-test-"))
    try:
        root = work / "tree"
        (root / fleet.FLEET).parent.mkdir(parents=True)
        (root / fleet.FLEET).write_text("".join(json.dumps(item, separators=(",", ":")) + "\n" for item in rows),
                                        encoding="utf-8")
        bare = work / "remote.git"
        git("init", "-q", "--bare", str(bare))
        remote = bare.as_uri()
        # No sealed ref yet: every row is a row.
        first = state.read(root, remote)
        assert first["terminals"] == {"alpha": "row", "beta.one": "row", "gamma": "row"} and first["sealed_tip"] is None
        source = work / "source"
        source.mkdir()
        git("init", "-q", cwd=source)
        for name, data in files.items():
            (source / name).write_bytes(data)
        git("add", "-A", cwd=source)
        git("commit", "-q", "-m", "seals", cwd=source)
        git("push", "-q", str(bare), f"HEAD:{fleet.SEALED_REF}", cwd=source)
        second = state.read(root, remote)
        tip = subprocess.run(["git", "rev-parse", "HEAD"], cwd=source, capture_output=True, text=True).stdout.strip()
        assert len(tip) == 40 and second == {**expected, "sealed_tip": tip}
        # The read is of the ref's tip: a seal the next apply drops is no longer reported.
        (source / fleet.sealed_path("delta")).unlink()
        (source / fleet.sealed_path("beta.one")).write_bytes(seal(b["recipient"]))
        git("add", "-A", cwd=source)
        git("commit", "-q", "-m", "seals", cwd=source)
        git("push", "-q", str(bare), f"HEAD:{fleet.SEALED_REF}", cwd=source)
        third = state.read(root, remote)
        assert third["sealed_tip"] not in (None, tip)
        assert third == {**expected, "seals_without_row": [], "sealed_tip": third["sealed_tip"],
                         "terminals": {"alpha": "sealed", "beta.one": "sealed", "gamma": "row"}}
        # The entrance prints the same, and a remote that is not there is "not read", never an empty fleet.
        result = subprocess.run([sys.executable, str(ROOT / "adapters/fleet_state.py"), "--root", str(root),
                                 "--remote", remote], capture_output=True, text=True, timeout=300)
        assert result.returncode == 0 and json.loads(result.stdout) == state.read(root, remote), result.stderr[-800:]
        result = subprocess.run([sys.executable, str(ROOT / "adapters/fleet_state.py"), "--root", str(root),
                                 "--remote", (work / "absent.git").as_uri()], capture_output=True, text=True, timeout=300)
        assert result.returncode == 1 and result.stdout == "" and result.stderr.startswith("FLEET_STATE=NOT_READ: ")
    finally:
        shutil.rmtree(work)
    print("FLEET_STATE_TEST=PASS")


if __name__ == "__main__":
    main()
