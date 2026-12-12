#!/usr/bin/env python3
"""The NixOS join, against a stand-in of the fleet's address and the real pinned age, sops and ssh-keygen (on PATH)."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location("envs_test_" + name, ROOT / "adapters" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


join, fleet = load("join"), load("fleet")
BASE = "https://raw.githubusercontent.com/roccho-org/envs/proposals/"
VALUES = {"FLEET_ACCESS_CLIENT_ID": "id-" + "a" * 30, "FLEET_ACCESS_CLIENT_SECRET": "secret-" + "b" * 60}


def refused(action, pattern: str) -> None:
    try:
        action()
    except join.JoinError as exc:
        assert pattern in str(exc), (pattern, str(exc))
        assert not any(value in str(exc) for value in VALUES.values()), "a refusal carries a sealed value"
    else:
        raise AssertionError(f"not refused: {pattern}")


def seal(work: Path, recipient: str, values: dict[str, str]) -> str:
    plain = work / "plain.yaml"
    plain.write_text("".join(f"{key}: {value}\n" for key, value in values.items()), encoding="utf-8")
    done = subprocess.run(["sops", "--encrypt", "--age", recipient, "--input-type", "yaml", "--output-type", "yaml",
                           str(plain)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    plain.unlink()
    return done.stdout.decode("utf-8")


def tree(directory: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir()) if path.is_file() and path.name != "lock"}


def main() -> None:
    assert join.BASE == BASE and join.FLAKE == "github:roccho-org/envs/proposals#join"
    work = Path(tempfile.mkdtemp(prefix="envs-join-test-"))
    try:
        root = work / "state"
        root.mkdir()
        settings_text = (ROOT / fleet.SETTINGS).read_text(encoding="utf-8")
        decided = json.loads(settings_text)
        site: dict[str, str | None] = {BASE + fleet.SETTINGS.as_posix(): settings_text, BASE + fleet.FLEET.as_posix(): ""}
        asked: list[str] = []
        built: list[Path] = []

        def get(url: str) -> str | None:
            asked.append(url)
            return site.get(url)

        def make(link: Path) -> None:
            built.append(link)

        def run(identity: str = "probe0.user"):
            return join.join(identity, root, get=get, make=make)

        directory = root / decided["join"]["dir"]
        # Settings come first: a shape the reader does not know, or none, stops the join before anything is created.
        for bad in (None, "{", json.dumps({**decided, "extra": 1})):
            site[BASE + fleet.SETTINGS.as_posix()] = bad
            refused(run, "settings are not")
            assert not directory.exists(), "refused settings left a directory"
        site[BASE + fleet.SETTINGS.as_posix()] = settings_text
        refused(lambda: run("Not-An-Id"), "not a fleet id")
        assert not directory.exists()

        # No row: the keys are made, this user's alone, and the row is printed -- the same row as often as asked.
        first = run()
        assert first["state"] == "row" and built == [directory / "join"], (first, built)
        row = json.loads(first["row"])
        assert list(row) == ["id", "kind", "os", "entrances", "recipient", "ssh_key"], first["row"]
        assert fleet.row_of(dict(row), 1) == row and row["os"] == "nixos" and row["entrances"] == []
        assert first["row"] == json.dumps(row, separators=(",", ":")), "the row is not the bytes a row is written in"
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        for name in ("identity.age", "enter", "host", "settings.json", "fleet.jsonl"):
            assert stat.S_IMODE((directory / name).stat().st_mode) == 0o600, name
        assert sorted(path.name for path in root.iterdir()) == [decided["join"]["dir"]], "the join wrote outside its directory"
        before = tree(directory)
        again = run()
        assert again["row"] == first["row"] and tree(directory) == before, "a second run is not the same row and files"
        # A terminal that has its keys takes the newest join before it reads the settings, and goes on when it cannot.
        assert built == [directory / "join"] * 2
        site[BASE + fleet.SETTINGS.as_posix()] = json.dumps({**decided, "extra": 1})
        refused(run, "settings are not")
        assert len(built) == 3, "a kept join did not take its successor before the settings"
        site[BASE + fleet.SETTINGS.as_posix()] = settings_text

        def no_build(link: Path) -> None:
            raise subprocess.CalledProcessError(1, "nix")

        assert "a newer join was not taken" in join.join("probe0.user", root, get=get, make=no_build)["note"]
        # One run at a time.
        held = join.enter_run(directory)
        try:
            assert run()["state"] == "busy"
        finally:
            held.close()
        # Settings that name another directory stop a terminal that has its keys; nothing is made of the named one.
        site[BASE + fleet.SETTINGS.as_posix()] = json.dumps({**decided, "join": {"dir": "elsewhere"}})
        refused(run, "no longer name")
        assert not (root / "elsewhere").exists()
        site[BASE + fleet.SETTINGS.as_posix()] = settings_text

        # A row in the list and no seal: awaited. A row of other public values, or one that offers an entrance: refused.
        place = {"id": "probe0", "kind": fleet.KIND, "os": "windows", "entrances": ["ssh"], "recipient": "age1" + "q" * 58,
                 "ssh_key": row["ssh_key"][:-4] + "AAAA", "host_key": row["ssh_key"][:-4] + "BBBB", "login": "user0"}
        lines = lambda *rows: "".join(json.dumps(item, separators=(",", ":")) + "\n" for item in rows)
        site[BASE + fleet.FLEET.as_posix()] = lines(place, row)
        assert run()["state"] == "awaited"
        for other in ({**row, "recipient": "age1" + "p" * 58}, {**row, "os": "windows"},
                      {**row, "ssh_key": row["ssh_key"][:-4] + "CCCC"}):
            site[BASE + fleet.FLEET.as_posix()] = lines(place, other)
            refused(run, "not this terminal's")
        site[BASE + fleet.FLEET.as_posix()] = lines({**place, "id": "probe0.user", "os": "nixos", "recipient": row["recipient"],
                                                     "ssh_key": row["ssh_key"]})
        refused(run, "the row decides")
        site[BASE + fleet.FLEET.as_posix()] = "{\n"
        refused(run, "list is not readable")
        site[BASE + fleet.FLEET.as_posix()] = lines(place, row)

        # The seal: addressed to this terminal alone, opened, held to exactly the service token, and only then kept.
        where = BASE.rsplit("/", 2)[0] + "/" + decided["sealed"]["ref"].removeprefix("refs/heads/") + "/" + fleet.sealed_path("probe0.user")
        refused(lambda: join.enter_plan("probe0.user", "probe0", [], root), "no seal yet")
        stranger = subprocess.run(["age-keygen"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout.decode()
        stranger_to = next(line.split(": ")[1] for line in stranger.splitlines() if line.startswith("# public key"))
        for sealed, pattern in ((seal(work, stranger_to, VALUES), "not addressed to this terminal alone"),
                                (seal(work, row["recipient"], {**VALUES, "FLEET_TUNNEL_TOKEN": "t" * 40}), "does not hold what its row asks for"),
                                (seal(work, row["recipient"], {"FLEET_ACCESS_CLIENT_ID": "x"}), "does not hold what its row asks for"),
                                (seal(work, row["recipient"], VALUES).replace("recipient: age1", "recipient: age1", 1)[:-40], "not one this terminal opens")):
            site[where] = sealed
            refused(run, pattern)
            assert not (directory / "sealed").exists() and not (directory / "sealed.try").exists(), pattern
        good = seal(work, row["recipient"], VALUES)
        site[where] = good
        done = run()
        assert done["state"] == "sealed" and (directory / "sealed").read_text(encoding="utf-8") == good
        # A later seal that does not open leaves the kept one.
        site[where] = seal(work, stranger_to, VALUES)
        refused(run, "not addressed")
        assert (directory / "sealed").read_text(encoding="utf-8") == good
        site[where] = good
        for path in directory.iterdir():
            if path.is_file() and path.name not in ("sealed", "lock"):
                text = path.read_bytes().decode("utf-8", "replace")
                assert not any(value in text for value in VALUES.values()), f"{path.name} holds a sealed value"
        for note in (first["note"], done["note"]):
            assert not any(value in note for value in VALUES.values())

        # Entering: read from the directory alone, the place's own login and host key, the token in the environment only.
        asked.clear()
        argv, env = join.enter_plan("probe0.user", "probe0", ["whoami"], root)
        name = fleet.label("probe0", "ssh") + "." + decided["zone"]
        assert asked == [], "entering asked the fleet's address"
        assert argv[0] == shutil.which("ssh") and argv[0].startswith("/") and argv[1:3] == ["-F", "none"] and argv[-2:] == [name, "whoami"]
        assert argv[argv.index("-l") + 1] == "user0" and argv[argv.index("-i") + 1] == str(directory / "enter")
        assert "ProxyCommand=" + shutil.which("cloudflared") + " access ssh --hostname " + name in argv and "StrictHostKeyChecking=yes" in argv
        assert (directory / "known_probe0").read_text(encoding="utf-8") == name + " " + place["host_key"] + "\n"
        assert not any(value in " ".join(argv) for value in VALUES.values()), "the token is in the arguments"
        assert (env["TUNNEL_SERVICE_TOKEN_ID"], env["TUNNEL_SERVICE_TOKEN_SECRET"]) == tuple(VALUES.values())
        refused(lambda: join.enter_plan("probe0.user", "probe0.user", [], root), "not a terminal of the list that offers")
        refused(lambda: join.enter_plan("probe0.user", "probe9", [], root), "not a terminal of the list that offers")
        refused(lambda: join.enter_plan("probe1", "probe0", [], root), "no seal yet")
        # Without a connector of its own on PATH the join does not enter.
        path = os.environ["PATH"]
        os.environ["PATH"] = str(work)
        try:
            refused(lambda: join.enter_plan("probe0.user", "probe0", [], root), "no ssh or no connector of its own")
        finally:
            os.environ["PATH"] = path

        # A connector whose path the user's shell would split is not run.
        spaced = work / "a b"
        spaced.mkdir()
        (spaced / "cloudflared").write_text("#!/bin/sh\n", encoding="utf-8")
        (spaced / "cloudflared").chmod(0o700)
        os.environ["PATH"] = str(spaced) + os.pathsep + path
        try:
            refused(lambda: join.enter_plan("probe0.user", "probe0", [], root), "no ssh or no connector of its own")
        finally:
            os.environ["PATH"] = path

        # The far side's exit is the join's exit. ssh's own failure is tried once more, and only when taking the seal
        # and the list again changed what this terminal keeps.
        class Done:
            def __init__(self, code: int) -> None:
                self.returncode = code

        def entered(codes: list[int], change: bool) -> tuple[int, int, int]:
            runs: list[list[str]] = []
            joins: list[str] = []

            def far(plan, env, check):
                assert env["TUNNEL_SERVICE_TOKEN_ID"] == VALUES["FLEET_ACCESS_CLIENT_ID"] and check is False
                runs.append(plan)
                return Done(codes[len(runs) - 1])

            def again(identity, where):
                joins.append(identity)
                if change:
                    turned = lines(row, place) if (directory / "fleet.jsonl").read_text(encoding="utf-8") == lines(place, row) else lines(place, row)
                    site[BASE + fleet.FLEET.as_posix()] = turned
                    assert run()["state"] == "sealed"

            code = join.main(["probe0.user", "enter", "probe0", "whoami"], root=root, run=far, again=again)
            return code, len(runs), len(joins)

        word = (directory / "last").read_bytes() if (directory / "last").exists() else None
        assert entered([0], True) == (0, 1, 0) and entered([1], True) == (1, 1, 0), "an entry that ssh made was tried again"
        assert entered([255, 0], True) == (0, 2, 1) and entered([255, 255], True) == (255, 2, 1)
        assert entered([255], False) == (255, 1, 1), "the same seal and the same list were tried twice"
        # The taking again builds no newer join, and when it stops, ssh's failure stays the answer.
        assert join.enter.__kwdefaults__["again"] is join.retake, "entering takes again with a join that builds"
        made = len(built)
        taken: list[str] = []

        def far255(plan, env, check):
            return Done(255)

        def take(identity, where):
            taken.append(identity)
            join.retake(identity, where, get=get)

        real, join.build = join.build, make
        try:
            assert join.main(["probe0.user", "enter", "probe0"], root=root, run=far255, again=take) == 255
        finally:
            join.build = real
        assert taken == ["probe0.user"] and len(built) == made, "the way to an entry built a newer join"

        def stop(identity, where):
            raise join.JoinError("stopped on the way")

        assert join.main(["probe0.user", "enter", "probe0"], root=root, run=far255, again=stop) == 255
        assert join.main(["probe0.user", "enter", "probe9"], root=root) == 2
        assert ((directory / "last").read_bytes() if (directory / "last").exists() else None) == word, "entering wrote the word of the last join"
        print("JOIN_NIXOS_TEST=PASS")
    finally:
        shutil.rmtree(work)


if __name__ == "__main__":
    main()