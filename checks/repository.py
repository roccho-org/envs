#!/usr/bin/env python3
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = {
    ".github/pull_request_template.md",
    ".github/workflows/check.yml",
    ".github/workflows/jev-issue-comment.yml",
    ".github/workflows/author-dev-jev-api.yml",
    ".github/workflows/project-dev-jev-api.yml",
    ".github/workflows/project-dev-rent-tunnel.yml",
    ".github/workflows/project-dev-versa-tunnel.yml",
    ".github/workflows/project-dev-fleet.yml",
    ".github/workflows/probe-dev-linode-read.yml",
    ".github/workflows/probe-dev-mail-routing.yml",
    ".github/workflows/operate-dev-mail-routing.yml",
    ".github/workflows/deploy-calendar-pages.yml",
    ".github/workflows/deploy-pi-worker-preview.yml",
    ".gitignore",
    "LICENSE_POLICY.md",
    "LICENSES/README.md",
    "README.md",
    "THIRD_PARTY_NOTICES.md",
    "adapters/jev_api.py",
    "adapters/calendar_pages.py",
    "adapters/fleet.py",
    "adapters/mail_routing_read.py",
    "adapters/mail_routing_root.py",
    "adapters/join.ps1",
    "adapters/join.py",
    "adapters/place.ps1",
    "adapters/rent-receive.sh",
    "adapters/versa_ingress_read.py",
    "checks/repository.py",
    "checks/test_jev_api.py",
    "checks/test_calendar_pages.py",
    "checks/test_fleet.py",
    "checks/test_fleet_root.py",
    "adapters/fleet_state.py",
    "adapters/fleet_sweep.py",
    "checks/test_fleet_sweep.py",
    "checks/test_fleet_state.py",
    "checks/test_join.ps1",
    "checks/test_join.py",
    "checks/test_linode_read_probe.py",
    "checks/test_mail_routing_read.py",
    "checks/test_mail_routing_root.py",
    "checks/test_rent_tunnel.py",
    "checks/test_repository.py",
    "checks/test_versa_ingress_read.py",
    "checks/test_versa_root.py",
    "contracts/bindings.jsonl",
    "contracts/environments.jsonl",
    "contracts/fleet-settings.json",  # byte-identical mirror for installed joins
    "contracts/fleet-settings.jsonl",
    "contracts/fleet.jsonl",
    "contracts/fleet-grants.jsonl",
    "contracts/provider-consumer.jsonl",
    "contracts/targets.jsonl",
    "flake.lock",
    "flake.nix",
    "providers/dev-fleet-cloudflare/main.tf",
    "providers/dev-fleet-token/main.tf",
    "providers/dev-rent-cloudflare/main.tf",
    "providers/dev-versa-cloudflare/main.tf",
}
ALLOWED_ROOTS = {
    ".github",
    "LICENSES",
    "adapters",
    "checks",
    "ciphertexts",
    "contracts",
    "handoffs",
    "providers",
}
ALLOWED_ROOT_FILES = {
    ".gitignore",
    "LICENSE_POLICY.md",
    "README.md",
    "THIRD_PARTY_NOTICES.md",
    "flake.lock",
    "flake.nix",
}
FORBIDDEN_ROOTS = {
    "appearance",
    "bindings",
    "cmd",
    "docs",
    "environments",
    "hosts",
    "internal",
    "lib",
    "migration",
    "modules",
    "scripts",
    "tests",
}
FORBIDDEN_FILENAMES = {
    ".env",
    ".mise.toml",
    "go.mod",
    "go.sum",
    "id_ed25519",
    "id_rsa",
}
FORBIDDEN_SUFFIXES = {".go", ".p12", ".pem", ".pfx", ".sh"}
# The one shell text: the rent receiver, which runs inside the rent image and is never executed on this repository.
RENT_RECEIVER = "adapters/rent-receive.sh"
PLACEMENT_ENTRY = "adapters/place.ps1"
# placement-gate (windows #14): the four jobs and the bindings that make each one evidence of the actual outputs.
PLACEMENT_MARKERS = (
    "\n  placement-artifact:\n",
    "\n  placement-author:\n    needs: toolchain\n",
    "\n  placement-windows:\n    needs: [placement-artifact, placement-author]\n    runs-on: windows-latest\n",
    "\n  placement-rent:\n    needs: [toolchain, placement-artifact, placement-author, placement-windows]\n",
    "nix build .#placement-artifact --no-update-lock-file",
    'test "$(cat "$RUNNER_TEMP/placement/SOURCE")" = "$ENVS_SOURCE_SHA"',
    'echo "cb6fec76e23cb4ac56771ac38472b0fe1ba79a849bf2200aeda7c9467a045b7b  $RUNNER_TEMP/placement/sops.exe" | sha256sum -c -',
    "name: envs-placement-${{ env.ENVS_SOURCE_SHA }}",
    "name: placement-identities-${{ env.ENVS_SOURCE_SHA }}",
    'test "$(tar -xOf "$RUNNER_TEMP/effect/envs-effect.tar" SOURCE)" = "$ENVS_SOURCE_SHA"',
    '"$entry" --root "$data" rent-client',
    "$ref.object.type -cne 'commit' -or $ref.object.sha -cne $source",
    "$release.author.login -cne 'github-actions[bot]'",
    "$asset.uploader.login -cne 'github-actions[bot]'",
    "$required = 'scope', 'build', 'windows', 'rent / build-test-publish', 'publish'",
    "if ('sha256:' + (Sha (Join-Path $dir $asset.name)) -cne $asset.digest)",
    "(Get-Content -LiteralPath \"$zip.sha256\" -Raw).Split(' ')[0] -cne (Sha $zip)",
    "$image.source -cne $source",
    "$n.Name -cin @('ReadRentAccessInput', 'Get-RentAccessProblem')",
    "& (Join-Path $Placement 'place.ps1') -Target client",
    "$placed.verdict.sha256 -cne $values.client_slot_sha256",
    "$wrong.stderr -notlike 'place: decryption failed; nothing placed.*'",
    "$tampered.code -ne 2",
    "manifests/sha-$WINDOWS_SOURCE",
    'docker run --rm -i -v rent-placement-state:/var/lib/rent "$RENT_IMAGE" /bin/bash -c "$receiver"',
    "test \"$(slot 'stat -c %u:%g:%a /s/cloudflared/token')\" = \"0:0:600\"",
    "$oversize.stderr -notlike 'place: the decrypted value exceeds its bound; nothing placed.*'",
    "-Target rent -Identity",
    'test "$(place)" = "rent-receive: unchanged"',
    "for drift in 'chmod 644 /s/cloudflared/token' 'chown 1000:1000 /s/cloudflared/token'; do",
    "for pair in 'chmod 777 /s/cloudflared|chmod 700 /s/cloudflared' 'chmod 770 /s/cloudflared|chmod 700 /s/cloudflared' \\\n"
    "            'chown 1000:0 /s/cloudflared|chown 0:0 /s/cloudflared' \"chmod 775 /s|chmod $root_mode /s\" 'chown 1000:0 /s|chown 0:0 /s'; do",
    'slot \'chmod 755 /s/cloudflared\'\n          test "$(printf \'%s\' "$other" | receive)" = "rent-receive: unchanged"',
)
PLACEMENT_FLAKE = (
    'hash = assert pkgs.sops.version == "3.13.2"; "sha256-y2/sduI8tKxWdxrDhHKw/hunmoSb8iAK7afJRnoEW3s=";',
    'url = "https://github.com/getsops/sops/releases/download/v${pkgs.sops.version}/sops-v${pkgs.sops.version}.amd64.exe";',
    "cp ${self}/adapters/place.ps1 ${self}/adapters/rent-receive.sh \"$out/\"",
    "inherit effect-toolchain effect-artifact placement-artifact;",
)
SECRET_PATTERNS = {
    "age private identity": re.compile(rb"AGE-SECRET-KEY-1[0-9A-Z]{20,}"),
    "private key": re.compile(rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----"),
    "GitHub token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    "AWS access key": re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "npm token": re.compile(rb"\bnpm_[A-Za-z0-9]{30,}\b"),
    "Google API key": re.compile(rb"\bAIza[0-9A-Za-z_-]{30,}\b"),
    "Slack token": re.compile(rb"\bxox[baprs]-[0-9A-Za-z-]{20,}\b"),
    "Stripe live key": re.compile(rb"\bsk_live_[0-9A-Za-z]{20,}\b"),
    "basic-auth URL": re.compile(rb"https?://[^\s/:@]+:[^\s/@]+@[^\s]+"),
}
ACTION_USE = re.compile(r"(?m)^\s*(?:-\s*)?uses:\s*([^@\s]+)@([^\s#]+)")
INPUT_REFERENCE = re.compile(r"\$\{\{\s*(secrets|vars)\.([A-Za-z0-9_]+)\s*\}\}")
EFFECT_WORKFLOWS = {
    "author-dev-jev-api.yml": "dev.authoring",
    "project-dev-jev-api.yml": "dev.projection",
    # The rent workflow applies the persistent root; the standalone rent-tunnel GET stays an entry without a workflow.
    "project-dev-rent-tunnel.yml": "dev.rent-root",
    "project-dev-versa-tunnel.yml": "dev.versa-root",
    "project-dev-fleet.yml": "dev.fleet-root",
    "probe-dev-linode-read.yml": "dev.linode-read-probe",
    "probe-dev-mail-routing.yml": "dev.projection",
}
RENT_CONFIG = "providers/dev-rent-cloudflare/main.tf"
FLEET_CONFIG = "providers/dev-fleet-cloudflare/main.tf"
FLEET_TOKEN_CONFIG = "providers/dev-fleet-token/main.tf"
FLEET_TOKEN_STEP = """        run: '"$ENVS_EFFECT_BIN/envs-effect" --root "$GITHUB_WORKSPACE" fleet-token'\n"""
FLEET_TOKEN_ISSUER = "          CLOUDFLARE_TOKEN_ISSUER: ${{ secrets.CLOUDFLARE_TOKEN_ISSUER }}\n"
# The fleet root is validated where its list is: the pinned tofu, with no row and with a place and a client.
FLEET_VALIDATE = '"$tool/python3" -I checks/test_fleet.py --tofu "$tool/tofu"'
FLEET_WORKFLOW = "project-dev-fleet.yml"
FLEET_SWEEP_STEP = ("""        run: '"$ENVS_EFFECT_BIN/envs-effect" --root "$GITHUB_WORKSPACE" fleet-sweep """
                    """--output "$RUNNER_TEMP/fleet-sweep.json"'\n""")
FLEET_SWEEP_RECEIPT = ("      - name: Keep the sweep's receipt\n        if: always()\n"
                       "        uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a\n        with:\n"
                       "          name: envs-fleet-sweep-${{ github.sha }}\n"
                       "          path: ${{ runner.temp }}/fleet-sweep.json\n")
FLEET_ROUNDTRIP = ('"$tool/python3" -I checks/test_fleet_root.py --tools "$tool"'
                   ' --age-keygen "$RUNNER_TEMP/check-age/bin/age-keygen"')
# What the fleet root may be made of. Each resource is derived from the rows; none is written per terminal.
# The fleet's Windows join and its test: a job of its own that runs on every check, under Windows PowerShell 5.1 (the
# shell a terminal runs it in), needing no other job and holding no secret. It is not one of the placement jobs.
FLEET_JOIN = "adapters/join.ps1"
FLEET_JOIN_BASE = "'https://raw.githubusercontent.com/roccho-org/envs/proposals/'"
FLEET_JOIN_JOB = (
    "\n  join-windows:\n    runs-on: windows-latest\n    timeout-minutes: 20\n    steps:\n"
    "      - name: Checkout exact source commit\n"
    "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n"
    "          ref: ${{ github.event.pull_request.head.sha || github.sha }}\n          persist-credentials: false\n\n"
    "      - name: Test the fleet's join under Windows PowerShell 5.1\n        shell: powershell\n"
    "        run: powershell -NoProfile -ExecutionPolicy Bypass -File checks/test_join.ps1\n"
)
FLEET_JOIN_NIXOS_JOB = '\n  join-nixos:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    steps:\n      - name: Checkout exact source commit\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          ref: ${{ github.event.pull_request.head.sha || github.sha }}\n          persist-credentials: false\n\n      - name: Install pinned Nix\n        uses: cachix/install-nix-action@13d8dd58da0234aa297dedd986986ccb8e7f3e24\n        with:\n          extra_nix_config: |\n            extra-experimental-features = nix-command flakes\n\n      - name: Test the fleet\'s NixOS join with the tools its flake output gives it\n        run: |\n          set -euo pipefail\n          nix build .#join --no-update-lock-file --print-build-logs --out-link "$RUNNER_TEMP/join"\n          nix build .#join-tools --no-update-lock-file --out-link "$RUNNER_TEMP/join-tools"\n          PATH="$RUNNER_TEMP/join-tools/bin:$PATH" "$RUNNER_TEMP/join-tools/bin/python3" -I checks/test_join.py\n          # The built entry is the join: no argument is its usage.\n          ("$RUNNER_TEMP/join/bin/join" 2>&1 || true) | grep -qxF \'usage: join <id> | join <id> enter <place> [command ...]\'\n'
CHECK_GATE = '\n  # The one name a branch rule asks for: every other job of this workflow ended, and none failed or was cancelled. A\n  # job this event does not run is skipped, and passes here.\n  gate:\n    needs: [repository, join-windows, join-nixos, placement-artifact, placement-author, placement-windows, placement-rent, placement-publish, toolchain, effect-shape, clean-start]\n    if: ${{ always() }}\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - name: No job failed or was cancelled\n        env:\n          RESULTS: ${{ join(needs.*.result, \' \') }}\n        run: |\n          set -euo pipefail\n          echo "results: $RESULTS"\n          test -n "$RESULTS"\n          for result in $RESULTS; do\n            case "$result" in\n              success|skipped) ;;\n              *) exit 1 ;;\n            esac\n          done\n'
FLEET_DERIVATIONS = (
    'for line in split("\\n", file("${path.module}/../../contracts/fleet.jsonl")) : jsondecode(line)',
    'for entrance in row.entrances : entrance => "${replace(row.id, ".", "-")}-${entrance}"',
    'for entrance in row.entrances : local.labels[row.id][entrance] => {',
    'settings = jsondecode(file("${path.module}/../../contracts/fleet-settings.jsonl"))',
    'for entrance, ports in local.settings.origins : entrance => {',
    'for os, port in ports : os => "${entrance}://127.0.0.1:${port}"',
    'resource "cloudflare_zero_trust_tunnel_cloudflared" "place" {\n  for_each   = local.places\n',
    'resource "cloudflare_zero_trust_tunnel_cloudflared_config" "place" {\n  for_each   = local.places\n',
    'resource "cloudflare_dns_record" "entrance" {\n  for_each   = local.entrances\n'
    '  depends_on = [cloudflare_zero_trust_access_application.entrance]\n',
    'variable "zone" {\n  type = string\n}\n',
    'resource "cloudflare_zero_trust_access_service_token" "terminal" {\n  for_each   = local.terminals\n',
    'resource "cloudflare_zero_trust_access_policy" "fleet" {\n'
    '  for_each   = length(local.terminals) > 0 ? toset(["fleet"]) : toset([])\n',
    'resource "cloudflare_zero_trust_access_application" "entrance" {\n  for_each   = local.entrances\n',
    'data "cloudflare_zero_trust_tunnel_cloudflared_token" "place" {\n  for_each   = local.places\n',
    '  decision   = "non_identity"\n',
)
VERSA_CONFIG = "providers/dev-versa-cloudflare/main.tf"
# The small root that issues the read's token (design plan §3 段 0, (0b)): a root of its own because its permission
# groups are a plan-time data source, and the versa root is proved by a plan with the network closed.
ZONE_READ_CONFIG = "providers/dev-zone-read-token/main.tf"
RECORD_COPY_CONFIG = "providers/dev-record-copy/main.tf"
# R1-min: the versa root reads the dev-projection shared Cloudflare coordinates under their one name; the retired
# VERSA_-prefixed copies of them must not come back, as a slot or as a fallback. The service token lifetime is a
# per-token security policy: it stays versa's own VERSA_SERVICE_TOKEN_DURATION and must not be promoted to a shared
# CLOUDFLARE_ slot, as a slot or as a fallback.
VERSA_SHARED_VARIABLES = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_ZONE_ID")
VERSA_RETIRED_VARIABLES = ("VERSA_CLOUDFLARE_ACCOUNT_ID", "VERSA_CLOUDFLARE_ZONE_ID")
VERSA_OWN_VARIABLES = ("VERSA_SERVICE_TOKEN_DURATION",)
VERSA_UNPROMOTED_VARIABLES = ("CLOUDFLARE_SERVICE_TOKEN_DURATION",)
# Host-specific GitHub Environments are retired: rent stage ingress lives in dev-projection. No workflow may select
# one of these names, and nothing may declare it as a plane's Environment.
RETIRED_ENVIRONMENTS = ("dev-rent-tunnel", "dev-rent-client", "dev-rent-access-probe")
# The retired disposable probe and state proof entrances, their parent token and their roots never return.
RETIRED_PATHS = (
    ".github/workflows/probe-dev-rent-access-ssh.yml",
    ".github/workflows/probe-dev-rent-state.yml",
    "providers/dev-rent-access-probe/main.tf",
    "providers/dev-rent-state-proof/main.tf",
    "providers/dev-rent-state-proof/backend/main.tf",
    "checks/test_rent_access_probe.py",
    "checks/test_rent_state_proof.py",
)
# TEMPORARY one-time encrypted relocation (closure-v2): the only entrance that may select the old dev-rent-tunnel
# Environment. Its retirement removes these paths, this exception and the check.yml steps before dev-rent-tunnel goes.
RELOCATION_WORKFLOW = "relocate-dev-rent-secrets.yml"
RELOCATION_PATHS = (
    ".github/workflows/relocate-dev-rent-secrets.yml",
    "adapters/relocate_rent_secrets.py",
    "checks/test_relocate_rent_secrets.py",
)
RELOCATION_ENVIRONMENT = "dev-rent-tunnel"
RELOCATION_SECRETS = ("CLOUDFLARE_API_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "RENT_STATE_PASSPHRASE")
RELOCATION_GATE = (
    "    if: ${{ github.repository == 'roccho-org/envs' && github.repository_id == '1391871347'"
    " && github.ref == 'refs/heads/proposals' && github.event_name == 'workflow_dispatch'"
    " && github.sha == inputs.expected_source_sha && github.run_attempt == '1' && github.actor == 'roccho-dev'"
    " && github.actor_id == '40359643' && github.triggering_actor == 'roccho-dev' }}\n"
)
RELOCATION_ACTIONS = {
    ("actions/checkout", "3d3c42e5aac5ba805825da76410c181273ba90b1"),
    ("cachix/install-nix-action", "13d8dd58da0234aa297dedd986986ccb8e7f3e24"),
    ("actions/upload-artifact", "043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"),
}
RELOCATION_STEPS = [
    "Checkout exact canonical revision", "Install pinned Nix", "Build locked Python with PyNaCl",
    "Synthetic self-test before any Secret", "Seal the four Secrets to the dev-projection public key",
    "Upload the encrypted receipt only",
]
# The rent inspect job admits the same one native controller dispatch as the relocation, before its Environment.
RENT_INSPECT_GATE = RELOCATION_GATE
# The versa workflow's two dispatch jobs are one per dispatch: the apply's gate excludes the issuing input and the
# issuing job's requires it. With only the owner's half, one dispatch does both — an issuing dispatch would apply the
# versa root the day its token is placed, and an apply would issue a token it never asked for.
VERSA_APPLY_GATE = RELOCATION_GATE.replace(
    " && github.sha == inputs.expected_source_sha",
    " && inputs.issue == 'none' && inputs.versa_root == 'apply' && github.sha == inputs.expected_source_sha")
# The versa root's plan is the dispatch's default and the apply its explicit choice: the plan job's gate is the apply's
# with the other choice, and the job is read-only on the repository, so its state child cannot push a state or a lock.
VERSA_PLAN_GATE = VERSA_APPLY_GATE.replace("inputs.versa_root == 'apply'", "inputs.versa_root == 'plan'")
VERSA_PLAN_STEPS = ["Checkout exact canonical revision", "Obtain provided effect artifact", "Record effect toolchain identity",
                    "Plan the versa root and write nothing"]
VERSA_ISSUING_GATE = RELOCATION_GATE.replace(
    " && github.sha == inputs.expected_source_sha",
    " && (inputs.issue == 'zone-read' || inputs.issue == 'record-copy') && github.sha == inputs.expected_source_sha")
RENT_INSPECT_STEPS = [
    "Checkout exact canonical revision", "Obtain provided effect artifact", "Record effect toolchain identity",
    "Inspect old S3 state/lock and Cloudflare world",
]
# Outside the shared consumer, nothing in the inspect job may print, export or keep a value, or gain a write.
RENT_INSPECT_FORBIDDEN = ("echo", "printf", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "outputs:", "upload-artifact",
                          "actions/cache", "add-mask", "set-output", "write", '"$tool/', "tee ")
# The locked nixpkgs Python with PyNaCl, from the existing lock and nothing else; the same expression tests it in check.
RELOCATION_NIXPKGS = "test \"$(nix eval --impure --raw --expr \"($flake).inputs.nixpkgs.rev\")\" = f9948418dc8628ac02b6d6337e191ade9429d59d"
RELOCATION_PYTHON = ('python="$(nix build --impure --no-link --print-out-paths --expr '
                     '"($pkgs).python3.withPackages (ps: [ ps.pynacl ])")/bin/python3"')
RELOCATION_SELFTEST = "run: '\"$RELOCATE_PYTHON\" -I adapters/relocate_rent_secrets.py selftest'\n"
RELOCATION_SEAL = ("run: '\"$RELOCATE_PYTHON\" -I adapters/relocate_rent_secrets.py seal --output "
                   "\"$RUNNER_TEMP/relocate/receipt.json\"'\n")
# check proves the closure client and the persistent root declaration: exact client version, its token flags, and an
# OpenTofu init/validate of the root with every network route closed.
PROBE_TOOL_CHECKS = (
    '"$tool/cloudflared" --version | tee "$RUNNER_TEMP/cloudflared.version"',
    'grep -qF "cloudflared version 2026.6.1 " "$RUNNER_TEMP/cloudflared.version"',
    'grep -qF -- --service-token-id "$RUNNER_TEMP/access-ssh.help"',
    'cp providers/dev-rent-cloudflare/main.tf "$rent/"',
    'HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$tool/tofu" -chdir="$rent" init -backend=false -input=false'
    ' -no-color',
    '"$tool/tofu" -chdir="$rent" validate -no-color',
    'cp providers/dev-versa-cloudflare/main.tf "$versa/"',
    'HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$tool/tofu" -chdir="$versa" init -backend=false'
    ' -input=false -no-color',
    '"$tool/tofu" -chdir="$versa" validate -no-color',
)
# The real versa roundtrip: the closure git, upstream state backend, tofu and sops on a loopback Git server.
VERSA_ROUNDTRIP = ('"$tool/python3" -I checks/test_versa_root.py --tools "$tool"'
                   ' --age-keygen "$RUNNER_TEMP/check-age/bin/age-keygen"')
CIPHERTEXTS = {
    "ciphertexts/dev-mail-state.sops.json",
    "ciphertexts/dev-jev-api.sops.yaml", "ciphertexts/dev-rent-tunnel.sops.yaml", "ciphertexts/dev-jev-api.oci-dev.sops.yaml",
    "ciphertexts/dev-rent-client.sops.yaml",
    "ciphertexts/dev-versa-cloudflare.sops.yaml",
    "ciphertexts/dev-zone-read.sops.yaml",
    "ciphertexts/dev-opencode-go.versapro-own-oci.sops.yaml",
    "ciphertexts/dev-opencode-go.rent.sops.yaml",
    "ciphertexts/dev-opencode-go.rent-oci.sops.yaml",
    "ciphertexts/dev-opencode-go.rent-sandbox.sops.yaml",
    "ciphertexts/dev-opencode-go.versa-pi-w.sops.yaml",
    "ciphertexts/dev-opencode-go.versa-pi-r.sops.yaml",
    "ciphertexts/dev-opencode-go.pi-worker.sops.yaml",
    "ciphertexts/dev-typellm-api.versapro-own-oci.sops.yaml",
    "ciphertexts/dev-jev-api.versapro-own-oci.sops.yaml",
    "ciphertexts/dev-command-code-api.versapro-own-oci.sops.yaml",
    "ciphertexts/dev-opendesign.versa-pi-w.sops.yaml",
    "ciphertexts/dev-commandcode.versa-pi-w.sops.yaml",
    "ciphertexts/dev-fireworks.versa-pi-w.sops.yaml",
    "ciphertexts/dev-record-copy.versa-pi-w.sops.yaml",
    "ciphertexts/dev-openkodo.versa-pi-w.sops.yaml",
    "ciphertexts/dev-opendesign.rent-sandbox.sops.yaml",
    "ciphertexts/dev-commandcode.rent-sandbox.sops.yaml",
    "ciphertexts/dev-fireworks.rent-sandbox.sops.yaml",
}
# The real SOPS roundtrip runs the locked sops with a check-only age that never enters the effect toolchain; the
# closure tofu joins it so a real root output reaches the production sealing path.
CHECK_AGE_BUILD = 'nix build .#check-age --no-update-lock-file --out-link "$RUNNER_TEMP/check-age"'
REAL_ROUNDTRIP = ('"$tool/python3" -I checks/test_rent_tunnel.py --sops "$tool/sops"'
                  ' --age-keygen "$RUNNER_TEMP/check-age/bin/age-keygen" --tofu "$tool/tofu"')
OCI_ROUNDTRIP = ('"$tool/python3" -I checks/test_jev_api.py --sops "$tool/sops"'
                 ' --age-keygen "$RUNNER_TEMP/check-age/bin/age-keygen"')
# The author dispatch names one declared binding; each has exactly one literal step carrying only its own inputs.
AUTHOR_STEP = re.compile(r"(?ms)^      - name: [^\n]+\n        if: inputs\.target == '([a-z.-]+)'\n(.*?)(?=^      - name: |\Z)")
EFFECT_PACKAGES = ("packages = with pkgs; [ python3 sops wrangler git gh openssh curl ]"
                   " ++ [ cloudflared opentofu terraform-backend-git ];")
PROBE_PINS = (
    'cloudflared = assert pkgs.cloudflared.version == "2026.6.1"; pkgs.cloudflared;',
    "opentofu = pkgs.opentofu.withPlugins (p: [ p.cloudflare_cloudflare ]);",
)
# GitHub-ref state transport: the exact upstream v0.1.12 release binary windows infra/git-state also pins, run
# unmodified through the Nix loader. The toolchain build itself executes it (the existing check builds the toolchain),
# so these lines, including the build-time smoke check, must each appear exactly once.
BACKEND_PINS = (
    'gitBackendElf = pkgs.runCommand "terraform-backend-git-0.1.12-elf" {',
    '          url = "https://github.com/plumber-cd/terraform-backend-git/releases/download/v0.1.12/'
    'terraform-backend-git-linux-amd64";',
    '          hash = "sha256-LumYYi0ryF7WaaGuZ6k+DNi564hn/IOda9bw9iLrDYA=";',
    '      terraform-backend-git = pkgs.writeTextFile {',
    '          exec ${pkgs.stdenv.cc.bintools.dynamicLinker} \\',
    '            ${gitBackendElf}/bin/terraform-backend-git-elf "$@"',
    '        checkPhase = \'\'\n'
    '          "$target" --help >backend.help 2>&1 || true\n'
    '          grep -qF -- --address backend.help\n'
    "        '';",
)
TOOLCHAIN_BUILD = 'nix build .#effect-toolchain --no-update-lock-file'
ARTIFACT_BUILD = 'nix build .#effect-artifact --no-update-lock-file'
SOURCE_SHA = "${{ github.event.pull_request.head.sha || github.sha }}"
ARTIFACT_NAME = "name: envs-effect-${{ env.ENVS_SOURCE_SHA }}"
# The consumer binds the named commit to the producing run and to the artifact's own SOURCE.
CONSUMER_BINDING = (
    '.head_sha == $sha',
    '.repository.full_name == $repo and .head_repository.full_name == $repo',
    '((.id | tostring) == $current or (.event == "push" and .conclusion == "success"))',
    'test "$(tar -xOf "$art/content/envs-effect.tar" SOURCE)" = "$ENVS_SOURCE_SHA"',
)
EFFECT_ENV = re.compile(r"(?m)^ {10}([A-Za-z_][A-Za-z0-9_-]*):")
EFFECT_STEP_KEYS = {"ref", "fetch-depth", "persist-credentials", "GH_TOKEN", "GITHUB_TOKEN", "ENVS_SOURCE_SHA"}
# The ingress read keeps its receipt: the one step of the effect workflows that uploads anything, and its own keys only.
INGRESS_UPLOAD_KEYS = {"name", "path", "if-no-files-found"}
TOOLCHAIN_BIN = '"$RUNNER_TEMP/envs-effect/bin/'
# The one step that obtains the provided artifact; check's clean-start job holds the canonical text.
CONSUMER_STEP = "- name: Obtain provided effect artifact\n"
CONSUMER_RUN = "        run: |\n"
EFFECT_ENTRY = '"$ENVS_EFFECT_BIN/envs-effect" --root "$GITHUB_WORKSPACE"'
# After the consumer step, effect jobs run only store paths from the provided artifact.
AMBIENT_TOOL = re.compile(r"(?m)(?:^|[\s>|;&(])(?:python3?|git|gh|sops|wrangler|node|npx|npm|pip3?|curl|wget)\s")
RUNTIME_ACQUISITION = ("npx", "npm ", "pip ", "--yes", "nix ", "install-nix", "github:", "--impure")
TOOLCHAIN_IDENTITY = f"{EFFECT_ENTRY} toolchain"
EFFECT_ACTIONS = {"actions/checkout"}
# The ingress read keeps its receipt as the run's artifact: public names, and nothing else of the read.
INGRESS_ACTIONS = EFFECT_ACTIONS | {"actions/upload-artifact"}
INGRESS_ARTIFACT = "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"
INGRESS_ENTRY = f"{EFFECT_ENTRY} versa-ingress-drift"
INGRESS_GATE = ("    if: ${{ github.repository == 'roccho-org/envs' && github.repository_id == '1391871347'"
                " && github.ref == 'refs/heads/proposals' && github.event_name == 'schedule' }}\n")
INGRESS_DAILY = "Read the zone's entrances against the declaration and stop on a difference"
INGRESS_POST = "Read the zone's entrances against the declaration after the apply"
INGRESS_STEPS = ["Checkout exact canonical revision", "Obtain provided effect artifact", "Record effect toolchain identity",
                 INGRESS_DAILY, "Keep the closed ingress receipt"]
INGRESS_RUN = f'run: \'{EFFECT_ENTRY} versa-ingress-drift --gate --output "$RUNNER_TEMP/versa-ingress.json"\'\n'
# The two inputs rent's entrance used to be bound with. Now the name and the origin live in the rent root's locals, one
# place in source; any of these left anywhere means the name has two places and R1(a) is broken.
RETIRED_RENT_BINDINGS = ("RENT_HOSTNAME", "RENT_ORIGIN_SERVICE", "var.hostname", "var.origin_service",
                         "TF_VAR_hostname", "TF_VAR_origin_service")

RUN_START = re.compile(r"^(\s*)run:\s*(.*)$")
# Every other effect-step command is a provided store path, a fixed assignment, or the one handoff line that names the
# branch a person opens the pull request from. The echo is a fixed literal and `$branch` alone: no other echo, and no
# value, can be printed by an effect step.
ALLOWED_COMMAND = re.compile(
    r'^(?:set -euo pipefail'
    r'|tool="\$ENVS_EFFECT_BIN"'
    r'|branch="[a-z/-]+(?:\$\{GITHUB_RUN_(?:ID|ATTEMPT)\}-?)+"'
    r'|echo "handoff branch: \$branch"'
    r'|"\$(?:ENVS_EFFECT_BIN|tool)/[a-z0-9-]+"(?: .*)?)$'
)
# What a handoff is: the branch pushed and named, and no pull request created by the workflow (the repository does not
# permit it, so a person opens it from the run). The step's name says what it does, not what a person does next.
HANDOFF_PUSH = '"$tool/git" push origin "HEAD:refs/heads/$branch"\n'
HANDOFF_ECHO = 'echo "handoff branch: $branch"\n'
HANDOFF_STEP = "Push the {} handoff branch"
HANDOFF_STEPS = {"project-dev-jev-api.yml": ["non-secret"], "project-dev-rent-tunnel.yml": ["ciphertext"],
                 "project-dev-versa-tunnel.yml": ["ciphertext", "ciphertext"]}
COMMAND_CONTROL = re.compile(r"[;&|<>`\n]|\$\(")
FLAKE_NIXPKGS = re.compile(r'(?m)^\s*inputs\.nixpkgs\.url = "github:NixOS/nixpkgs/([0-9a-f]{40})";$')


class RepositoryError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RepositoryError(message)


def files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.rglob("*")
        if path.is_file()
        and ".git" not in path.parts
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
    )


def relative_files(root: Path) -> set[str]:
    return {path.relative_to(root).as_posix() for path in files(root)}


def load_adapter(root: Path):
    path = root / "adapters/jev_api.py"
    spec = importlib.util.spec_from_file_location("envs_jev_api", path)
    require(spec is not None and spec.loader is not None, "cannot load Jev adapter")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_ingress_read(root: Path):
    path = root / "adapters/versa_ingress_read.py"
    spec = importlib.util.spec_from_file_location("envs_versa_ingress_read", path)
    require(spec is not None and spec.loader is not None, "cannot load the ingress read")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_shape(root: Path) -> None:
    actual = relative_files(root)
    missing = sorted(REQUIRED_FILES - actual)
    require(not missing, f"required files missing: {missing}")

    for path in root.iterdir():
        if path.name == ".git":
            continue
        if path.is_dir():
            require(path.name in ALLOWED_ROOTS, f"top-level directory is not allowed: {path.name}")
        else:
            require(path.name in ALLOWED_ROOT_FILES, f"top-level file is not allowed: {path.name}")

    for name in FORBIDDEN_ROOTS:
        require(not (root / name).exists(), f"temporary or foreign root survives: {name}")

    for path in files(root):
        relative = path.relative_to(root)
        require(path.name not in FORBIDDEN_FILENAMES, f"forbidden file: {relative}")
        require(path.suffix.lower() not in FORBIDDEN_SUFFIXES or relative.as_posix() == RENT_RECEIVER,
                f"forbidden implementation type: {relative}")
        require("duck" + "db" not in relative.as_posix().lower(), f"database binding path survives: {relative}")

    ciphertext_dir = root / "ciphertexts"
    if ciphertext_dir.exists():
        ciphertexts = sorted(path.relative_to(root).as_posix() for path in ciphertext_dir.rglob("*") if path.is_file())
        require(bool(ciphertexts) and set(ciphertexts) <= CIPHERTEXTS, f"unexpected ciphertexts: {ciphertexts}")

    providers = sorted(path.relative_to(root).as_posix() for path in (root / "providers").rglob("*") if path.is_file())
    require(providers == [FLEET_CONFIG, FLEET_TOKEN_CONFIG, RECORD_COPY_CONFIG, RENT_CONFIG, VERSA_CONFIG, ZONE_READ_CONFIG],
            f"unexpected provider files (state or lock files are never committed): {providers}")
    for retired in RETIRED_PATHS:
        require(not (root / retired).exists(), f"retired probe/state-proof path survives: {retired}")
    check_root_config((root / RENT_CONFIG).read_text(encoding="utf-8"))
    # versa keeps the required lifetime input with no assignment while muse's token is read (the rotation gate uses it).
    check_root_config((root / VERSA_CONFIG).read_text(encoding="utf-8"), "")
    # The fleet's lifetime is a decided value: the settings', read by the root, and no input of anyone's.
    check_root_config((root / FLEET_CONFIG).read_text(encoding="utf-8"), "local.settings.service_token_duration")
    check_versa_access((root / VERSA_CONFIG).read_text(encoding="utf-8"))
    check_versa_routes((root / VERSA_CONFIG).read_text(encoding="utf-8"))

    handoff_dir = root / "handoffs"
    if handoff_dir.exists():
        handoffs = sorted(path.relative_to(root).as_posix() for path in handoff_dir.rglob("*") if path.is_file())
        require(bool(handoffs) and set(handoffs) <= {"handoffs/dev-jev-api.json", "handoffs/dev-jev-api.github-actions.json", "handoffs/dev-opencode-go.pi-worker.json"},
                f"unexpected handoffs: {handoffs}")


def check_root_config(source: str, duration: str = "var.service_token_duration") -> None:
    # Only what native validate accepts and must not: a plaintext local backend, unenforced encryption, a credentials
    # output printed in clear, and a service-token lifetime fixed in source rather than bound at deployment. Comments
    # never count: /* */ blocks and #, // line comments are dropped first (this root has no # or // inside a string).
    text = re.sub(r"(?m)[ \t]*(#|//).*$", "", re.sub(r"(?s)/\*.*?\*/", "", source))
    # S2: the standard HTTP backend, wholly partial; its loopback address and lock endpoints arrive only at init.
    require(text.count('backend "') == 1 and '  backend "http" {}\n' in text,
            "persistent root must use the partial standard HTTP backend")
    require("  encryption {\n    state {\n      enforced = true\n    }\n    plan {\n      enforced = true\n    }\n  }\n" in text,
            "persistent root must enforce state and plan encryption")
    require(re.search(r'(?ms)^output "credentials" \{\n  sensitive = true\n', text) is not None,
            "persistent root credentials must be a sensitive output")
    # Every remaining duration assignment line (horizontal whitespace only).
    durations = [value.strip() for value in re.findall(r"(?m)^[ \t]*duration[ \t]*=[ \t]*(.*)$", text)]
    declared = 'variable "service_token_duration" {\n  type = string\n}\n' in text
    require(durations == ([duration] if duration else []) and declared == (duration in ("var.service_token_duration", ""))
            and ('variable "service_token_duration"' in text) == declared,
            "the service-token duration must be a required input with no default, or the fleet's settings' value")


# The versa HTTP application admits a deployment-bound email list (VERSA_ACCESS_EMAILS as TF_VAR_access_emails): a
# sensitive list(string) refused when empty or holding an empty entry, and one email include rule per entry.
VERSA_ACCESS_VARIABLE = ('variable "access_emails" {\n  type      = list(string)\n  sensitive = true\n\n  validation {\n'
                         '    condition     = length(var.access_emails) > 0 && alltrue([for e in var.access_emails : '
                         'trimspace(e) != ""])\n')
VERSA_ACCESS_INCLUDE = "  include    = [for e in var.access_emails : { email = { email = e } }]\n"


def check_versa_access(source: str) -> None:
    # Four include lines: the ssh policy's (muse), versa-base's emails, and the one token of versa-base-dots and -muse.
    text = re.sub(r"(?m)[ \t]*(#|//).*$", "", re.sub(r"(?s)/\*.*?\*/", "", source))
    includes = re.findall(r"(?m)^[ \t]*include[ \t]*=.*$", text)
    require(text.count(VERSA_ACCESS_VARIABLE) == 1 and text.count('variable "access_') == 1
            and text.count(VERSA_ACCESS_INCLUDE) == 1 and len(includes) == 4
            and text.count("var.access_emails") == 3 and "@" not in text,
            "versa root must admit only the sensitive, non-empty access_emails list, one email rule per entry")


# The versa Tunnel's ingress, in the order the world serves it: versa's SSH and versa-base, rent's two LAN relays by the
# versapro.nix hosts name (never a LAN address), the SSH relay (added after the others), then the catch-all.
VERSA_INGRESS = ["ssh://127.0.0.1:22", "unix:/run/atlas-tunnel/tunnel.sock", "ssh://rent.home.arpa:2224",
                 "ssh://rent.home.arpa:2223", "http://127.0.0.1:2280", "http_status:404"]
# versa-base reaches atlas only through the tunnel socket (mono services.atlas.tunnel), and only with an Access JWT for
# versa-base's own application: atlas reads the subject from that JWT without checking its signature.
VERSA_HTTP_ROUTE = ('        hostname = local.http\n'
                    '        service  = "unix:/run/atlas-tunnel/tunnel.sock"\n'
                    '        origin_request = {\n          access = {\n            required  = true\n'
                    '            team_name = "roccho"\n'
                    '            aud_tag   = [cloudflare_zero_trust_access_application.http.aud]\n'
                    '          }\n        }\n')
VERSA_RENT_NAMES = ('  rent = {\n    oci     = "rent-oci.roccho.com"\n'
                    '    sandbox = "rent-sandbox.roccho.com"\n  }\n')
VERSA_RENT_ROUTES = ('      { hostname = local.rent.oci, service = "ssh://rent.home.arpa:2224" },\n'
                     '      { hostname = local.rent.sandbox, service = "ssh://rent.home.arpa:2223" },\n'
                     '      { hostname = local.ssh_relay, service = "http://127.0.0.1:2280" },\n'
                     '      { service = "http_status:404" },\n    ]\n')
# muse's token is an input (its id, found by the entry), never managed or read, until the muse rotation gate declares it
# again.
VERSA_MUSE_INPUT = 'variable "muse_token_id" {\n  type      = string\n  sensitive = true\n}\n'
# dots' token (the Dots VM's, #924 ②) is an input too: the User made it, and only versa-base's dots policy names it.
VERSA_DOTS_INPUT = 'variable "dots_token_id" {\n  type      = string\n  sensitive = true\n}\n'
VERSA_DOTS_POLICY = ('resource "cloudflare_zero_trust_access_policy" "dots" {\n  account_id = var.account_id\n'
                     '  name       = "versa-base-dots"\n  decision   = "non_identity"\n'
                     '  include    = [{ service_token = { token_id = var.dots_token_id } }]\n}\n')
# The token muse uses, `tmp-muse`, likewise: an input that only versa-base's muse policy names.
VERSA_TMP_MUSE_INPUT = VERSA_DOTS_INPUT.replace("dots_token_id", "tmp_muse_token_id")
VERSA_MUSE_POLICY = (VERSA_DOTS_POLICY.replace('"dots"', '"muse"').replace("versa-base-dots", "versa-base-muse")
                     .replace("dots_token_id", "tmp_muse_token_id"))
VERSA_HTTP_POLICIES = ('  policies = [\n    { id = cloudflare_zero_trust_access_policy.http.id, precedence = 1 },\n'
                       '    { id = cloudflare_zero_trust_access_policy.dots.id, precedence = 2 },\n'
                       '    { id = cloudflare_zero_trust_access_policy.muse.id, precedence = 3 },\n  ]\n')
VERSA_SSH_INCLUDE_KEPT = ('  include    = [{ service_token = { token_id = var.muse_token_id } }]\n\n'
                          '  lifecycle {\n    ignore_changes = [include]\n  }\n}\n')
# Cloudflare's own defaults on every application, declared so an adopted application plans no change.
VERSA_APP_DEFAULTS = ('  auto_redirect_to_identity = false\n  enable_binding_cookie     = false\n'
                      '  options_preflight_bypass  = false\n}\n')
VERSA_RENT_APP = ('resource "cloudflare_zero_trust_access_application" "rent" {\n  for_each   = local.rent\n'
                  '  account_id = var.account_id\n  name       = "rent-${each.key}"\n  domain     = each.value\n'
                  '  type       = "self_hosted"\n'
                  '  policies   = [{ id = cloudflare_zero_trust_access_policy.ssh.id, precedence = 1 }]\n\n'
                  + VERSA_APP_DEFAULTS)
# versa's HTTP entry is <host>-<logical name>.roccho.com like the other three; the bare host name is never published,
# and its Access application and policy carry the same versa-base name.
VERSA_HTTP_NAME = '  http      = "versa-base.roccho.com"\n'
VERSA_HTTP_POLICY = ('resource "cloudflare_zero_trust_access_policy" "http" {\n  account_id = var.account_id\n'
                     '  name       = "versa-base"\n')
VERSA_HTTP_APP = ('resource "cloudflare_zero_trust_access_application" "http" {\n  account_id = var.account_id\n'
                  '  name       = "versa-base"\n  domain     = local.http\n')


def check_versa_routes(source: str) -> None:
    # Each rent SSH name has its ingress rule (before the catch-all, no origin_request), its proxied CNAME and its own
    # Access application on the shared muse-only Service Auth policy; nothing else is routed. Only whole-line # comments
    # are dropped (the origins contain "//"); any other comment form breaks an exact match and so fails closed.
    text = re.sub(r"(?m)^[ \t]*#.*\n", "", source)
    require(re.findall(r'(?m)^ +(?:\{ (?:hostname = [^,]+, )?)?service += "([^"]+)"', text) == VERSA_INGRESS
            and VERSA_RENT_NAMES in text and VERSA_RENT_ROUTES in text and text.count("origin_request") == 1,
            "versa ingress must be versa's SSH and versa-base, rent's two relays by rent.home.arpa, the SSH relay, then the "
            "catch-all")
    # The adopt keeps the ssh policy's include list as the world has it (one undeclared token until its owner is known),
    # and nothing else; muse's token is an input, and neither its client id nor its secret reaches the credentials.
    require(text.count("lifecycle {") == 1 and text.count("ignore_changes") == 1 and VERSA_SSH_INCLUDE_KEPT in text,
            "the versa root ignores only the ssh policy's include")
    require(text.count(VERSA_MUSE_INPUT) == 1 and text.count("var.muse_token_id") == 1
            and "cloudflare_zero_trust_access_service_token" not in text
            and "    service_token_id    = null\n    service_token_value = null\n" in text and "client_secret" not in text,
            "the versa root takes muse's token id as an input and neither manages nor reads a service token")
    require(text.count("\n\n" + VERSA_APP_DEFAULTS) == text.count('resource "cloudflare_zero_trust_access_application"') == 4,
            "every versa Access application must declare Cloudflare's three defaults")
    require(VERSA_HTTP_ROUTE in text,
            "versa-base must reach the tunnel socket only with Access required for versa-base's own aud")
    require("  for_each = toset(concat([local.ssh, local.ssh_relay, local.http], values(local.rent)))\n" in text,
            "every versa and rent name must have its DNS record")
    require(text.count(VERSA_DOTS_INPUT) == 1 and text.count("var.dots_token_id") == 1 and VERSA_DOTS_POLICY in text
            and text.count(VERSA_TMP_MUSE_INPUT) == 1 and text.count("var.tmp_muse_token_id") == 1
            and VERSA_MUSE_POLICY in text
            and VERSA_HTTP_APP + "  type       = \"self_hosted\"\n" + VERSA_HTTP_POLICIES in text,
            "versa-base admits the Dots VM and muse by one non_identity policy each, on its token id, an input, at "
            "precedence 2 and 3")
    require(VERSA_RENT_APP in text and text.count("resource \"cloudflare_zero_trust_access_policy\"") == 4
            and text.count("resource \"cloudflare_zero_trust_access_service_token\"") == 0,
            "the rent Access applications must share the one muse-only ssh policy")
    require(VERSA_HTTP_NAME in text and VERSA_HTTP_POLICY in text and VERSA_HTTP_APP in text
            and '"versa.roccho.com"' not in text,
            "versa's HTTP entry must be versa-base.roccho.com with its Access application and policy named versa-base")


def check_text(root: Path) -> None:
    database_name = "duck" + "db"
    for path in files(root):
        relative = path.relative_to(root).as_posix()
        data = path.read_bytes()
        for label, pattern in SECRET_PATTERNS.items():
            require(not pattern.search(data), f"{relative}: {label}")
        if relative not in {"checks/repository.py", "checks/test_repository.py"}:
            require(database_name not in data.decode("utf-8", errors="ignore").lower(), f"{relative}: removed database binding survives")

    active_roots = [root / name for name in (".github", "adapters", "checks")]
    for base in active_roots:
        for path in files(base) if base.exists() else []:
            relative = path.relative_to(root).as_posix()
            if relative == "checks/repository.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            historical = "roccho-dev/" + "envs-old"
            require(historical not in text, f"{relative}: historical runtime dependency")


def check_jsonl(root: Path) -> None:
    for path in sorted((root / "contracts").glob("*.jsonl")):
        # check_fleet validates the singleton and (from, to, via) rather than an artificial id.
        if path.name in {"fleet-settings.jsonl", "fleet-grants.jsonl"}:
            continue
        ids: set[str] = set()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RepositoryError(f"{path.relative_to(root)}:{number}: invalid JSON") from exc
            require(isinstance(row, dict), f"{path.relative_to(root)}:{number}: row is not an object")
            identity = row.get("id")
            require(isinstance(identity, str) and identity, f"{path.relative_to(root)}:{number}: missing id")
            require(identity not in ids, f"{path.relative_to(root)}:{number}: duplicate id {identity}")
            ids.add(identity)


def declared_inputs(row: dict[str, Any]) -> set[tuple[str, str]]:
    return {("secrets", item["name"]) for item in row.get("required_secrets", [])} | {
        ("vars", item["name"]) for item in row.get("required_variables", [])
    }


def check_worker_go_projection(text: str) -> None:
    guard = "    if: github.ref_name == 'proposals' && ((inputs.target == 'opencode-go.pi-worker' && github.repository == 'roccho-org/envs') || (inputs.target != 'opencode-go.pi-worker' && github.repository == 'roccho-dev/envs'))"
    require(guard in text, "OpenCode Worker repository/target dispatch guard differs")
    require("options: [jev-api, opencode-go.pi-worker]" in text and "default: jev-api" in text,
            "projection selector differs")
    selected = re.search(r"(?ms)^      - name: Project and read back only the existing Pi Worker OpenCode key\n(.*?)(?=^      - name: |\Z)", text)
    legacy = re.search(r"(?ms)^      - name: Project and read back target-native auth\n(.*?)(?=^      - name: |\Z)", text)
    require(selected is not None and legacy is not None, "projection target steps missing")
    require("if: inputs.target == 'opencode-go.pi-worker'" in selected[1], "Worker selector missing")
    require("if: inputs.target != 'opencode-go.pi-worker'" in legacy[1], "legacy selector missing")
    require(set(INPUT_REFERENCE.findall(selected[1])) == {("secrets", "SOPS_AGE_KEY"),
            ("secrets", "PI_CLOUDFLARE_API_TOKEN"), ("vars", "CLOUDFLARE_ACCOUNT_ID")}, "Worker projection inputs differ")
    require(set(INPUT_REFERENCE.findall(legacy[1])) == {("secrets", "SOPS_AGE_KEY"),
            ("secrets", "CLOUDFLARE_API_TOKEN"), ("vars", "CLOUDFLARE_ACCOUNT_ID")}, "legacy projection inputs differ")
    require("project --target opencode-go.pi-worker" in selected[1], "Worker projection command differs")
    require('"$ENVS_EFFECT_BIN/git" add -- handoffs/dev-opencode-go.pi-worker.json contracts/environments.jsonl' in text,
            "Worker handoff file set differs")


def author_target_inputs(adapter, contracts: dict[str, dict[str, dict[str, Any]]]) -> dict[str, set[tuple[str, str]]]:
    # Each author target's Environment inputs as the adapter reads them, in (namespace, name) form.
    result = {}
    for target in adapter.AUTHOR_TARGETS:
        plane_id = (adapter.OPENKODO_PLANE if target in adapter.OPENKODO_CIPHERTEXTS
                    else adapter.FIREWORKS_PLANE if target in adapter.FIREWORKS_CIPHERTEXTS
                    else adapter.CC_PI_W_PLANE if target in adapter.CC_PI_W_CIPHERTEXTS
                    else adapter.OPENDESIGN_PLANE if target in adapter.OPENDESIGN_CIPHERTEXTS
                    else adapter.COMMAND_CODE_PLANE if target in adapter.COMMAND_CODE_CIPHERTEXTS
                    else adapter.TYPELLM_PLANE if target in adapter.TYPELLM_CIPHERTEXTS
                    else adapter.GO_PLANE if target in adapter.GO_CIPHERTEXTS or target == adapter.WORKER_GO_BINDING else "dev.authoring")
        secrets = {item["name"] for item in contracts["environments"][plane_id]["required_secrets"]}
        result[target] = {("secrets" if item["name"] in secrets else "vars", item["name"])
                          for item in adapter.authoring_inputs(contracts, target)}
    return result


def run_commands(text: str) -> list[str]:
    lines = text.splitlines()
    commands: list[str] = []
    index = 0
    while index < len(lines):
        match = RUN_START.match(lines[index])
        index += 1
        if match is None:
            continue
        indent, inline = len(match.group(1)), match.group(2).strip()
        if inline not in {"|", ">-"}:
            quoted = len(inline) > 1 and inline[0] == inline[-1] == "'"
            commands.append(inline[1:-1] if quoted else inline)
            continue
        block: list[str] = []
        while index < len(lines) and (not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > indent):
            if lines[index].strip():
                block.append(lines[index].strip())
            index += 1
        if inline == ">-":
            commands.append(" ".join(block))
            continue
        current = ""
        for line in block:
            current = f"{current} {line}" if current else line
            if current.endswith("\\"):
                current = current[:-1].rstrip()
                continue
            commands.append(current)
            current = ""
        if current:
            commands.append(current)
    return commands


def consumer_run(text: str, name: str) -> str:
    start = text.find(CONSUMER_STEP)
    require(start != -1, f"{name}: provided artifact is not obtained")
    body = text.find(CONSUMER_RUN, start)
    require(body != -1 and "- name:" not in text[start + len(CONSUMER_STEP):body], f"{name}: consumer step differs")
    end = text.find("\n\n", body)
    return text[body:] if end == -1 else text[body:end + 1]


def check_author_targets(text: str, targets: dict[str, set[tuple[str, str]]]) -> None:
    options = "".join(f"          - {target}\n" for target in targets)
    require("    inputs:\n      target:\n" in text
            and "        required: true\n        type: choice\n        options:\n" + options in text,
            "author target choice differs from the authorable bindings")
    steps = AUTHOR_STEP.findall(text)
    require([target for target, _ in steps] == list(targets), "author must have exactly one step per binding")
    for target, body in steps:
        require(f"        run: '{EFFECT_ENTRY} author --target {target}'\n" in body and body.count(" author ") == 1,
                f"author step for {target} must run exactly its literal target")
        require(set(INPUT_REFERENCE.findall(body)) == targets[target], f"author step for {target} maps other inputs")
    require(text.count(" author --target ") == len(targets) and text.count("inputs.target") == len(targets),
            "author target is selected or called outside its step")


def check_manual_mail(root: Path, source: str, canonical: str) -> None:
    """Only the Owner's exact-source manual operation consumes Mail inputs."""
    require(source.startswith("name: operate-dev-mail-routing\n")
            and "\non:\n" in source
            and source.count("\non:") == 1,
            "Mail manual entry must be workflow_dispatch only")
    require("      expected_source_sha:\n" in source and "        required: true\n" in source,
            "Mail candidate must name a required source SHA")
    # Admit this exact S1 manual event+input shape only. Remove harmless
    # whole-line comments/blank lines so prose does not become a false alarm.
    # Unlike a blacklist, this rejects schedule, repository_dispatch, etc.
    significant = [line.rstrip() for line in source.splitlines()
                   if line.strip() and not line.lstrip().startswith("#")]
    require(significant.count("on:") == 1 and significant.count("permissions:") == 1
            and significant.index("on:") < significant.index("permissions:"),
            "Mail candidate requires single on and permissions blocks")
    trigger = significant[significant.index("on:") + 1:significant.index("permissions:")]
    require(trigger == [
        "  workflow_dispatch:",
        "    inputs:",
        "      expected_source_sha:",
        "        description: Exact canonical source SHA (never a private account, mailbox, plan or key)",
        "        type: string",
        "        required: true",
        "      operation:",
        "        description: Qualify, preview, or apply the approved declaration",
        "        type: choice",
        "        options: [qualify, preview, apply]",
        "        default: qualify",
        "        required: true",
    ], "Mail candidate must admit only the one manual event and its source input")
    job = source[source.find("\njobs:\n"):]
    require(re.findall(r"(?m)^  ([a-z0-9-]+):\s*$", job) == ["operate"],
            "Mail candidate must have one and only one job")
    gate = "    if: ${{ github.repository == 'roccho-org/envs' && github.ref_name == 'proposals' && github.sha == inputs.expected_source_sha && github.run_attempt == 1 && github.actor == 'roccho-dev' && github.actor_id == '40359643' && github.triggering_actor == 'roccho-dev' && contains(fromJSON('[\"qualify\",\"preview\",\"apply\"]'), inputs.operation) }}"
    require(source.count(gate) == 1 and source.count("\n    if:") == 1,
            "Mail job must be source/controller-bound without re-runs")
    environment = "    environment: dev-projection\n"
    require(-1 < source.find(gate) < source.find(environment)
            < source.find("    steps:\n"),
            "Mail job must fail before Environment resolution or child execution")
    # The completed one-time recovery is retired: no recover operation, recipient input or rent Environment selector.
    require(source.count("    environment:") == 1 and source.count(environment) == 1
            and "recover" not in source and "recipient" not in source and "dev-rent-" not in source,
            "Mail selects only the static dev-projection Environment and has no recovery path")
    require(source.count("    runs-on: ubuntu-24.04\n") == 1
            and "    timeout-minutes: 10\n" in source,
            "Mail candidate job must be finite and fixed")
    # GitHub job-level permissions override workflow-level defaults. Require
    # the whole noncommented permission map and reject any job override.
    headers = [line for line in significant if re.match(r"^\s*permissions\s*:", line)]
    require(headers == ["permissions:"],
            "Mail candidate must have no job-level permission override")
    require("concurrency:" in significant
            and significant.index("permissions:") < significant.index("concurrency:")
            and significant[significant.index("permissions:"):significant.index("concurrency:")] == [
                "permissions:", "  actions: read", "  contents: read",
            ], "Mail candidate may only grant effective actions/contents read")
    require("  cancel-in-progress: false\n" in source,
            "Mail candidate must not auto-cancel and replay")
    private_step = source[source.find("      - name: Initialize backend and run one selected Mail operation\n"):]
    qualification_step = source[source.find("      - name: Qualify projection with GET only\n"):source.find("      # The state-input Secret")]
    qualification_inputs = {("secrets", name) for name in ("MAIL_CONFIG", "CLOUDFLARE_API_TOKEN")}
    projection_inputs = qualification_inputs | {("secrets", "MAIL_STATE_INPUTS")}
    require(set(INPUT_REFERENCE.findall(source)) == projection_inputs
            and len(INPUT_REFERENCE.findall(source)) == len(qualification_inputs) + len(projection_inputs)
            and set(INPUT_REFERENCE.findall(qualification_step)) == qualification_inputs
            and set(INPUT_REFERENCE.findall(private_step)) == projection_inputs
            and "R2_PARENT_" not in source and "RENT_" not in source and "AWS_" not in source
            and "TF_ENCRYPTION" not in source,
            "Mail inputs must remain isolated to the selected operation's slots")
    require(consumer_run(source, "operate-dev-mail-routing.yml") == canonical,
            "Mail candidate must use the existing exact-SHA artifact consumer")
    require({action for action, _ in ACTION_USE.findall(source)} == EFFECT_ACTIONS
            and "actions/upload-artifact" not in source,
            "Mail uses only the pinned checkout and uploads nothing")
    require(qualification_step.count("if: inputs.operation == 'qualify'") == 1
            and private_step.count("if: inputs.operation == 'preview' || inputs.operation == 'apply'") == 1,
            "Qualification and projection must remain isolated")
    require("          ref: ${{ github.sha }}\n" in source
            and "          persist-credentials: false\n" in source,
            "Mail candidate checkout must be source-bound without retained auth")
    require("          repository: roccho-org/ops\n"
            "          ref: afd831dba8f401fb37fc20c27ab8d1f176102050\n"
            "          path: mail-ops-source\n"
            "          persist-credentials: false\n" in source,
            "Mail must consume the fixed Ops declaration without retained auth")
    require("      - name: Checkout fixed Ops declaration\n"
            "        if: inputs.operation == 'preview' || inputs.operation == 'apply'\n" in source,
            "Qualification must not acquire or initialize the Ops root")
    require(run_commands(source.replace(canonical, "")) == [
        TOOLCHAIN_IDENTITY, "set -euo pipefail", "umask 077",
        'home="$(mktemp -d "$RUNNER_TEMP/mail-m0.XXXXXX")"',
        'if [ "$MAIL_OPERATION" = preview ] || [ "$MAIL_OPERATION" = apply ]; then',
        'mkdir -m 700 "$home/root"',
        'for file in main.tf .terraform.lock.hcl README.md safety.tftest.hcl; do',
        'install -m 600 "$GITHUB_WORKSPACE/mail-ops-source/providers/mail-routing/$file" "$home/root/$file"',
        'done', 'fi', 'echo "MAIL_HOME=$home" >>"$GITHUB_ENV"',
        '"$ENVS_EFFECT_BIN/mail-routing-root" --operation qualify',
        "set +e", '"$ENVS_EFFECT_BIN/mail-routing-root" --operation "$MAIL_OPERATION"',
        'result=$?', 'if [ "$MAIL_OPERATION" = preview ] && [ "$result" -eq 2 ]; then',
        'exit 0', 'fi', 'exit "$result"',
    ], "Mail can run only artifact identity, private root preparation and one operation")
    require(source.count("      - name: ") == 7,
            "Mail manual consumer must retain the bounded step set")
    adapter_source = (root / "adapters/mail_routing_root.py").read_text(encoding="utf-8")
    require("EXIT_INACTIVE = 78\n" in adapter_source
            and "    return EXIT_INACTIVE\n" in adapter_source
            and "CLOSED_RESULT =" in adapter_source,
            "Mail root adapter must independently refuse")
    require(adapter_source.count("import os\n") == 1
            and adapter_source.count("import subprocess\n") == 1
            and adapter_source.count("os.environ") == 1,
            "Mail native private runner must use only its selected input snapshot")
    require('def main() -> int:\n' in adapter_source
            and 'sys.argv[2] not in MAIL_OPERATIONS' in adapter_source
            and '        print(CLOSED_RESULT)\n        return EXIT_INACTIVE\n' in adapter_source,
            "Mail public entry must refuse unsupported/no-argument operation before inputs")
    require('\nMAIL_OPERATIONS = ("qualify", "preview", "apply")\n' in adapter_source
            and "recover_state" not in adapter_source and "MAIL_STATE_AGE_RECIPIENT" not in adapter_source,
            "the completed Mail recovery operation is retired")

def check_workflows(root: Path, environments: dict[str, dict[str, Any]],
                    author_targets: dict[str, set[tuple[str, str]]], adapter) -> None:
    workflow_root = root / ".github/workflows"
    names = {path.name for path in workflow_root.iterdir() if path.is_file()}
    require(
        names == {"check.yml", "jev-issue-comment.yml", "deploy-calendar-pages.yml", "deploy-pi-worker-preview.yml", "operate-dev-mail-routing.yml",
                  RELOCATION_WORKFLOW, *EFFECT_WORKFLOWS},
        f"workflow set differs: {sorted(names)}",
    )
    texts = {path.name: path.read_text(encoding="utf-8") for path in workflow_root.iterdir() if path.is_file()}
    caller = texts["jev-issue-comment.yml"]
    require(caller == ("name: Jev Issue comment evaluation\n\non:\n  issue_comment:\n    types: [created]\n\n"
                       "permissions:\n  actions: read\n  contents: read\n  issues: write\n\njobs:\n  evaluate:\n"
                       "    if: >-\n      github.event.repository.owner.type == 'Organization' &&\n"
                       "      github.repository == 'roccho-org/envs' &&\n      github.event.issue.number == 52 &&\n"
                       "      github.event.comment.body == '/jev-evaluate' &&\n      github.event.issue.pull_request == null\n"
                       "    uses: roccho-org/ops/.github/workflows/jev-issue-comment.yml@9fc663006f1bd0a16dfaff061471a39451878195\n"
                       "    secrets:\n      JEV_API_KEY: ${{ secrets.JEV_API_KEY }}\n"),
            "Issue caller must be the fixed Ops workflow and exact originating-Issue guard/slot only")

    for name, text in texts.items():
        require("pull_request_target:" not in text, f"{name}: pull_request_target is forbidden")
        require("secrets: inherit" not in text, f"{name}: secrets inheritance is forbidden")
        # Every selected Environment is one literal functional dev name: no expression, no host-specific name.
        selected = [value.strip() for value in re.findall(r"(?m)^\s*environment:(.*)$", text)]
        require("${{" not in "".join(selected), f"{name}: dynamic Environment is forbidden")
        if name == RELOCATION_WORKFLOW:
            # The one temporary exception: exactly the old Environment, once, in the strictly checked entrance below.
            require(selected == [RELOCATION_ENVIRONMENT], f"{name}: the relocation selects only {RELOCATION_ENVIRONMENT}")
        else:
            for retired in RETIRED_ENVIRONMENTS:
                require(retired not in selected, f"{name}: retired host-specific Environment {retired} is selected")
            require(set(selected) <= {"dev-authoring", "dev-projection"},
                    f"{name}: Environment outside dev-authoring/dev-projection")
        require("R2_PARENT_" not in text, f"{name}: the retired R2 parent token is referenced")
        for action, ref in ACTION_USE.findall(text):
            if not action.startswith(("./", "docker://")):
                require(re.fullmatch(r"[0-9a-f]{40}", ref) is not None, f"{name}: mutable Action {action}@{ref}")

    check = texts["check.yml"]
    check_relocation(root, texts[RELOCATION_WORKFLOW], check)
    require("pull_request:" in check and "proposals" in check, "check workflow must validate proposals PRs")
    require("${{ secrets." not in check, "check workflow must be secret-free")
    require("checks/repository.py" in check, "check workflow must execute repository oracle")
    require("checks/test_repository.py" in check, "check workflow must test repository oracle")
    require("checks/test_jev_api.py" in check, "check workflow must test Jev adapter")
    require("run: python3 checks/test_rent_tunnel.py\n" in check, "check workflow must test the rent tunnel adapter")
    require("run: python3 checks/test_versa_root.py\n" in check, "check workflow must test the versa root entry")
    require("run: python3 checks/test_versa_ingress_read.py\n" in check,
            "check workflow must test the versa root's ingress read")
    require("test_rent_access_probe" not in check and "test_rent_state_proof" not in check
            and "dev-rent-access-probe" not in check and "dev-rent-state-proof" not in check,
            "check workflow must not run the retired probe/state-proof roots or tests")
    require("run: python3 checks/test_linode_read_probe.py\n" in check, "check workflow must test the Linode read probe")
    require("run: python3 checks/test_mail_routing_read.py\n" in check, "check must run Mail GET-only/redaction selftest")
    require("run: python3 checks/test_mail_routing_root.py\n" in check,
            "check must test direct Mail hard-inactive source entry")
    require(TOOLCHAIN_BUILD in check, "check workflow must reconstruct the effect toolchain")
    require(f'{TOOLCHAIN_BIN}envs-effect" toolchain' in check, "check workflow must execute the effect entry")
    require(f'{TOOLCHAIN_BIN}python3" -I checks/test_jev_api.py' in check,
            "check workflow must test the adapter on the toolchain interpreter")
    require(f'{TOOLCHAIN_BIN}python3" -I checks/test_mail_routing_read.py' in check,
            "check must test Mail adapter on the pinned toolchain interpreter")
    require(f'{TOOLCHAIN_BIN}python3" -I checks/test_mail_routing_root.py' in check,
            "check must test Mail refusal on provided Python")
    require(f'{TOOLCHAIN_BIN}mail-routing-root' in check and 'test "$code" -eq 78' in check,
            "check must execute and reject the actual provided Mail root wrapper")
    require('nix flake lock "$relock"' in check and 'cmp flake.lock "$relock/flake.lock"' in check,
            "check workflow must prove Nix regenerates the committed lock")
    for tool in ("python3", "sops", "git", "gh", "wrangler"):
        require(f'"$tool/{tool}" --version' in check, f"check workflow must execute closure {tool}")
    require('"$tool/wrangler" pages secret "$command" --help' in check,
            "check workflow must execute the Wrangler argv shape")
    require(ARTIFACT_BUILD in check and ARTIFACT_NAME in check and "actions/upload-artifact@" in check,
            "check workflow must provide the effect artifact")
    require("cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in check,
            "check must not cancel the proposals run that provides an artifact")

    def job(name: str, following: str | None) -> str:
        start = check.find(f"\n  {name}:\n")
        require(start != -1, f"check workflow job missing: {name}")
        end = check.find(f"\n  {following}:\n", start) if following else -1
        return check[start:] if end == -1 else check[start:end]

    toolchain = job("toolchain", "effect-shape")
    for marker in (
        f"      ENVS_SOURCE_SHA: {SOURCE_SHA}\n",
        f"          ref: {SOURCE_SHA}\n",
        'test "$(git rev-parse HEAD)" = "$ENVS_SOURCE_SHA"',
        'test "$(tar -xOf "$RUNNER_TEMP/provide/envs-effect.tar" SOURCE)" = "$ENVS_SOURCE_SHA"',
    ):
        require(marker in toolchain, f"artifact must be built from and bound to the named commit: {marker.strip()}")
    for marker in (
        CHECK_AGE_BUILD,
        REAL_ROUNDTRIP,
        OCI_ROUNDTRIP,
        VERSA_ROUNDTRIP,
        'grep -qxF "$sops" "$RUNNER_TEMP/provided.list"',
        'grep -qxF "$curl" "$RUNNER_TEMP/provided.list"',
        'if grep -qxF "$age" "$RUNNER_TEMP/provided.list"; then',
    ):
        require(marker in toolchain, f"check must run the real SOPS roundtrip with check-only age: {marker}")
    for marker in PROBE_TOOL_CHECKS:
        require(marker in toolchain, f"check must prove the closure client and rent root from the closure: {marker}")
    require(toolchain.find(REAL_ROUNDTRIP) < toolchain.find('if grep -qxF "$age"') and toolchain.find(ARTIFACT_BUILD)
            < toolchain.find('if grep -qxF "$age"'), "check-only age must be proven outside the built artifact")
    require(toolchain.find(CHECK_AGE_BUILD) < toolchain.find(OCI_ROUNDTRIP) < toolchain.find('if grep -qxF "$age"'),
            "the OCI dev roundtrip must use the check-only age built before it")
    effect_shape = job("effect-shape", "clean-start")
    clean_start = job("clean-start", None)
    require("    needs: toolchain\n" in clean_start, "check workflow must clean-start from the provided artifact")
    for token in ("actions/checkout", "nix ", "install-nix"):
        require(token not in clean_start, f"clean-start must not use {token.strip()}")
    canonical = consumer_run(clean_start, "check.yml clean-start")
    check_manual_mail(root, texts["operate-dev-mail-routing.yml"], canonical)
    mail_cipher = root / "ciphertexts/dev-mail-state.sops.json"
    if mail_cipher.exists():
        require(not mail_cipher.is_symlink(), "Mail state carrier must be a regular source file")
        spec = importlib.util.spec_from_file_location("mail_cipher_contract", root / "adapters/mail_routing_root.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
            module.state_ciphertext(mail_cipher.read_bytes())
        except module.NativeSourceHold:
            raise RepositoryError("Mail state carrier structure is invalid") from None
        finally:
            sys.modules.pop(spec.name, None)
    require(clean_start.count(canonical) == 2, "clean-start must run the canonical consumer and its missing case")
    for marker in CONSUMER_BINDING:
        require(marker in canonical, f"consumer must bind the named commit: {marker}")
    program = next(line.strip() for line in canonical.splitlines() if line.strip().startswith("'.path =="))
    source_check = CONSUMER_BINDING[-1]
    require(clean_start.count(program) == 3 and clean_start.count(source_check) == 3,
            "clean-start must run the canonical producer and SOURCE checks against mismatches")
    # The altered-archive fixture MUST demonstrably change bytes, not just
    # repeat a literal that may already occupy the previous fixed offset.
    # The two cases are exercised by the existing clean-start native shell.
    for marker in (
        "for original_byte in x y; do",
        """printf '%4096s%s' '' "$original_byte" >"$original" """.strip(),
        """printf 'x' >>"$changed" """.strip(),
        'if cmp -s "$original" "$changed"; then',
        'echo "${ENVS_EFFECT_DIGEST#sha256:}  $ENVS_EFFECT_ZIP" | sha256sum -c -',
        """printf 'x' >>"$altered" """.strip(),
        'if cmp -s "$ENVS_EFFECT_ZIP" "$altered"; then',
    ):
        require(marker in clean_start, f"clean-start altered-artifact guarantee missing: {marker}")
    require("""printf 'x' | dd of="$altered" bs=1 seek=4096""" not in clean_start,
            "clean-start must not reuse the collision-prone fixed-offset overwrite")
    for marker in (
        'test "$MISSING" = failure',
        'if echo "${ENVS_EFFECT_DIGEST#sha256:}  $altered" | sha256sum -c -; then',
        "for case in lock adapter; do",
        '"$ENVS_EFFECT_BIN/envs-effect" --root "$copy" toolchain',
        "for change in . \\\n",
        "'.head_sha = \"0000000000000000000000000000000000000000\"'",
        "'.id = 1 | .event = \"pull_request\"'",
        "'.repository.full_name = \"fork/envs\"'",
        "'.head_repository.full_name = \"fork/envs\"'",
        'test "$accepted" = "$expected"',
        "artifact built from another commit was accepted",
    ):
        require(marker in clean_start, f"clean-start destructive case missing: {marker}")

    require(consumer_run(effect_shape, "check.yml effect-shape") == canonical, "effect-shape must run the canonical consumer")
    check_calendar_pages_workflow(texts["deploy-calendar-pages.yml"], canonical)
    check_pi_worker_preview(texts["deploy-pi-worker-preview.yml"], canonical)
    for token in ("nix ", "install-nix"):
        require(token not in effect_shape, f"effect-shape must not use {token.strip()}")
    for marker in (
        f"          ref: {SOURCE_SHA}\n",
        'test "$("$ENVS_EFFECT_BIN/git" -C "$GITHUB_WORKSPACE" rev-parse HEAD)" = "$ENVS_SOURCE_SHA"',
        f"{TOOLCHAIN_IDENTITY} | tee",
        ".status == \"PASS\" and .source == $sha and .root == $root",
        f"{EFFECT_ENTRY} check",
    ):
        require(marker in effect_shape, f"effect-shape must run the effect data-root shape: {marker.strip()}")

    for name, plane in EFFECT_WORKFLOWS.items():
        text = texts[name]
        row = environments[plane]
        for token in RUNTIME_ACQUISITION:
            require(token not in text, f"{name}: runtime acquisition or rebuild {token.strip()}")
        require(consumer_run(text, name) == canonical, f"{name}: consumer differs from the clean-start consumer")
        require("          ENVS_SOURCE_SHA: ${{ github.sha }}\n" in text, f"{name}: artifact must resolve by the dispatched SHA")
        rest = text.replace(canonical, "")
        require(AMBIENT_TOOL.search(rest) is None, f"{name}: ambient tool on the effect path")
        require(re.search(r"(?m)^ {0,4}env:", text) is None, f"{name}: workflow or job env is forbidden")
        # The author Environment also carries each binding's declared inputs; its steps prove which one reads which.
        declared = set().union(*author_targets.values()) if name == "author-dev-jev-api.yml" else declared_inputs(row)
        if name == "project-dev-jev-api.yml":
            declared |= declared_inputs(environments["dev.pi-opencode-projection"])
        if name == "project-dev-versa-tunnel.yml":
            # The apply reads its own plane's inputs; the ingress read (in the same workflow) reads its own plane's; and
            # the issuing job reads the issuing root's, which is a third plane in the same workflow.
            declared |= declared_inputs(environments["dev.ingress-read"])
            declared |= declared_inputs(environments["dev.zone-read-token"])
            declared |= declared_inputs(environments["dev.record-copy"])
        if name == FLEET_WORKFLOW:
            # The dispatch's first step is the token root's entry, whose plane is its own.
            declared |= declared_inputs(environments["dev.fleet-token"])
        if name == "probe-dev-mail-routing.yml":
            # P v2 explicitly permits this ONE existing non-secret account
            # locator at the native vars-to-runtime boundary. It is not a
            # credential or a claim of Cloudflare API Write permission.
            declared = {("secrets", "CLOUDFLARE_API_TOKEN"), ("vars", "CLOUDFLARE_ACCOUNT_ID")}
            require(declared <= declared_inputs(row), "Mail must reuse the existing dev-projection slots")
        keys = set(EFFECT_ENV.findall(rest))
        allowed = EFFECT_STEP_KEYS | {input_name for _, input_name in declared}
        if name in {"project-dev-versa-tunnel.yml", FLEET_WORKFLOW}:
            # Each keeps one receipt of public names as an artifact: the upload's two inputs.
            allowed |= INGRESS_UPLOAD_KEYS
        require(keys <= allowed, f"{name}: step env or input not allowed: {sorted(keys - allowed)}")
        require("GITHUB_ENV" not in rest and "GITHUB_PATH" not in rest, f"{name}: only the consumer may set step environment")
        consume = text.find(CONSUMER_STEP)
        identity = text.find(TOOLCHAIN_IDENTITY)
        require(-1 < consume < identity < text.find("${{ secrets."),
                f"{name}: artifact must be obtained and its identity recorded before secrets")
        require("shell:" not in text, f"{name}: custom step shell is forbidden")
        require({action for action, _ in ACTION_USE.findall(text)} == (INGRESS_ACTIONS if name in {"project-dev-versa-tunnel.yml", FLEET_WORKFLOW} else EFFECT_ACTIONS),
                f"{name}: effect Action set differs")
        for command in run_commands(rest):
            require(COMMAND_CONTROL.search(command) is None, f"{name}: command chaining or substitution: {command}")
            require(ALLOWED_COMMAND.fullmatch(command) is not None, f"{name}: non-closure executable: {command}")
        # A job's `steps:` is one line at four spaces. A job-level `permissions` block that lost its `pull-requests`
        # line by an over-broad edit took the key with it (`        steps:`), the patterns above still matched, and only
        # GitHub's own workflow validation saw it.
        jobs_block = text[text.index("\njobs:\n"):]
        require(len(re.findall(r"(?m)^  ([A-Za-z0-9_-]+):$", jobs_block))
                == len(re.findall(r"(?m)^    steps:\n", jobs_block)),
                f"{name}: every job must hold its own steps key")
        if name in HANDOFF_STEPS:
            # A handoff ends with its branch pushed and named; nothing here creates a pull request, and no job asks for
            # the permission that would. The push's own reply names the branch and offers the compare URL.
            require("pr create" not in text and "tool/gh" not in text,
                    f"{name}: a handoff must not create a pull request")
            require("pull-requests" not in text, f"{name}: a handoff must not ask for pull-requests permission")
            require(text.count(HANDOFF_PUSH) == len(HANDOFF_STEPS[name]),
                    f"{name}: each handoff must push its branch")
            require(text.count(HANDOFF_ECHO) == len(HANDOFF_STEPS[name]),
                    f"{name}: each handoff must name the branch it pushed")
            require(all(f"      - name: {HANDOFF_STEP.format(kind)}\n" in text for kind in HANDOFF_STEPS[name]),
                    f"{name}: a handoff step is not named for what it does")
        require("workflow_dispatch:" in text, f"{name}: manual dispatch missing")
        require("\n  push:" not in text and "\n  pull_request:" not in text, f"{name}: automatic effect trigger")
        require(f"environment: {row['github_environment']}" in text, f"{name}: static Environment differs")
        expected_repo = "roccho-org/envs" if name in {"author-dev-jev-api.yml", "probe-dev-mail-routing.yml", "project-dev-rent-tunnel.yml",
                                                      "project-dev-versa-tunnel.yml", FLEET_WORKFLOW} else "roccho-dev/envs"
        require(f"github.repository == '{expected_repo}'" in text, f"{name}: repository guard missing")
        require("github.ref_name == 'proposals'" in text or "github.ref == 'refs/heads/proposals'" in text,
                f"{name}: canonical ref guard missing")
        require("ref: ${{ github.sha }}" in text, f"{name}: exact checkout missing")
        if name == "probe-dev-mail-routing.yml":
            # 'domain' contains the spelling 'main'; verify the actual branch.
            require("refs/heads/main" not in text and "github.ref_name == 'main'" not in text,
                    "Mail read must not run on main")
        else:
            require("main" not in text, f"{name}: main must not be an effect source")
        require(set(INPUT_REFERENCE.findall(text)) == declared, f"{name}: Environment inputs differ from contract")
        for namespace, input_name in sorted(declared):
            mapping = "^\\s+" + re.escape(f"{input_name}: ${{{{ {namespace}.{input_name} }}}}") + "$"
            require(re.search(mapping, text, re.MULTILINE) is not None, f"{name}: {input_name} mapping differs")

    require(f"{EFFECT_ENTRY} author" in texts["author-dev-jev-api.yml"], "author workflow entry call missing")
    check_author_targets(texts["author-dev-jev-api.yml"], author_targets)
    require(f"{EFFECT_ENTRY} project" in texts["project-dev-jev-api.yml"], "project workflow entry call missing")
    check_worker_go_projection(texts["project-dev-jev-api.yml"])
    rent = texts["project-dev-rent-tunnel.yml"]
    # The apply/handoff job keeps its whole-job literal false, before Environment resolution, consumer/artifact,
    # apply, ciphertext or PR handoff. The only active selector is a second, repository-read-only job: the native
    # caller gate (repository, ref, event, accepted SHA, first attempt, controller) precedes its Environment, and it
    # admits the inspect entry alone.
    rent_guard = ("    if: ${{ false && github.repository == 'roccho-org/envs' "
                  "&& github.ref_name == 'proposals' }}")
    require(rent.count("\njobs:\n") == 1, "rent workflow must declare one jobs block")
    jobs = rent[rent.index("\njobs:\n"):]
    require(re.findall(r"(?m)^  ([A-Za-z0-9_-]+):$", jobs) == ["project", "inspect"],
            "rent workflow must hold the hard-inactive project job, then the inspect job")
    project = jobs[jobs.index("\n  project:\n"):jobs.index("\n  inspect:\n")]
    inspect_job = jobs[jobs.index("\n  inspect:\n"):]
    require(rent.count(rent_guard) == 1 and project.count(rent_guard) == 1 and
            project.find(rent_guard) < project.find("    runs-on:") < project.find("    environment:"),
            "selected rent workflow must remain source-hard-inactive before Environment")
    inspect_entry = f"run: '{EFFECT_ENTRY} rent-root-inspect'"
    apply_entry = f"run: '{EFFECT_ENTRY} rent-root'"
    require(rent.count(f"{EFFECT_ENTRY} rent-") == 2 and project.count(apply_entry) == 1
            and inspect_entry not in project
            and project.find("Record effect toolchain identity") < project.find(apply_entry)
            < project.find(f"      - name: {HANDOFF_STEP.format('ciphertext')}\n")
            and project.find(f"      - name: {HANDOFF_STEP.format('ciphertext')}\n") >= 0,
            "rent apply and handoff must stay only in the hard-inactive project job")
    require("on:\n  workflow_dispatch:\n    inputs:\n      expected_source_sha:\n" in rent
            and "        type: string\n        required: true\n\npermissions:\n" in rent
            and set(re.findall(r"(?<![).\w])inputs\.([A-Za-z0-9_]+)", rent)) == {"expected_source_sha"}
            and rent.count("inputs.expected_source_sha") == 1,
            "rent dispatch must take only the accepted canonical SHA, used by the inspect gate alone")
    require(inspect_job.count(RENT_INSPECT_GATE) == 1
            and inspect_job.find(RENT_INSPECT_GATE) < inspect_job.find("    runs-on:")
            < inspect_job.find("    environment: dev-projection\n")
            < inspect_job.find("    permissions:\n      actions: read\n      contents: read\n    steps:\n"),
            "rent inspect job must hold the native caller gate, then repository read-only permissions")
    require(re.findall(r"(?m)^      - name: (.+)$", inspect_job) == RENT_INSPECT_STEPS
            and inspect_job.count(inspect_entry) == 1 and apply_entry not in inspect_job,
            "rent inspect job runs only checkout, the provided artifact, toolchain identity and inspect")
    # Privacy on the public log: the runner already shows the step env (the four Secrets masked, the nine
    # non-secret variables in plain text); the job adds no copy, output, artifact, cache or write of its own, and
    # maps the Environment inputs on the inspect step alone.
    private_rest = inspect_job.replace(canonical, "")
    require(not any(token in private_rest for token in RENT_INSPECT_FORBIDDEN)
            and private_rest.find("${{ secrets.") > private_rest.find(f"- name: {RENT_INSPECT_STEPS[-1]}\n")
            and private_rest.find("${{ vars.") > private_rest.find(f"- name: {RENT_INSPECT_STEPS[-1]}\n"),
            "rent inspect job may print only the closed receipt and maps inputs only on the inspect step")
    require('"$tool/git" add ciphertexts/dev-rent-tunnel.sops.yaml ciphertexts/dev-rent-client.sops.yaml '
            'contracts/environments.jsonl\n' in rent and rent.count('"$tool/git" add ') == 1,
            "rent handoff must stage only both ciphertexts and plane state")
    # Rent shares dev-projection with Pages/Mail but never their Cloudflare token or account slots: it maps its own
    # RENT_CLOUDFLARE_* ones, and the adapter passes them to its children under the provider-native names. The zone is
    # the one shared name (one zone, one name: the design's stage 0, so a second Environment face for it is not made).
    require(re.search(r"\b(?:secrets|vars)\.(?:CLOUDFLARE_API_TOKEN|CLOUDFLARE_ACCOUNT_ID)\b", rent) is None
            and all(f"{name}: ${{{{ {namespace}.{name} }}}}" in rent
                    for namespace, name in (("secrets", "RENT_CLOUDFLARE_API_TOKEN"), ("vars", "RENT_CLOUDFLARE_ACCOUNT_ID"),
                                            ("vars", "CLOUDFLARE_ZONE_ID"))),
            "rent must map only its distinct RENT_CLOUDFLARE_* token and account slots, and the one shared zone name")
    # The versa job is active from the start: the rent inspect's native caller gate precedes its Environment, its only
    # entry is versa-root, only that step gets the workflow token, and the handoff stages only its envelope and plane.
    # The second job is the ingress read (R1): read-only on the repository, it runs on the daily schedule alone and
    # keeps only its closed receipt; the apply job runs the same read after itself, and nothing runs in front of it.
    versa = texts["project-dev-versa-tunnel.yml"]
    versa_jobs = versa[versa.find("\njobs:\n"):]
    require(re.findall(r"(?m)^  ([A-Za-z0-9_-]+):$", versa_jobs) == ["project", "plan", "issue", "drift"],
            "versa workflow must hold the apply job, then its plan, then the issuing job, then the ingress read's job")
    project_job = versa_jobs[versa_jobs.index("\n  project:\n"):versa_jobs.index("\n  plan:\n")]
    plan_job = versa_jobs[versa_jobs.index("\n  plan:\n"):versa_jobs.index("\n  issue:\n")]
    require("      versa_root:\n" in versa and "        options: ['plan', 'apply']\n        default: 'plan'\n" in versa,
            "the versa dispatch must plan unless it names the apply")
    require(plan_job.count(VERSA_PLAN_GATE) == 1
            and plan_job.find(VERSA_PLAN_GATE) < plan_job.find("    runs-on:")
            < plan_job.find("    environment: dev-projection\n")
            < plan_job.find("    permissions:\n      actions: read\n      contents: read\n    steps:\n")
            and re.findall(r"(?m)^      - name: (.+)$", plan_job) == VERSA_PLAN_STEPS
            and plan_job.count(f"run: '{EFFECT_ENTRY} versa-root --plan'\n") == 1
            and plan_job.count("GITHUB_TOKEN") == 1
            and not any(token in plan_job for token in ("tool/git", "tool/gh", "upload-artifact", "actions/cache",
                                                        "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "ZONE_READ",
                                                        "CLOUDFLARE_TOKEN_ISSUER"))
            and {name for _, name in declared_inputs(environments["dev.versa-root"])}
            <= set(re.findall(r"(?m)^ {10}([A-Za-z_][A-Za-z0-9_-]*):", plan_job)),
            "the versa plan job must be read-only, gated on its own choice, and run the plan entry alone")
    # The versa root's Cloudflare token is the fleet's apply token, taken from that root's state: neither versa job maps
    # a Cloudflare token or the issuer, so a hand-placed versa token or the issuer cannot come back through a job.
    require(not any(name in job for job in (project_job, plan_job)
                    for name in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_TOKEN_ISSUER")),
            "the versa apply and plan take the fleet's apply token from its state and map no Cloudflare token")
    issuing_job = versa_jobs[versa_jobs.index("\n  issue:\n"):versa_jobs.index("\n  drift:\n")]
    drift = versa_jobs[versa_jobs.index("\n  drift:\n"):]
    require(project_job.count(VERSA_APPLY_GATE) == 1
            and project_job.find(VERSA_APPLY_GATE) < project_job.find("    runs-on:")
            < project_job.find("    environment: dev-projection\n")
            and set(re.findall(r"(?<![).\w])inputs\.([A-Za-z0-9_]+)", versa)) == {"expected_source_sha",
                                                                              "issue", "versa_root"}
            and versa.count(f"run: '{EFFECT_ENTRY} versa-root'\n") == 1
            and project_job.count("GITHUB_TOKEN") == 1 and "          GITHUB_TOKEN: ${{ github.token }}\n" in project_job
            and project_job.find("GITHUB_TOKEN") < project_job.find(f"{EFFECT_ENTRY} versa-root")
            and '"$tool/git" add ciphertexts/dev-versa-cloudflare.sops.yaml contracts/environments.jsonl\n' in versa
            and versa.count('"$tool/git" add ') == 2,
            "versa workflow must gate the native caller before its Environment, run only versa-root and hand off its envelope")
    # Nothing reads the zone before an apply: a name-changing apply always starts from a world that differs from its
    # declaration, so a gate in front of it would stop the change that clears the difference. The apply reads after
    # itself instead, and its own gate is unchanged (the read runs only where that gate's caller and SHA are admitted).
    # Each job selects the plane's one Environment itself, and the apply maps every input its plane declares: a mapping
    # dropped from the apply is not covered by the read's own copy of it.
    plane_environment = environments["dev.versa-root"]["github_environment"]
    require(f"    environment: {plane_environment}\n" in project_job
            and f"    environment: {plane_environment}\n" in drift,
            "the versa apply and its read must select the plane's Environment")
    # A name that is not in the job is not "before" a step in it: `find` answers -1 and every comparison against it
    # passes, so the position is opened from zero (the step exists somewhere in the workflow) and closed on the read.
    apply_handoff = project_job.find(f"      - name: {HANDOFF_STEP.format('ciphertext')}\n")
    require(0 <= apply_handoff, "the versa apply's handoff step is not named for what it does")
    require({name for _, name in declared_inputs(environments["dev.versa-root"])}
            <= set(re.findall(r"(?m)^ {10}([A-Za-z_][A-Za-z0-9_-]*):", project_job)),
            "the versa apply must map every input its plane declares")
    require("    needs:" not in project_job and project_job.count(f"- name: {INGRESS_POST}\n") == 1
            and project_job.find(f"- name: {INGRESS_POST}\n") > apply_handoff
            and project_job.find(f"- name: {INGRESS_POST}\n") > project_job.find(f"{EFFECT_ENTRY} versa-root")
            and f"        {INGRESS_RUN}" in project_job[project_job.find(f"- name: {INGRESS_POST}\n"):],
            "the versa apply must read the zone after itself and its handoff, and nothing may precede it on a read")
    # The issuing job (design plan §3 段 0, (0b)): a dispatch input of its own, the issuer token read only here and only
    # for that run, the entry that applies the token's own root, and the handoff of its envelope alone.
    require(issuing_job.count(VERSA_ISSUING_GATE) == 1
            and issuing_job.find(VERSA_ISSUING_GATE) < issuing_job.find("    runs-on:")
            and f"    environment: {plane_environment}\n" in issuing_job
            and issuing_job.find("    environment:") < issuing_job.find("    permissions:\n")
            and all(re.search(rf"        if: inputs\.issue == '{issue}'\n        env:\n(?:          .+\n)+"
                              rf"        run: '{re.escape(EFFECT_ENTRY)} {entry}'\n", issuing_job)
                    for issue, entry in (("zone-read", "versa-zone-read-token"), ("record-copy", "record-copy")))
            and issuing_job.count("${{ secrets.") == 5 and issuing_job.count("${{ vars.") == 5
            and '"$tool/git" add ciphertexts\n' in issuing_job
            and "ZONE_READ" not in project_job and "CLOUDFLARE_TOKEN_ISSUER" not in project_job,
            "the issuing job must run one token root and hand off its one envelope")
    require("  schedule:\n    - cron: '" in versa, "the ingress read must run on a schedule")
    require(drift.count(INGRESS_GATE) == 1 and drift.find(INGRESS_GATE) < drift.find("    runs-on:")
            < drift.find("    environment: dev-projection\n")
            < drift.find("    permissions:\n      actions: read\n      contents: read\n    steps:\n"),
            "the daily ingress read must admit only the canonical branch's scheduled run")
    # The receipt is written in every case (GREEN, RED, REFUSED), so the artifact step never fails for want of a file:
    # a run with no receipt must show why it has none, not "No files were found".
    require("if-no-files-found" not in versa,
            "an ingress artifact step must not fail when the read left no receipt")
    require(re.findall(r"(?m)^      - name: (.+)$", drift) == INGRESS_STEPS
            and f"    uses: {INGRESS_ARTIFACT}\n" in drift and drift.count("actions/upload-artifact@") == 1
            and drift.find(f"  - name: Keep the closed ingress receipt") > drift.find(f"  - name: {INGRESS_DAILY}"),
            "the ingress read runs the checkout, the provided artifact, its identity and the read, and keeps its receipt")
    # The daily job holds one read and it is the gate: with nothing being applied, a difference is RED.
    daily_step = drift.split(f"  - name: {INGRESS_DAILY}\n")[1].split("      - name: ")[0]
    require(f"        {INGRESS_RUN}" in daily_step,
            "the daily read stops on a difference (--gate)")
    # It writes nothing and reaches no apply, ref, PR or handoff step: its own words carry no command, output or cache.
    drift_rest = drift.replace(canonical, "")
    require(canonical in drift and not any(token in drift_rest for token in (
        "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "actions/cache", "add-mask", "set-output", "tool/git", "tool/gh"))
            and drift_rest.count("${{ secrets.") == 1 and drift_rest.count("${{ vars.") == 2
            and drift_rest.rfind("${{ secrets.") < drift_rest.find(f"- name: {INGRESS_STEPS[-1]}\n"),
            "the ingress read may keep its closed receipt and map its three inputs on its own step alone")
    post_step = project_job.split(f"  - name: {INGRESS_POST}\n")[1].split("      - name: ")[0]
    # The read has no token of its own to be given: it opens the envelope the issuing root sealed, with the age key, so
    # a read maps the two coordinates and that key and never the apply's token (placed only for a dispatch) or a
    # passphrase.
    require(all("VERSA_CLOUDFLARE_API_TOKEN" not in step for step in (daily_step, post_step))
            and all(set(re.findall(r"(?m)^ {10}([A-Za-z_][A-Za-z0-9_-]*):", step))
                == {"SOPS_AGE_KEY", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_ZONE_ID"}
                for step in (daily_step, post_step)),
            "the ingress read maps its two coordinates and the key that opens its envelope, and nothing else")
    # No fallback on a bound input: an Environment slot is mapped to itself alone. The jobs' own `if:` expressions may
    # hold one, so this reads the mapped lines rather than the whole file.
    mapped = [line for line in versa.splitlines() if line.startswith("          ")
              and ("secrets." in line or "vars." in line) and "${{" in line]
    require(all(f"          {name}: ${{{{ vars.{name} }}}}" in mapped
                for name in (*VERSA_SHARED_VARIABLES, *VERSA_OWN_VARIABLES))
            and not any("||" in line for line in mapped),
            "versa must map the shared Cloudflare coordinates and its own Variables to themselves only, with no fallback")
    for relative in (".github/workflows/project-dev-versa-tunnel.yml", "contracts/environments.jsonl",
                     "adapters/jev_api.py", "README.md"):
        source = (root / relative).read_text(encoding="utf-8")
        require(not any(name in source for name in VERSA_RETIRED_VARIABLES),
                f"{relative}: a retired VERSA_ copy of a shared Cloudflare Variable is referenced")
        require(not any(name in source for name in VERSA_UNPROMOTED_VARIABLES),
                f"{relative}: the per-token service token lifetime is promoted to a shared Cloudflare Variable")
    linode = texts["probe-dev-linode-read.yml"]
    require(f"run: '{EFFECT_ENTRY} linode-read-probe'" in linode and linode.count(" linode-read-probe'") == 1,
            "Linode read workflow entry call missing")
    require("permissions:\n  actions: read\n  contents: read\n" in linode and "write" not in linode,
            "Linode read workflow must be read-only on the repository")
    mail = texts["probe-dev-mail-routing.yml"]
    require("permissions:\n  actions: read\n  contents: read\n" in mail and "write" not in mail,
            "Mail read workflow must have only repository read permissions")
    require("github.sha == inputs.expected_source_sha && github.run_attempt == 1" in mail,
            "Mail read is limited to approved exact source and first attempt")
    require("      domain:\n" in mail and "        required: true\n" in mail
            and "domain_sha256" not in mail,
            "Mail must use one exact non-secret native domain selector")
    require('        run: \'"$ENVS_EFFECT_BIN/mail-routing-read"\'\n' in mail,
            "Mail read must use the provided toolchain entry")
    require("SOPS_AGE_KEY" not in mail and "AWS_" not in mail and "CLOUDFLARE_ZONE_ID" not in mail,
            "Mail read must not borrow age/rent/state secrets or zone identifiers")
    require("GITHUB_EVENT_PATH" not in mail or "      domain:\n" in mail,
            "Mail selected domain must be read from the native event file")
    require("inputs.domain" not in mail,
            "Domain must never be interpolated into a shell/env/argv expression")
    require("CLOUDFLARE_ACCOUNT_ID: ${{ vars.CLOUDFLARE_ACCOUNT_ID }}" in mail,
            "Mail must use the existing native non-secret account Variable, without a REST auth dependency")
    # The existing artifact-consumer step must retain its own GH_TOKEN.
    # Only the final Cloudflare read step must not request another GitHub
    # token/REST permission to fetch an existing Environment Variable.
    read_step = mail.split("      - name: Read selected Cloudflare zone under existing account\n", 1)
    require(len(read_step) == 2 and "GH_TOKEN: ${{ github.token }}" not in read_step[1],
            "Mail read step must not add a second GitHub token/REST dependency")
    require("github.actor == 'roccho-dev'" in mail and "github.actor_id == '40359643'" in mail
            and "github.triggering_actor == 'roccho-dev'" in mail,
            "Mail dispatch must admit only the fixed GitHub controller, without claiming chat role identity")


def check_relocation(root: Path, source: str, check: str) -> None:
    """TEMPORARY: the one-time encrypted rent Secret relocation entrance, strictly; retired with its exception."""
    for path in RELOCATION_PATHS:
        require((root / path).is_file(), f"relocation path missing: {path}")
    significant = [line.rstrip() for line in source.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    require(significant[significant.index("on:"):significant.index("jobs:")] == [
        "on:", "  workflow_dispatch:", "    inputs:", "      expected_source_sha:",
        "        description: Exact canonical source SHA authorized for this one run", "        type: string",
        "        required: true", "permissions:", "  contents: read", "concurrency:",
        "  group: relocate-dev-rent-secrets", "  cancel-in-progress: false",
    ], "relocation admits only one manual dispatch with its source SHA, contents:read and one serialized run")
    job = source[source.find("\njobs:\n"):]
    require(re.findall(r"(?m)^  ([a-z0-9-]+):\s*$", job) == ["relocate"], "relocation has exactly one job")
    require(source.count(RELOCATION_GATE) == 1 and source.count("\n    if:") == 1 and "\n        if:" not in source
            and source.find(RELOCATION_GATE) < source.find("    runs-on: ubuntu-24.04\n")
            < source.find(f"    environment: {RELOCATION_ENVIRONMENT}\n") < source.find("    steps:\n"),
            "relocation must gate exact repository, branch ref, event, source, attempt and controller before its Environment")
    require(re.search(r"(?m)^ {0,4}(env|permissions|defaults|container|services|outputs|strategy):", job) is None,
            "relocation job may not widen permissions or set job environment")
    require(re.findall(r"(?m)^      - name: (.+)$", source) == RELOCATION_STEPS, "relocation step set differs")
    require({(action, ref) for action, ref in ACTION_USE.findall(source)} == RELOCATION_ACTIONS,
            "relocation uses only the pinned checkout, Nix installer and upload actions")
    steps = {name: source[source.find(f"      - name: {name}\n"):] for name in RELOCATION_STEPS}
    for current, following in zip(RELOCATION_STEPS, RELOCATION_STEPS[1:] + [None]):
        if following:
            steps[current] = steps[current][:steps[current].find(f"      - name: {following}\n")]
    build, selftest, seal = (steps[RELOCATION_STEPS[2]], steps[RELOCATION_STEPS[3]], steps[RELOCATION_STEPS[4]])
    # Tools are built and the synthetic self-test passes before the only step that maps the four existing Secrets.
    require(RELOCATION_NIXPKGS in build and RELOCATION_PYTHON in build
            and 'flake="builtins.getFlake \\"path:$GITHUB_WORKSPACE\\""' in build
            and 'echo "RELOCATE_PYTHON=$python" >>"$GITHUB_ENV"' in build and source.count("GITHUB_ENV") == 1
            and "${{" not in build, "relocation builds only the locked Python with PyNaCl, without any Secret")
    require(selftest.count(RELOCATION_SELFTEST) == 1 and "${{" not in selftest, "relocation self-test must precede Secrets")
    mapped = [f"          {name}: ${{{{ secrets.{name} }}}}\n" for name in RELOCATION_SECRETS]
    require(all(seal.count(line) == 1 for line in mapped) and seal.count("${{ secrets.") == len(RELOCATION_SECRETS)
            and source.count("${{ secrets.") == len(RELOCATION_SECRETS) and "${{ vars." not in source
            and "          EXPECTED_SOURCE_SHA: ${{ inputs.expected_source_sha }}\n" in seal
            and set(re.findall(r"(?<![).\w])inputs\.([A-Za-z0-9_]+)", source)) == {"expected_source_sha"}
            and seal.count(RELOCATION_SEAL) == 1 and "nix " not in seal and "echo" not in seal,
            "relocation maps exactly the four existing Secrets into the one seal step, with no key or recipient input")
    upload = steps[RELOCATION_STEPS[5]]
    require("          name: relocate-receipt-${{ github.sha }}-${{ github.run_id }}\n" in upload
            and "          path: ${{ runner.temp }}/relocate/receipt.json\n" in upload
            and "          if-no-files-found: error\n" in upload and "          retention-days: 3\n" in upload,
            "relocation uploads only the encrypted receipt, kept three days")
    for token in ("set -x", "MAIL_CONFIG", "R2_PARENT_", "RENT_TUNNEL_ID", "pull_request", "secrets: inherit"):
        require(token not in source, f"relocation must not use {token}")
    spec = importlib.util.spec_from_file_location("relocate_rent_secrets_oracle", root / RELOCATION_PATHS[1])
    entry = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(entry)
    try:
        key_ok = len(entry.public_key()) == 32
    except entry.RelocationError:
        key_ok = False
    require(key_ok and entry.DEST_ENVIRONMENT == "dev-projection"
            and entry.DEST_ENVIRONMENT_ID == 22898969883 and entry.SOURCE_ENVIRONMENT == RELOCATION_ENVIRONMENT
            and entry.SOURCE_ENVIRONMENT_ID == 23400924734
            and entry.MAPPING == tuple((name, "RENT_CLOUDFLARE_API_TOKEN" if name == "CLOUDFLARE_API_TOKEN" else name)
                                       for name in RELOCATION_SECRETS)
            and "MAIL_CONFIG" in entry.FORBIDDEN_INPUTS and entry.SECRET_LIMIT == 48 * 1024
            and entry.RECEIPT_LIMIT == 1024 * 1024 and entry.WORKFLOW == RELOCATION_PATHS[0],
            "relocation entry must seal the fixed four names to the fixed existing dev-projection key")
    adapter = (root / RELOCATION_PATHS[1]).read_text(encoding="utf-8")
    require("os.environb" in adapter and ".strip(" not in adapter and "unicodedata" not in adapter
            and "argparse" not in adapter, "relocation must keep injected bytes exactly and take no key input")
    for marker in ('"$python" -I adapters/relocate_rent_secrets.py selftest',
                   '"$python" -I checks/test_relocate_rent_secrets.py --require-nacl', RELOCATION_PYTHON,
                   "run: python3 checks/test_relocate_rent_secrets.py\n"):
        require(marker in check, f"check must test the relocation entry with the locked PyNaCl: {marker}")


def check_opencode_credit_runtime(source: str) -> str:
    """Admit fixed PAYG recovery; never replace the prior source oracles."""
    require('          if [[ "${{ inputs.scope }}" == opencode-credit-runtime ]]; then\n            runtime_artifact="pi-opencode-credit-runtime-$OPS_SHA"\n          else\n            runtime_artifact="pi-opencode-runtime-$OPS_SHA"\n          fi\n          gh api "repos/roccho-org/ops/actions/artifacts?name=$runtime_artifact&per_page=100" > "$art/list.json"' in source, "PAYG runtime boundary differs")
    require('          if [[ "${{ inputs.scope }}" == opencode-credit-runtime ]]; then\n            jq -e --arg sha "$OPS_SHA" \'.schema == "pi-jev-runtime-source.v1" and .ops_sha == $sha and .upstream_sha == "dcb56ce2d174babb3f00112ac5b8cd597e58ab45" and .scope == "KEY_BOUND_SELECTED_OWNER_OPENCODE_CREDIT_RUNTIME" and .deployment == "NOT_RUN"\' "$art/runtime/source.json" >/dev/null\n            jq -e \'.provider == "opencode" and .model == "gpt-6-luna" and .base_url == "https://opencode.ai/inference/openai/v1" and .model_post_limit == 4 and .recovery_start_offset == 1 and  .required_secret == "OPENCODE_API_KEY and PI_JEV_PROOF_API_KEY via separately admitted standard bindings" and .required_vars == ["PI_PROOF_AUTH_MODE","PI_PROOF_PROVIDER","PI_PROOF_MODEL","PI_JEV_PROOF_SESSION","PI_ACCESS_ISSUER","PI_ACCESS_AUDIENCE","PI_ACCESS_OWNER_HASH"] and .proof_session == "owner-jev-opencode-proof-20261021" and .forbidden_binding == "PI_CHATGPT_BOOTSTRAP"\' "$art/runtime/source.json" >/dev/null\n          else\n            jq -e --arg sha "$OPS_SHA" \'.schema == "pi-jev-runtime-source.v1" and .ops_sha == $sha and .upstream_sha == "dcb56ce2d174babb3f00112ac5b8cd597e58ab45" and .scope == "KEY_BOUND_SELECTED_OWNER_OPENCODE_RUNTIME" and .deployment == "NOT_RUN"\' "$art/runtime/source.json" >/dev/null\n            jq -e \'.provider == "opencode-go" and .model == "gpt-6-luna" and .base_url == "https://opencode.ai/inference/go/openai/v1" and .model_post_limit == 3 and  .required_secret == "OPENCODE_API_KEY and PI_JEV_PROOF_API_KEY via separately admitted standard bindings" and .required_vars == ["PI_PROOF_AUTH_MODE","PI_PROOF_PROVIDER","PI_PROOF_MODEL","PI_JEV_PROOF_SESSION","PI_ACCESS_ISSUER","PI_ACCESS_AUDIENCE","PI_ACCESS_OWNER_HASH"] and .proof_session == "owner-jev-opencode-proof-20261021" and .forbidden_binding == "PI_CHATGPT_BOOTSTRAP"\' "$art/runtime/source.json" >/dev/null\n          fi' in source, "PAYG runtime boundary differs")
    require('          elif sys.argv[2] == "opencode-credit-runtime":\n              config["vars"] = {key: value for key, value in owner_vars.items() if key != "PI_PROOF_TRANSIENT"}\n              config["vars"].update({"PI_PROOF_AUTH_MODE":"opencode", "PI_PROOF_PROVIDER":"opencode", "PI_PROOF_MODEL":"gpt-6-luna", "PI_JEV_PROOF_SESSION":"owner-jev-opencode-proof-20261021"})\n          else:\n              config["vars"] = owner_vars' in source, "PAYG runtime boundary differs")
    require('          jq -e \'(.result.bindings | map(select(.type == "plain_text")) | map({key:.name,value:.text}) | from_entries) as $vars | $vars.PI_PROOF_AUTH_MODE == "opencode" and $vars.PI_PROOF_PROVIDER == "opencode" and $vars.PI_PROOF_MODEL == "gpt-6-luna" and $vars.PI_JEV_PROOF_SESSION == "owner-jev-opencode-proof-20261021" and ($vars | has("PI_PROOF_TRANSIENT") | not) and $vars.PI_ACCESS_ISSUER == "https://roccho.cloudflareaccess.com" and $vars.PI_ACCESS_AUDIENCE == "3a4db113aeffcad6dcfc27afc21abc1a1c30a4cf1ea2584e4cda7b4edd8319bf" and $vars.PI_ACCESS_OWNER_HASH == "7c51a47a695796b59dd322db878b455cdc725790797a2c388a348a78bd5527b2"\' "$RUNNER_TEMP/pi-runtime-settings.json" >/dev/null' in source, "PAYG runtime boundary differs")
    require('if [[ "${PI_RUNTIME_MODE:-runtime}" == opencode-runtime || "${PI_RUNTIME_MODE:-runtime}" == opencode-credit-runtime ]]; then' in source, "PAYG runtime boundary differs")
    require("if: inputs.scope == 'opencode-runtime' || inputs.scope == 'opencode-credit-runtime'" in source, "PAYG runtime boundary differs")
    require("secrets.OPENCODE" not in source and "secret put OPENCODE" not in source, "PAYG consumes the existing binding without key mutation")
    require(source.count('options: [screen, runtime, runtime-diagnostic, opencode-runtime, opencode-credit-runtime]') == 1, "PAYG admission seam differs")
    source = source.replace('options: [screen, runtime, runtime-diagnostic, opencode-runtime, opencode-credit-runtime]', 'options: [screen, runtime, runtime-diagnostic, opencode-runtime]')
    require(source.count('          if [[ "${{ inputs.scope }}" == opencode-credit-runtime ]]; then\n            gh api repos/roccho-org/ops/pulls/634 > "$RUNNER_TEMP/pi-opencode-pr.json"\n            jq -e \'.merged == true and .state == "closed" and .base.repo.full_name == "roccho-org/ops" and .base.ref == "proposals" and .head.repo.full_name == "roccho-org/ops" and .head.ref == "codex/pi-opencode-credit-worker-20261021" and (.merge_commit_sha | test("^[0-9a-f]{40}$"))\' "$RUNNER_TEMP/pi-opencode-pr.json" >/dev/null\n            OPS_SHA="$(jq -r .merge_commit_sha "$RUNNER_TEMP/pi-opencode-pr.json")"\n            gh api "repos/roccho-org/ops/compare/$OPS_SHA...proposals" > "$RUNNER_TEMP/pi-opencode-canonical.json"\n            jq -e --arg sha "$OPS_SHA" \'.base_commit.sha == $sha and (.status == "identical" or .status == "ahead")\' "$RUNNER_TEMP/pi-opencode-canonical.json" >/dev/null\n            gh api "repos/roccho-org/ops/commits/$OPS_SHA/check-runs?per_page=100" > "$RUNNER_TEMP/pi-opencode-checks.json"\n            jq -e \'[.check_runs[] | select(.name == "proof" or .name == "flake-check" or .name == "jev-review-fresh-consumer")] | (map(.name) | unique | sort) == ["flake-check", "jev-review-fresh-consumer", "proof"] and all(.status == "completed" and .conclusion == "success")\' "$RUNNER_TEMP/pi-opencode-checks.json" >/dev/null\n            echo "OPS_SHA=$OPS_SHA" >> "$GITHUB_ENV"\n            exit 0\n          fi\n') == 1, "PAYG admission seam differs")
    source = source.replace('          if [[ "${{ inputs.scope }}" == opencode-credit-runtime ]]; then\n            gh api repos/roccho-org/ops/pulls/634 > "$RUNNER_TEMP/pi-opencode-pr.json"\n            jq -e \'.merged == true and .state == "closed" and .base.repo.full_name == "roccho-org/ops" and .base.ref == "proposals" and .head.repo.full_name == "roccho-org/ops" and .head.ref == "codex/pi-opencode-credit-worker-20261021" and (.merge_commit_sha | test("^[0-9a-f]{40}$"))\' "$RUNNER_TEMP/pi-opencode-pr.json" >/dev/null\n            OPS_SHA="$(jq -r .merge_commit_sha "$RUNNER_TEMP/pi-opencode-pr.json")"\n            gh api "repos/roccho-org/ops/compare/$OPS_SHA...proposals" > "$RUNNER_TEMP/pi-opencode-canonical.json"\n            jq -e --arg sha "$OPS_SHA" \'.base_commit.sha == $sha and (.status == "identical" or .status == "ahead")\' "$RUNNER_TEMP/pi-opencode-canonical.json" >/dev/null\n            gh api "repos/roccho-org/ops/commits/$OPS_SHA/check-runs?per_page=100" > "$RUNNER_TEMP/pi-opencode-checks.json"\n            jq -e \'[.check_runs[] | select(.name == "proof" or .name == "flake-check" or .name == "jev-review-fresh-consumer")] | (map(.name) | unique | sort) == ["flake-check", "jev-review-fresh-consumer", "proof"] and all(.status == "completed" and .conclusion == "success")\' "$RUNNER_TEMP/pi-opencode-checks.json" >/dev/null\n            echo "OPS_SHA=$OPS_SHA" >> "$GITHUB_ENV"\n            exit 0\n          fi\n', '')
    require(source.count("if: inputs.scope == 'runtime' || inputs.scope == 'opencode-runtime' || inputs.scope == 'opencode-credit-runtime'") == 1, "PAYG admission seam differs")
    source = source.replace("if: inputs.scope == 'runtime' || inputs.scope == 'opencode-runtime' || inputs.scope == 'opencode-credit-runtime'", "if: inputs.scope == 'runtime' || inputs.scope == 'opencode-runtime'")
    return source


def check_opencode_runtime(source: str) -> str:
    """Admit the fixed API composition, then retain the prior OAuth/screen oracles."""
    source = check_opencode_credit_runtime(source)
    for marker in (
        'options: [screen, runtime, runtime-diagnostic, opencode-runtime]',
        "if: inputs.scope == 'opencode-runtime'",
        "if: inputs.scope == 'runtime' || inputs.scope == 'opencode-runtime'",
        'repos/roccho-org/ops/pulls/631',
        '.head.ref == "codex/pi-opencode-worker-20261021"',
        'pi-opencode-runtime-$OPS_SHA', 'KEY_BOUND_SELECTED_OWNER_OPENCODE_RUNTIME',
        '"$ENVS_EFFECT_BIN/envs-effect" --root "$GITHUB_WORKSPACE" check', 'handoffs/dev-opencode-go.pi-worker.json >/dev/null',
        '.provider == "opencode-go" and .model == "gpt-6-luna"',
        '.base_url == "https://opencode.ai/inference/go/openai/v1"',
        '.model_post_limit == 3', '.proof_session == "owner-jev-opencode-proof-20261021"',
        '.required_vars == ["PI_PROOF_AUTH_MODE","PI_PROOF_PROVIDER","PI_PROOF_MODEL","PI_JEV_PROOF_SESSION","PI_ACCESS_ISSUER","PI_ACCESS_AUDIENCE","PI_ACCESS_OWNER_HASH"]',
        '.forbidden_binding == "PI_CHATGPT_BOOTSTRAP"',
        '"PI_PROOF_AUTH_MODE":"opencode-go", "PI_PROOF_PROVIDER":"opencode-go", "PI_PROOF_MODEL":"gpt-6-luna"',
        '([.result.bindings[] | select(.type == "secret_text") | .name] | sort) == ["OPENCODE_API_KEY","PI_JEV_PROOF_API_KEY"]',
        "JEV_API_KEY: ${{ inputs.scope == 'runtime' && secrets.JEV_API_KEY || '' }}",
        'PI_RUNTIME_MODE: ${{ inputs.scope }}',
        'if [[ "${PI_RUNTIME_MODE:-runtime}" == runtime ]]; then test -n "$JEV_API_KEY"; else test -z "$JEV_API_KEY"; fi',
        'if [[ "${PI_RUNTIME_MODE:-runtime}" == runtime ]]; then\n          # Only the existing Jev key',
        '$vars.PI_PROOF_AUTH_MODE == "opencode-go" and $vars.PI_PROOF_PROVIDER == "opencode-go" and $vars.PI_PROOF_MODEL == "gpt-6-luna"',
        '$vars.PI_JEV_PROOF_SESSION == "owner-jev-opencode-proof-20261021" and ($vars | has("PI_PROOF_TRANSIENT") | not)',
    ):
        require(marker in source, f"OpenCode selected-runtime boundary lost: {marker}")
    require('secrets.OPENCODE' not in source and 'secret put OPENCODE' not in source,
            "API runtime consumes the separately projected key without delivery or mutation")
    require(source.count('([.result.bindings[] | select(.type == "secret_text") | .name] | sort) == ["OPENCODE_API_KEY","PI_JEV_PROOF_API_KEY"]') == 2,
            "Both preflight and final bindings require exactly the two admitted API secrets")
    # Strip only the separately validated API resolver/artifact. Existing oracles still
    # inspect the actual shared effect body and unchanged legacy source guards.
    source = source.replace('options: [screen, runtime, runtime-diagnostic, opencode-runtime]', 'options: [screen, runtime, runtime-diagnostic]')
    source = source.replace('description: "Screen, finite OAuth/API owner runtime, or read-only runtime diagnostics"', 'description: "Screen, finite owner runtime, or read-only runtime diagnostics"')
    before, rest = source.split('          if [[ "${{ inputs.scope }}" == opencode-runtime ]]; then\n', 1)
    source = before + rest.split('          fi\n', 1)[1]
    before, rest = source.split('      - name: Obtain separately admitted OpenCode runtime from successful canonical CI\n', 1)
    source = before + '      - name: Native Wrangler dry-run before mapping Cloudflare credentials\n' + rest.split('      - name: Native Wrangler dry-run before mapping Cloudflare credentials\n', 1)[1]
    source = source.replace("if: inputs.scope == 'runtime' || inputs.scope == 'opencode-runtime'", "if: inputs.scope == 'runtime'")
    return source.replace("JEV_API_KEY: ${{ inputs.scope == 'runtime' && secrets.JEV_API_KEY || '' }}", 'JEV_API_KEY: ${{ secrets.JEV_API_KEY }}')


def pi_screen_projection(source: str) -> str:
    """Validate the separate runtime admission, then retain the unchanged screen oracle."""
    dispatch = """  workflow_dispatch:
    inputs:
      scope:
        type: choice
        options: [screen, runtime, runtime-diagnostic]
        default: screen
        description: "Screen, finite owner runtime, or read-only runtime diagnostics"
"""
    require(dispatch in source and "inputs.ops_sha" not in source,
            "Pi scope is explicit; screen remains default; source is never caller supplied")
    for marker in (
        "repos/roccho-org/ops/pulls/627",
        '.merged == true and .state == "closed" and .base.repo.full_name == "roccho-org/ops" and .base.ref == "proposals" and .head.repo.full_name == "roccho-org/ops" and .head.ref == "codex/pi-worker-manual-redirect-20261021" and (.merge_commit_sha | test("^[0-9a-f]{40}$"))',
        "pi-jev-runtime-$OPS_SHA", '(cd "$art/runtime" && sha256sum -c SHA256SUMS)',
        '"KEYLESS_SELECTED_OWNER_TRANSIENT_RUNTIME"', '.workers_dev == true',
        '.migrations == [{"tag":"pi-jev-proof-v1","new_sqlite_classes":["Session"]}]',
        "if: inputs.scope == 'runtime'", "secrets.JEV_API_KEY",
        'secret put PI_JEV_PROOF_API_KEY', '"PI_PROOF_TRANSIENT": "true"',
        '"PI_ACCESS_OWNER_HASH": "7c51a47a695796b59dd322db878b455cdc725790797a2c388a348a78bd5527b2"',
        '.migration_tag == "pi-jev-proof-v1"', '.name != "PI_CHATGPT_BOOTSTRAP"',
        '"DEPLOYMENT_ONLY_NOT_INFERENCE"', '"PROVENANCE_ONLY"', '"OBSERVABILITY_UNRESOLVED"',
        '"API_OFF"', '"FRESH_OWNER_DASHBOARD_OFF_AND_SEPARATE_LIVE_GO"',
        '(.result | has("observability"))', 'if . == null then true elif type == "object"',
        '[.result[] | select(.id == "pi")] | length == 1',
        'FAILED_WRITE_CURRENT_AND_LATEST_OBSERVATIONS_ONLY',
        'latest_pi_migration_tag', 'current_migration_tag',
        'KNOWN_MIGRATION_VERSIONS_RECOVERY', '"$api/scripts/pi/script-settings"',
        '--slurpfile script_settings "$RUNNER_TEMP/pi-runtime-script-settings.json"',
        'observability:{enabled:$script_settings[0].result.observability.enabled}', 'require_existing_subdomain before',
        'require_existing_subdomain after', '--arg namespace "$namespace"',
        'failed_write_readback upload', 'failed_write_readback version-deploy',
    ):
        require(marker in source, f"Pi runtime admission lost: {marker}")
    runtime_source = source.split("      - name: Recover finite owner runtime with its existing migration and Jev binding\n", 1)[1]
    require(runtime_source.index('"$RUNNER_TEMP/pi-runtime-latest.json" >/dev/null') <\
            runtime_source.index('WRANGLER_OUTPUT_FILE_PATH="$upload_output"'),\
            "Latest script tag is checked separately before writing")
    require(runtime_source.index('echo PI_RUNTIME_PHASE=final-current') < runtime_source.index('"PROVENANCE_ONLY"'),
            "Unresolved observability receipt still requires every final provenance guard")
    require(source.index('secret put PI_JEV_PROOF_API_KEY') <
            source.index('deployments status --name pi --json > "$RUNNER_TEMP/pi-runtime-deployment.json"'),
            "Current version must be read after secret put")
    require(set(INPUT_REFERENCE.findall(source)) == {
        ("secrets", "PI_CLOUDFLARE_API_TOKEN"), ("secrets", "JEV_API_KEY"),
        ("vars", "CLOUDFLARE_ACCOUNT_ID")},
        "Runtime may reuse only the existing dedicated token/account/Jev slot")
    require("secrets.PI_CHATGPT" not in source and "secrets.OPENAI" not in source,
            "No persistent ChatGPT credential admission")
    require(source.count('.base_commit.sha == $sha and (.status == "identical" or .status == "ahead")') == 2,
            "Both runtime and screen require canonical ancestry")
    diagnostic = source.split("      - name: Read-only runtime API capability diagnostics\n", 1)[1].split("      - name: Recover finite owner runtime with its existing migration and Jev binding\n", 1)[0]
    require("if: inputs.scope == 'runtime-diagnostic'" in diagnostic
            and 'for endpoint in scripts/pi/settings scripts/pi/script-settings scripts/pi/deployments scripts scripts/pi/subdomain "scripts/pi/versions?deployable=true"; do' in diagnostic
            and "--request GET" in diagnostic and "--max-time 20" in diagnostic
            and "READ_ONLY_OBSERVATION_NOT_DEPLOYMENT" in diagnostic,
            "Runtime diagnostics require explicit bounded state observations")
    require(set(INPUT_REFERENCE.findall(diagnostic)) == {
        ("secrets", "PI_CLOUDFLARE_API_TOKEN"), ("vars", "CLOUDFLARE_ACCOUNT_ID")},
        "Diagnostic admits only existing limited token/account, never Jev")
    for forbidden in ("--request POST", "--request PUT", "--request DELETE", "--location",
                      "--retry", "wrangler", "secrets.JEV", "error.get(\"message\")"):
        require(forbidden not in diagnostic, f"Diagnostic is read-only/private: {forbidden}")
    require("scripts/pi/versions/$current" in diagnostic and "schema_valid" in diagnostic\
            and "namespace_id_sha256" in diagnostic and "code_etag_sha256" in diagnostic,\
            "Diagnostic version depends on validated current UUID; private metadata is fingerprinted")
    require('1 <= len(rows) <= 10' in diagnostic and 'len(latest) == 1' in diagnostic
            and 'datetime.datetime.fromisoformat' in diagnostic and 'LATEST_RETURNED_CANDIDATE' in diagnostic
            and 'NOT_UPLOAD_IDENTITY_OR_PROVENANCE' in diagnostic,
            "Bounded latest-returned candidate is distinct from current/upload identity/provenance")
    require(runtime_source.index('UPLOADED_IDENTITY_NOT_DEPLOYMENT') < runtime_source.index('echo PI_RUNTIME_PHASE=uploaded-code')
            and runtime_source.count('--retry 3 --retry-all-errors --retry-delay 1 --max-time 20 --retry-max-time 15') == 1
            and '--request GET --retry 3' in runtime_source
            and '--output "$RUNNER_TEMP/pi-runtime-code.json" "$api/scripts/pi/versions/$deployed"' in runtime_source,
            "Validated upload identity precedes bounded same-UUID read-only visibility probes")
    require("PI_RUNTIME_PHASE=uploaded-receipt" in source and "PI_RUNTIME_PHASE=receipt" in source\
            and "BASH_COMMAND" not in source and "trap " not in source,\
            "Runtime uses fixed phase-entry labels, never command/error traps")
    require(source.count("if: inputs.scope == 'screen'") == 3
            and "if: inputs.scope != 'runtime'" not in source
            and "if: inputs.scope != 'runtime-diagnostic'" in source,
            "Diagnostic must not enter screen/runtime source or effect branches")
    source = source.replace("        if: inputs.scope != 'runtime-diagnostic'\n", "")
    source = source.replace(dispatch, "  workflow_dispatch:\n")
    before, rest = source.split('          if [[ "${{ inputs.scope }}" == runtime ]]; then\n', 1)
    source = before + rest.split("          fi\n", 1)[1]
    before, rest = source.split("      - name: Obtain separately admitted owner runtime from successful canonical CI\n", 1)
    source = before + "      - name: Native Wrangler dry-run before mapping Cloudflare credentials\n" + rest.split("      - name: Native Wrangler dry-run before mapping Cloudflare credentials\n", 1)[1]
    source = source.split("\n      - name: Read-only runtime API capability diagnostics\n", 1)[0] + "\n"
    return source.replace("        if: inputs.scope == 'screen'\n", "")


def check_pi_worker_preview(source: str, canonical_consumer: str) -> None:
    """One manual projection of the accepted merge; existing secret stays in envs."""
    source = pi_screen_projection(check_opencode_runtime(source))
    require("on:\n  workflow_dispatch:\n\npermissions:\n" in source
            and "inputs.ops_sha" not in source,
            "Pi preview must resolve the accepted source without a copied SHA input")
    require("\n  push:" not in source and "\n  pull_request:" not in source,
            "Pi preview must not deploy on a push or PR")
    for guard in ("github.repository == 'roccho-org/envs'", "github.ref == 'refs/heads/proposals'",
                  "github.event_name == 'workflow_dispatch'", "github.actor == 'roccho-dev'",
                  "github.actor_id == '40359643'", "github.triggering_actor == 'roccho-dev'",
                  "github.run_attempt == 1"):
        require(guard in source, f"Pi preview owner admission lost: {guard}")
    require("permissions:\n  actions: read\n  contents: read\n" in source
            and "    environment: dev-projection\n" in source,
            "Pi preview must preserve read-only repository and the existing Environment")
    require(set(INPUT_REFERENCE.findall(source)) == {
                ("secrets", "PI_CLOUDFLARE_API_TOKEN"), ("vars", "CLOUDFLARE_ACCOUNT_ID")},
            "Pi preview may use only its dedicated token and existing account input")
    require(source.count("secrets.PI_CLOUDFLARE_API_TOKEN") == 1
            and source.count("vars.CLOUDFLARE_ACCOUNT_ID") == 1
            and '          CLOUDFLARE_API_TOKEN: ${{ secrets.PI_CLOUDFLARE_API_TOKEN }}\n' in source,
            "Pi preview must map its dedicated token to native auth in one effect step only")
    require(consumer_run(source, "deploy-pi-worker-preview.yml") == canonical_consumer,
            "Pi preview must reuse the already-checked native toolchain")
    require(source.index("--no-bundle --dry-run") < source.index("secrets.PI_CLOUDFLARE_API_TOKEN"),
            "Pi preview must verify and dry-run before provider credentials")
    require("npm install" not in source and "pnpm install" not in source,
            "Pi projection must consume the checked artifact rather than rebuild app source")
    for marker in (
        '.merged == true and .state == "closed" and .base.repo.full_name == "roccho-org/ops" and .base.ref == "proposals" and .head.repo.full_name == "roccho-org/ops" and .head.ref == "poc/pi-worker-oauth-20261017" and (.merge_commit_sha | test("^[0-9a-f]{40}$"))',
        'OPS_SHA="$(jq -r .merge_commit_sha "$RUNNER_TEMP/pi-pr.json")"',
        'repos/roccho-org/ops/compare/$OPS_SHA...proposals',
        '.base_commit.sha == $sha and (.status == "identical" or .status == "ahead")',
        'echo "OPS_SHA=$OPS_SHA" >> "$GITHUB_ENV"',
        '.head_sha == $sha and .path == ".github/workflows/pi-worker-proof.yml" and .head_branch == "proposals" and .event == "push" and .conclusion == "success" and .repository.full_name == "roccho-org/ops" and .head_repository.full_name == "roccho-org/ops"',
        '--config "$PI_SCREEN_DIR/wrangler.json" --name pi --no-bundle --dry-run',
        '--config "$PI_SCREEN_DIR/wrangler.json" --name pi --var "PI_OAUTH_HOST_ID:$host_id" --no-bundle',
        'os.environ["CLOUDFLARE_ACCOUNT_ID"]+":pi"',
    ):
        require(marker in source, f"Pi accepted-source/target admission lost: {marker}")
    before = '"$ENVS_EFFECT_BIN/wrangler" deployments status --name pi --json > "$RUNNER_TEMP/pi-deployment-before.json" 2> "$RUNNER_TEMP/pi-status-before.stderr" || operation_exit=$?'
    upload = 'WRANGLER_OUTPUT_FILE_PATH="$upload_output" "$ENVS_EFFECT_BIN/wrangler" versions upload --config "$PI_SCREEN_DIR/wrangler.json" --name pi --var "PI_OAUTH_HOST_ID:$host_id" --no-bundle > "$RUNNER_TEMP/pi-upload.stdout" 2> "$RUNNER_TEMP/pi-upload.stderr" || operation_exit=$?'
    deploy = '"$ENVS_EFFECT_BIN/wrangler" versions deploy "$version_id@100%" --yes --config "$PI_SCREEN_DIR/wrangler.json" --name pi > "$RUNNER_TEMP/pi-deploy.stdout" 2> "$RUNNER_TEMP/pi-deploy.stderr" || operation_exit=$?'
    after = '"$ENVS_EFFECT_BIN/wrangler" deployments status --name pi --json > "$RUNNER_TEMP/pi-deployment-after.json" 2> "$RUNNER_TEMP/pi-status-after.stderr" || readback_exit=$?'
    for marker in (before, upload, deploy, after, '        run: |\n          set -euo pipefail\n          umask 077\n',
                   '          operation_exit=0\n', '          readback_exit=0\n',
                   '          if [[ "$readback_exit" == 0 ]]; then\n',
                   '          if [[ "$operation_exit" != 0 ]]; then\n            exit "$operation_exit"\n          fi\n          exit "$readback_exit"\n',
                   'upload_output="$(mktemp "$RUNNER_TEMP/pi-version-upload.XXXXXX.jsonl")" || operation_exit=$?',
                   'version_id="$(jq -ser ',
                   '[.[] | select(.type == "version-upload")] | select(length == 1) | .[0] | select(.version == 1 and .worker_name == "pi" and .worker_name_overridden == false) | .version_id | select(type == "string" and test("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))',
                   '"$upload_output" 2> "$RUNNER_TEMP/pi-upload-output.stderr")" || operation_exit=$?',
                   '2> "$RUNNER_TEMP/pi-host-id.stderr")" || operation_exit=$?',
                   "jq -ce '{id, versions: [.versions[] | {version_id, percentage}]}' \"$RUNNER_TEMP/pi-deployment-before.json\" 2> \"$RUNNER_TEMP/pi-status-before-jq.stderr\" || operation_exit=$?",
                   "jq -ce '{id, versions: [.versions[] | {version_id, percentage}]}' \"$RUNNER_TEMP/pi-deployment-after.json\" 2> \"$RUNNER_TEMP/pi-status-after-jq.stderr\" || readback_exit=$?",
                   'if [[ "$operation_exit" == 0 && "$readback_exit" == 0 ]]; then',
                   "jq -e --arg version_id \"$version_id\" '(.versions | length) == 1 and .versions[0].version_id == $version_id and .versions[0].percentage == 100' \"$RUNNER_TEMP/pi-deployment-after.json\" > \"$RUNNER_TEMP/pi-status-after-match.stdout\" 2> \"$RUNNER_TEMP/pi-status-after-match.stderr\" || readback_exit=$?",
                   'report_api_error() {',
                   r'raw = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", raw)',
                   r'paths = sorted(set(re.findall(r"A request to the Cloudflare API \((/accounts/[0-9a-f]{32}/workers/[A-Za-z0-9_/-]+|/memberships)\) failed\.", raw)))',
                   r'codes = sorted(set(int(code) for code in re.findall(r"\[code: ([0-9]{1,10})\]", raw)))',
                   'print(json.dumps({"phase": sys.argv[1], "api_paths": paths, "codes": codes}, separators=(",", ":")))',
                   '\' "$@" 2> "$RUNNER_TEMP/pi-api-diagnostic.stderr" || echo "pi diagnostic exit=$?"',
                   'report_api_error status-before "$RUNNER_TEMP/pi-deployment-before.json" "$RUNNER_TEMP/pi-status-before.stderr"',
                   'report_api_error upload "$RUNNER_TEMP/pi-upload.stdout" "$RUNNER_TEMP/pi-upload.stderr"',
                   'report_api_error deploy "$RUNNER_TEMP/pi-deploy.stdout" "$RUNNER_TEMP/pi-deploy.stderr"',
                   'report_api_error status-after "$RUNNER_TEMP/pi-deployment-after.json" "$RUNNER_TEMP/pi-status-after.stderr"'):
        require(marker in source, f"Pi native status/failure/privacy boundary lost: {marker}")
    require(source.index(before) < source.index(upload) < source.index(deploy) < source.index(after)
            and source.count('deployments status --name pi --json') == 2
            and source.count('if [[ "$operation_exit" == 0 ]]; then') == 6
            and '"$ENVS_EFFECT_BIN/wrangler" deploy ' not in source,
            "Pi must gate native version writes on successful prerequisites and always read status afterward")
    for marker in ("repos/roccho-org/ops/pulls/563", "flake-check", "jev-review-fresh-consumer",
                   "PI_OAUTH_HOST_ID", "pi-worker-screen-$OPS_SHA",
                   '".github/workflows/pi-worker-proof.yml"', '"SCREEN_ONLY_NO_TOKEN_EXCHANGE_OR_STORAGE"',
                   '.preview_urls == false', 'has("durable_objects")', 'has("assets")',
                   'has("services")', 'has("vars")', 'has("routes")'):
        require(marker in source, f"Pi preview source/target boundary lost: {marker}")


def check_calendar_pages_workflow(source: str, canonical_consumer: str) -> None:
    """Strictly admit only the one controller + issue scoped Pages effect."""
    require("on:\n  issue_comment:\n    types: [created]\n" in source,
            "calendar deploy must require an issue comment")
    require("\n  push:" not in source and "\n  pull_request:" not in source
            and "workflow_dispatch:" not in source, "calendar deploy must be comment-only")
    require("permissions:\n  actions: read\n  contents: read\n" in source,
            "calendar deploy may only read repo/actions")
    require("    environment: dev-projection\n" in source,
            "calendar deploy may only use the existing Cloudflare Environment")
    for guard in (
        "github.event.repository.owner.type == 'Organization'",
        "github.repository == 'roccho-org/envs'",
        "github.event.issue.number == 69",
        "github.event.issue.pull_request == null",
        "github.event.comment.user.id == 40359643",
        "github.actor == 'roccho-dev'",
        "github.actor_id == '40359643'",
        "github.triggering_actor == 'roccho-dev'",
        "github.ref_name == 'proposals'",
        "github.run_attempt == 1",
        "startsWith(github.event.comment.body, '/deploy-calendar ')",
    ):
        require(guard in source, f"calendar controller guard lost: {guard}")
    require(source.count("github.event.comment.body") == 1,
            "calendar comment cannot enter a shell or environment expression")
    require(consumer_run(source, "deploy-calendar-pages.yml") == canonical_consumer,
            "calendar must consume the exact already-checked envs toolchain")
    require(source.count("actions/checkout@") == 2
            and source.count("persist-credentials: false") == 2,
            "calendar checkouts must be pinned and credential-free")
    require("          repository: roccho-dev/apps\n" in source
            and "          ref: ${{ steps.select.outputs.app_sha }}\n" in source,
            "calendar must fetch the accepted exact apps SHA")
    require("ref: ${{ github.sha }}\n" in source,
            "calendar provider code must be the canonical envs SHA")
    require(source.count("adapters/calendar_pages.py select'") == 1
            and source.count("adapters/calendar_pages.py verify'") == 1
            and source.count("adapters/calendar_pages.py deploy'") == 1,
            "calendar can use only the three bounded adapter commands")
    stage = [source.find("adapters/calendar_pages.py select'"),
             source.find("adapters/calendar_pages.py verify'"),
             source.find("secrets.CLOUDFLARE_API_TOKEN"),
             source.find("adapters/calendar_pages.py deploy'")]
    require(stage[0] >= 0 and stage == sorted(stage),
            "calendar proof must precede any Cloudflare secret or effect")
    require(set(INPUT_REFERENCE.findall(source)) == {
                ("secrets", "CLOUDFLARE_API_TOKEN"), ("vars", "CLOUDFLARE_ACCOUNT_ID")},
            "calendar must use only the existing dev-projection Cloudflare pair")
    require(source.count("secrets.CLOUDFLARE_API_TOKEN") == 1
            and source.count("vars.CLOUDFLARE_ACCOUNT_ID") == 1,
            "calendar provider inputs may be exposed only in the final step")
    require("SOPS_AGE_KEY" not in source and "AWS_" not in source
            and "CLOUDFLARE_ZONE_ID" not in source and "secrets: inherit" not in source,
            "calendar may not borrow unrelated credential classes")
    adapter = (ROOT / "adapters/calendar_pages.py").read_text(encoding="utf-8")
    require('CONTROL_ISSUE = 69' in adapter
            and 'PROJECT = "roccho-family-calendar-2026"' in adapter
            and 'APPS_REPO = "roccho-dev/apps"' in adapter,
            "calendar adapter may target only the fixed issue, Pages project, and source repo")


def check_toolchain(root: Path, adapter) -> None:
    flake = (root / "flake.nix").read_text(encoding="utf-8")
    pinned = FLAKE_NIXPKGS.findall(flake)
    require(len(pinned) == 1 and "inputs." not in FLAKE_NIXPKGS.sub("", flake), "flake must have exactly one pinned nixpkgs input")
    require(adapter.locked_nixpkgs(root)["rev"] == pinned[0], "flake.lock differs from flake.nix")
    for tool in adapter.TOOLCHAIN_TOOLS:
        require(re.search(rf'(?m)^        {tool} = "\$\{{(pkgs\.[a-z0-9]+|cloudflared|opentofu|terraform-backend-git)\}}'
                          r'/bin/[a-z0-9-]+";$', flake) is not None, f"flake does not provide {tool}")
    for pin in PROBE_PINS:
        require(pin in flake, f"flake must pin the probe tool: {pin}")
    for pin in BACKEND_PINS:
        require(flake.count(pin) == 1, f"flake must pin and build-check the upstream state backend exactly once: {pin}")
    require(flake.count("packages = with pkgs; [") == 1 and EFFECT_PACKAGES in flake,
            "effect toolchain packages differ; check-only age must stay outside them")
    # age stays outside the effect toolchain: the check-only output, and the fleet's NixOS join, whose tools are its own.
    require(flake.count("pkgs.age") == 2 and "        check-age = pkgs.age;\n" in flake
            and "        paths = [ pkgs.python3 pkgs.age pkgs.sops pkgs.openssh cloudflared ];\n" in flake,
            "check-age must be a separate check-only output")
    require('exec ${join-tools}/bin/python3 -I ${self}/adapters/join.py "$@"' in flake
            and "        export PATH=${join-tools}/bin:$PATH\n" in flake and "        inherit join join-tools;\n" in flake,
            "flake must provide the fleet's NixOS join with its own tools")
    require("export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" in flake,
            "the entry must carry its own CA bundle for provider retrieval")
    require('exec ${tools.python3} -I ${self}/adapters/jev_api.py "$@"' in flake, "flake entry must run only the adapter")
    require('exec ${tools.python3} -I ${self}/adapters/mail_routing_read.py' in flake,
            "Mail read must use the exact pinned interpreter/source")
    require('exec ${tools.python3} -I ${self}/adapters/mail_routing_root.py' in flake,
            "Mail root must use the same source-bound pinned Python")
    require('paths = [ entry contract-projection mail-routing-read mail-routing-root ] ++ packages;' in flake,
            "Mail read and inactive root must be in the same provided closure")
    require("closureInfo { rootPaths = [ effect-toolchain ]; }" in flake and "echo ${effect-toolchain}/bin/envs-effect > ENTRY" in flake,
            "flake artifact must carry the whole entry closure and its ENTRY")
    require('rev = self.rev or (throw "' in flake and "echo ${rev} > SOURCE" in flake and "ENTRY SOURCE $(cat" in flake
            and "source = rev;" in flake, "flake artifact must record the exact committed source it was built from")
    source = (root / "adapters/jev_api.py").read_text(encoding="utf-8")
    for token in ("npx", "--yes", "SOPS_BIN", "NPX_BIN", "WRANGLER_PACKAGE"):
        require(token not in source, f"adapter selects an ambient or runtime tool: {token}")
    check_root_source_gates(source)


# S2: every rent-root entry that could read the root's secrets, spawn a child or act on a backend is gated in source.
# Each gate is one literal, and the entry's first statement after naming its stage is that gate. The readiness grant
# opens only the read-only inspect entry; apply, backend migration and the backend-only plan stay literal False.
ROOT_SOURCE_GATES = {
    "ROOT_INSPECT_SOURCE_ACTIVE": "def rent_root_inspect(",
    "ROOT_APPLY_SOURCE_ACTIVE": "def rent_root(",
    "ROOT_MIGRATE_SOURCE_ACTIVE": "def rent_root_migrate(",
    "ROOT_PLAN_SOURCE_ACTIVE": "def rent_root_plan(",
}
ROOT_OPEN_GATES = frozenset({"ROOT_INSPECT_SOURCE_ACTIVE"})


def check_root_source_gates(source: str) -> None:
    for gate, entry in ROOT_SOURCE_GATES.items():
        literal, meaning = ("True", "readiness-open") if gate in ROOT_OPEN_GATES else ("False", "source-hard-inactive")
        require(source.count(f"\n{gate} = {literal}\n") == 1 and source.count(f"{gate} =") == 1,
                f"{gate} must be one literal {meaning} gate")
        require(source.count(entry) == 1, f"rent-root entry missing: {entry}")
        body = source[source.find(entry):]
        body = body[:body.find("\ndef ", 1)]
        require(source.count(f"require({gate},") == 1 and body.count(f"require({gate},") == 1,
                f"{gate} must guard only its own entry")
        statements = [line.strip() for line in body.splitlines()[1:]
                      if line.strip() and not line.strip().startswith("#") and line.startswith("    ")
                      and not line.startswith("     ")]
        first = [line for line in statements if not line.startswith(("progress = ", 'progress["stage"] = '))]
        require(first and first[0].startswith(f"require({gate},"),
                f"{gate} must be the first check of its entry, before any input, tool or child")
    # Upstream v0.1.12 HTTPS basic auth requires GIT_USERNAME beside the token; the child gets exactly this literal.
    require(source.count('\nROOT_STATE_GIT_USERNAME = "x-access-token"\n') == 1
            and source.count('"GIT_USERNAME": ROOT_STATE_GIT_USERNAME') == 1 and source.count('"GIT_USERNAME"') == 1,
            "the state backend child must receive the fixed non-secret GIT_USERNAME exactly once")
    require(all(name not in source for name in ("GIT_PASSWORD", "GITHUB_TOKEN_FILE", "SSH_PRIVATE_KEY", "SSH_AUTH_SOCK")),
            "the state backend child takes only the workflow token, never another Git credential route")
    require(source.count("ROOT_LEGACY_S3_CONFIG") == 2 and 'backend "s3"' in source
            and source.count('  backend "s3" {\n') == 1,
            "the former S3 backend may exist only as the one source-declared legacy read root")


def check_placement(root: Path) -> None:
    check = (root / ".github/workflows/check.yml").read_text(encoding="utf-8")
    for marker in PLACEMENT_MARKERS:
        require(marker in check, f"placement-gate must bind the actual outputs: {marker.strip()}")
    # The four jobs sit before toolchain, outside the toolchain/effect-shape/clean-start slices checked above.
    require(-1 < check.find("\n  placement-artifact:\n") < check.find("\n  placement-rent:\n") < check.find("\n  toolchain:\n"),
            "placement-gate jobs must precede toolchain")
    gate = check[check.find("\n  placement-artifact:\n"):check.find("\n  toolchain:\n")]
    require("secrets." not in gate and "curl -fsSL -H" not in gate and "-u \"" not in gate,
            "placement-gate must pass no credential in argv")
    flake = (root / "flake.nix").read_text(encoding="utf-8")
    for marker in PLACEMENT_FLAKE:
        require(marker in flake, f"flake must provide the pinned Windows placement distribution: {marker}")
    receiver = (root / RENT_RECEIVER).read_text(encoding="utf-8")
    # One bash -c argument through Windows argv: no quote or backslash, and the slot rule rent-start checks.
    require('"' not in receiver and "\\" not in receiver, "the rent receiver must be argv-safe")
    for marker in ("head -c 4097 >$temp", "[ $size -ge 1 ] && [ $size -le 4096 ]", "chown 0:0 $temp", "chmod 600 $temp",
                   "mv -f -- $temp $slot", "[ ! -L $slot ] || fail",
                   "[ ! -e $slot ] || [ $(stat -c %u:%g:%a $slot) = 0:0:600 ] || fail", "if [ -e $slot ] && cmp -s $temp $slot; then",
                   "safe() { [ -d $1 ] && [ ! -L $1 ] && [ $(stat -c %u $1) = 0 ] && [ $(( 0$(stat -c %a $1) & 022 )) = 0 ]; }",
                   "safe $state || fail", "safe $dir || fail"):
        require(marker in receiver, f"the rent receiver must enforce the slot rule: {marker}")
    entry = (root / PLACEMENT_ENTRY).read_text(encoding="utf-8")
    for marker in ("'-NoProfile -NonInteractive -File \"' + $win + '\" -Mode RentAccess'", "@{ SOPS_AGE_KEY_FILE = $Identity }",
                   "$writer.StandardInput.BaseStream.Write($payload, 0, $payload.Length)",
                   "if ([Console]::InputEncoding.GetPreamble().Length) { Refuse 'the console input encoding would prefix the value' }",
                   "$buffer, $count = [byte[]]::new($Limit + 3), 0",
                   "if ($count -gt $Limit + 2) { try { $child.Kill() } catch { }; Refuse 'the decrypted value exceeds its bound' }",
                   "Decrypt 'RENT_ACCESS_CLIENT_ID' 1024", "Decrypt 'RENT_ACCESS_CLIENT_SECRET' 1024", "Decrypt 'RENT_TUNNEL_TOKEN' 4096",
                   "if ($script.Contains('\"') -or $script.Contains('\\')) { Refuse 'the rent receiver is not argv-safe' }"):
        require(marker in entry, f"the placement entrance differs: {marker}")
    # Child streams are bounded (decryption) or discarded (writer, stderr): nothing reads an unbounded stream to memory.
    for token in ("Write-Host", "Write-Output", "Out-File", "Set-Content", "Add-Content", "Start-Transcript", "$env:TUNNEL",
                  "ReadToEnd", "MemoryStream"):
        require(token not in entry, f"the placement entrance must not emit or store a value: {token}")


def check_readme(root: Path, environments: dict[str, dict[str, Any]]) -> None:
    text = (root / "README.md").read_text(encoding="utf-8")
    for row in environments.values():
        for _, input_name in sorted(declared_inputs(row)):
            marker = f"{row['github_environment']}/{input_name}"
            require(marker in text, f"README missing {marker}")
    for marker in (
        "canonical branch: `proposals`",
        "retained compatibility branch: `main`",
        "contracts/",
        "adapters/jev_api.py",
        "handoffs/dev-jev-api.json",
        "ciphertexts/dev-rent-tunnel.sops.yaml",
        "checks/test_rent_tunnel.py",
        RENT_CONFIG,
        "applied only by `rent-root` under a separate effect grant",
        "dev-authoring/OCI_DEV_AGE_RECIPIENT",
        "dev-authoring/OPENCODE_API_KEY",
        "dev-authoring/TYPELLM_API_KEY",
        "ciphertexts/dev-typellm-api.versapro-own-oci.sops.yaml",
        "`author --target typellm-api.versapro-own-oci`",
        "ciphertexts/dev-jev-api.versapro-own-oci.sops.yaml",
        "`author --target jev-api.versapro-own-oci`",
        "dev-authoring/COMMAND_CODE_API_KEY",
        "ciphertexts/dev-command-code-api.versapro-own-oci.sops.yaml",
        "`author --target command-code-api.versapro-own-oci`",
        "dev-authoring/OPENDESIGN_API_KEY",
        "ciphertexts/dev-opendesign.versa-pi-w.sops.yaml",
        "`author --target opendesign.versa-pi-w`",
        "ciphertexts/dev-commandcode.versa-pi-w.sops.yaml",
        "`author --target commandcode.versa-pi-w`",
        "ciphertexts/dev-record-copy.versa-pi-w.sops.yaml",
        "ciphertexts/dev-openkodo.versa-pi-w.sops.yaml",
        "`author --target openkodo.versa-pi-w`",
        "ciphertexts/dev-opendesign.rent-sandbox.sops.yaml",
        "`author --target opendesign.rent-sandbox`",
        "ciphertexts/dev-commandcode.rent-sandbox.sops.yaml",
        "`author --target commandcode.rent-sandbox`",
        "dev-authoring/VERSAPRO_OWN_OCI_AGE_RECIPIENT",
        "dev-authoring/RENT_HOST_AGENTS_AGE_RECIPIENT",
        "ciphertexts/dev-opencode-go.rent.sops.yaml",
        "`author --target opencode-go.rent`",
        "dev-authoring/RENT_OCI_AGENTS_AGE_RECIPIENT",
        "ciphertexts/dev-opencode-go.rent-oci.sops.yaml",
        "`author --target opencode-go.rent-oci`",
        "dev-authoring/RENT_SANDBOX_AGENTS_AGE_RECIPIENT",
        "ciphertexts/dev-opencode-go.rent-sandbox.sops.yaml",
        "`author --target opencode-go.rent-sandbox`",
        "dev-authoring/VERSA_PI_W_AGE_RECIPIENT",
        "ciphertexts/dev-opencode-go.versa-pi-w.sops.yaml",
        "`author --target opencode-go.versa-pi-w`",
        "dev-authoring/VERSA_PI_R_AGE_RECIPIENT",
        "ciphertexts/dev-opencode-go.versa-pi-r.sops.yaml",
        "`author --target opencode-go.versa-pi-r`",
        "ciphertexts/dev-jev-api.oci-dev.sops.yaml",
        "`author --target jev-api.oci-dev`",
        RENT_RECEIVER,
        PLACEMENT_ENTRY,
        "placement-gate",
        "ciphertexts/dev-rent-client.sops.yaml",
        "-Mode RentAccess` glue",
    ):
        require(marker in text, f"README missing {marker}")
    require("delete `main`" not in text.lower(), "README proposes deleting main")
    for retired in RETIRED_ENVIRONMENTS:
        require(f"`{retired}/" not in text, f"README declares an input on the retired Environment {retired}")


def check_main_compatibility_refresh(root: Path) -> None:
    fetch = subprocess.run(
        ["git", "fetch", "--no-tags", "origin", "proposals"],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
    )
    require(fetch.returncode == 0, "cannot fetch canonical proposals")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, text=True
    )
    canonical = subprocess.run(
        ["git", "rev-parse", "FETCH_HEAD"], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, text=True
    )
    require(head.returncode == 0 and canonical.returncode == 0, "cannot resolve branch revisions")
    require(head.stdout.strip() == canonical.stdout.strip(), "main compatibility refresh does not equal canonical proposals")


def check_ingress_declaration(root: Path) -> None:
    """Each root keeps its entrance names in one place in source, and nothing binds them from outside.

    R1(a) of the ingress design: a name with two places (the root's source and an input bound at apply) cannot be held to
    the zone by one comparison. rent's name and origin are the rent root's `locals`, and the inputs that used to carry
    them are gone from every caller, contract, adapter and README.
    """
    rent = (root / "providers/dev-rent-cloudflare/main.tf").read_text(encoding="utf-8")
    for name in ("hostname", "origin"):
        require(re.search(rf'(?m)^\s*{name}\s*=\s*"', rent) is not None and f"local.{name}" in rent,
                f"the rent root does not declare its {name} in its locals")
    for retired in ("variable \"hostname\"", "variable \"origin_service\""):
        require(retired not in rent, f"the rent root still takes its entrance from a variable: {retired}")
    sources = [*sorted((root / ".github/workflows").glob("*.yml")), root / "adapters/jev_api.py",
               root / "contracts/environments.jsonl", root / "README.md"]
    for path in sources:
        text = path.read_text(encoding="utf-8")
        left = [name for name in RETIRED_RENT_BINDINGS if name in text]
        require(not left, f"{path.relative_to(root).as_posix()} still binds rent's entrance from outside: {left}")
    # The read's place is held by the steps themselves (the apply job's own, after its handoff; the daily job's, schedule
    # only; no `needs`), not by the words around them: those are prose, and a list of phrases that describe the retired
    # place would also hit sentences about other planes' applies, with a reason that is not the reader's.
    # The read's own rule for a root's names, held here too: one `locals` block is the declaration, and the read refuses
    # a root that splits its names over several blocks. Without this the oracle passes such a tree and only the read
    # refuses it at run time — a tree every check calls PASS that cannot do the read.
    ingress = load_ingress_read(root)
    for relative in (VERSA_CONFIG, RENT_CONFIG):
        source = (root / relative).read_text(encoding="utf-8")
        blocks = ingress.LOCALS.findall(source)
        require(len(blocks) == 1 and blocks[0].strip() != "",
                f"the read refuses {relative}: the root declares no single locals block")


def check_zone_read_token(root: Path) -> None:
    """The read's token is a declaration in source, in a root of its own, and the versa root does not declare it.

    Design plan §3 段 0, (0b) (e1): the permission groups are read from the provider by name — never a hand-copied id,
    whose meaning source cannot show — so this root is planned online by the issuing dispatch and CI only validates it.
    The separation is what keeps the versa root's closed plan able to run.
    """
    source = (root / ZONE_READ_CONFIG).read_text(encoding="utf-8")
    versa = (root / VERSA_CONFIG).read_text(encoding="utf-8")
    require('resource "cloudflare_api_token" "zone_read"' in source, "the token root does not declare the read's token")
    require('data "cloudflare_api_token_permission_groups_list" "all"' in source,
            "the token root does not resolve its permission groups by name")
    for name in ("DNS Read", "Access: Apps and Policies Read", "Cloudflare Tunnel Read"):
        require(f'group.name == "{name}"' in source, f"the token root does not declare the permission {name}")
    # A permission group is named, never written as an id: an id in source would be a value whose meaning source cannot
    # show, and a wrong-but-existing one would grant more than the declaration says.
    require(re.search(r"\b[0-9a-f]{32}\b", source) is None, "the token root writes a permission group id")
    # The scopes are the two endpoints the read takes, and each is chosen with its group: the zone's records, and the
    # account's Access applications. A policy that is scoped to the wrong one cannot read one of the two.
    for scope in ('"${local.zone_scope}.${var.zone_id}" = "*"', '"${local.account_scope}.${var.account_id}" = "*"'):
        require(scope in source, f"the token root's policies do not name the scope {scope}")
    require('GET /accounts/{account}/access/apps' in source and 'GET /zones/{zone}/dns_records' in source,
            "the token root does not name the two GETs its scopes are for")
    # A name alone can be ambiguous (Access: Apps and Policies Read is in both tables), so each group is chosen by name
    # and scope, and a declaration that resolves none of them stops before anything is issued.
    require(source.count("contains(group.scopes, local.") == 3 and "precondition" in source,
            "the token root resolves a permission group by name alone")
    require('variable "account_id"' in source and 'variable "zone_id"' in source,
            "the token root does not take both coordinates")
    require('output "zone_read" {\n  sensitive = true' in source, "the token root's token output is not sensitive")
    require("cloudflare_api_token" not in versa and "DNS Read" not in versa,
            "the versa root declares the read's token: its closed plan cannot resolve the permission groups")


def check_record_copy(root: Path) -> None:
    """What versa is given opens one bucket's objects and no more, and no apply takes the bucket away."""
    source = (root / RECORD_COPY_CONFIG).read_text(encoding="utf-8")
    block = lambda head: source.split(head + " {\n")[1].split("\n}\n")[0] if source.count(head + " {\n") == 1 else ""
    objects = block('resource "cloudflare_api_token" "objects"')
    require(objects.count("permission_groups") == 1 and "[{ id = local.objects }]" in objects
            and 'resources         = jsonencode({ "${local.bucket_scope}.${var.account_id}_' in objects
            and 'group.name == "Workers R2 Storage Bucket Item Write" && contains(group.scopes, local.bucket_scope)' in source
            and 'bucket_scope  = "com.cloudflare.edge.r2.bucket"\n' in source,
            "the record copy's token must reach its one bucket's objects and nothing else")
    require("    prevent_destroy = true\n" in block('resource "cloudflare_r2_bucket" "record_copy"'),
            "an apply could remove the record's copies")
    require("  sensitive = true\n" in source.split('output "record_copy" {\n')[1]
            and source.count('output "') == 1 and "cloudflare_api_token.bucket.value" not in source.split('output "')[1],
            "the record copy's root must give out the objects token alone, as sensitive")


def check_fleet(root: Path, check: str) -> None:
    """The fleet is one list, read by one module, and adding a terminal changes no other file.

    `contracts/fleet.jsonl` holds one row per terminal and public values only; `adapters/fleet.py` is its one reader and
    derives every name a row publishes. The ingress read takes the fleet's names from that reader, so a row is declared
    the moment it is added. Grants may reference rows but are optional per host: `checks/test_fleet.py` adds a row to a copy
    of this tree and requires this whole inspection to pass with no other change.
    """
    ingress = load_ingress_read(root)
    fleet = ingress.fleet_module()
    try:
        rows = fleet.rows(root)
        fleet.grant_plan(root)
    except ValueError as exc:
        raise RepositoryError(str(exc)) from exc
    # The earlier target rows keep their own file and kind; a fleet row never shares a file with them.
    targets = (root / "contracts/targets.jsonl").read_text(encoding="utf-8")
    require(fleet.KIND not in targets, "a fleet row sits among the target rows")
    try:
        declared_zone = ingress.zone_of(ingress.declared(root)[1])
    except ValueError as exc:
        raise RepositoryError(f"the ingress read refuses the fleet: {exc}") from exc
    # The zone is written once, in the fleet's settings: the suffix the declared names share is held to it.
    require(declared_zone == fleet.ZONE, "the declared names are not in the zone the fleet's settings decide")
    source = (root / "adapters/versa_ingress_read.py").read_text(encoding="utf-8")
    require("fleet.declared(root, zone_of(names, progress), names)" in source,
            "the ingress read does not take the fleet's names from the fleet's reader")
    require("run: python3 checks/test_fleet.py\n" in check, "check does not run the fleet's test")
    # The read bounds its declaration. A full fleet beside the roots' names must fit it, so the bound is refused here,
    # before a merge, and not by the read after one.
    roots = {name for relative in (VERSA_CONFIG, RENT_CONFIG)
             for name in ingress.ingress_names((root / relative).read_text(encoding="utf-8"))}
    require(len(rows) <= fleet.MAX_ROWS and fleet.MAX_ROWS * len(fleet.ENTRANCES) + len(roots) <= ingress.MAX_NAMES,
            "a full fleet and the roots' names do not fit the ingress read's bound")
    # The fleet root: every resource it holds is a for_each over the rows, so a terminal is never written in it. Its
    # label is the reader's label, written once in each language and held together here and by the tofu run of
    # checks/test_fleet.py; it names no zone and no host, and every origin it routes to is this terminal's loopback.
    config = (root / FLEET_CONFIG).read_text(encoding="utf-8")
    code = re.sub(r"(?m)[ \t]*#.*$", "", config)
    for derivation in FLEET_DERIVATIONS:
        require(code.count(derivation) == 1, f"the fleet root does not derive from the rows: {derivation[:60]}")
    blocks = re.findall(r'(?m)^(resource|data) "([a-z_]+)" "([a-z_]+)" \{\n((?:.*\n)*?)\}\n', code)
    require(len(blocks) == 7, "the fleet root holds a block this check does not know")
    for kind, family, name, body in blocks:
        require("for_each" in body.split("\n", 1)[0],
                f"the fleet root holds a {kind} that is not derived from the rows: {family}.{name}")
    # Its one data source is the Tunnel token, known only after apply. Nothing is read at plan time, so the plan with
    # every network route closed (checks/test_fleet.py --tofu) is the whole of what the rows make.
    require([family for kind, family, _, _ in blocks if kind == "data"]
            == ["cloudflare_zero_trust_tunnel_cloudflared_token"], "the fleet root reads the world at plan time")
    require(fleet.label("a.b", "ssh") == "a-b-ssh", "the fleet's label is not the one the root derives")
    require(set(re.findall(r'"([a-z0-9-]+(?:\.[a-z0-9-]+)+)"', code)) <= {"5.21.1"},
            "the fleet root writes a name in source")
    # The decided values have one place, contracts/fleet-settings.jsonl: the reader and the root read it and neither
    # writes one of its values. The root's one origin is the derivation over the settings (loopback by construction), so
    # it covers exactly the words and systems the reader admits; a port, a word, a system, the sealed ref's name and its
    # files' suffix are written in neither.
    try:
        decided = fleet.settings(root)
    except ValueError as exc:
        raise RepositoryError(str(exc)) from exc
    require(fleet.HERE == root.resolve() and fleet.ENTRANCES == tuple(decided["origins"])
            and all(fleet.SYSTEMS == tuple(ports) for ports in decided["origins"].values())
            and (fleet.SEALED_REF, fleet.SEALED_SUFFIX) == (decided["sealed"]["ref"], decided["sealed"]["suffix"])
            and fleet.ZONE == decided["zone"],
            "the fleet's reader does not hold this tree's settings")
    require(code.count("://") == 1, "the fleet root routes an entrance somewhere other than the terminal's own loopback")
    reader = (root / "adapters/fleet.py").read_text(encoding="utf-8")
    ports = {str(port) for values in decided["origins"].values() for port in values.values()}
    words = set(fleet.ENTRANCES) | set(fleet.SYSTEMS)
    for where, text in (("the fleet root", code), ("the fleet's reader", reader)):
        require(not any(re.search(rf"(?<![0-9.]){port}(?![0-9.])", text) for port in ports)
                and not any(re.search(rf'(?<!backend )"{word}"', text) for word in words)
                and decided["sealed"]["suffix"] not in text and decided["zone"] not in text
                and decided["service_token_duration"] not in text,
                f"{where} writes a value that contracts/fleet-settings.jsonl decides")
    # The Windows join holds the lifetime to the reader's own shape, the same text: one that knew another shape would
    # stop every terminal on settings the reader takes, or keep a terminal on settings the reader refuses.
    require((root / "adapters/join.ps1").read_text(encoding="utf-8").count(
        f"$value.service_token_duration -cnotmatch '{fleet.DURATION.pattern}'") == 1,
        "the Windows join does not hold the service token's lifetime to the reader's shape")
    require(check.count(FLEET_VALIDATE) == 1, "check does not validate the fleet root with the pinned tofu")
    # The label is derived once in the root: every other place reads `local.labels`.
    require(code.count("replace(") == 1, "the fleet root derives its label in more than one place")
    # The entry that applies the root: one job, one dispatch by the native caller on the accepted SHA, gated before the
    # plane's Environment. Its effect steps are `fleet-token`, `fleet-root` and the sweep, in that order; each holds the
    # workflow token for its loopback state child, and only the first maps the issuer, once, so the apply and the sweep
    # never run beside a token that can make tokens. No Cloudflare token is an Environment value here. The entries alone
    # write a ref: no step runs git, pushes a branch or hands off a file, because an apply changes nothing in the tree.
    workflow = (root / ".github/workflows" / FLEET_WORKFLOW).read_text(encoding="utf-8")
    plane = next(json.loads(line) for line in (root / "contracts/environments.jsonl").read_text(encoding="utf-8").splitlines()
                 if '"id":"dev.fleet-root"' in line)
    jobs = workflow[workflow.index("\njobs:\n"):]
    step = f"        run: '{EFFECT_ENTRY} fleet-root'\n"
    require(re.findall(r"(?m)^  ([A-Za-z0-9_-]+):$", jobs) == ["project"]
            and jobs.count(RELOCATION_GATE) == 1
            and jobs.find(RELOCATION_GATE) < jobs.find("    runs-on:") < jobs.find(f"    environment: {plane['github_environment']}\n")
            and set(re.findall(r"(?<![).\w])inputs\.([A-Za-z0-9_]+)", workflow)) == {"expected_source_sha"}
            and workflow.count(step) == 1 and workflow.count(EFFECT_ENTRY) == 4
            and jobs.count("GITHUB_TOKEN") == 3 and jobs.count("          GITHUB_TOKEN: ${{ github.token }}\n") == 3
            and workflow.count(FLEET_TOKEN_STEP) == 1 and workflow.count(FLEET_TOKEN_ISSUER) == 1
            and workflow.count("secrets.CLOUDFLARE_TOKEN_ISSUER") == 1 and "CLOUDFLARE_API_TOKEN" not in workflow
            and "DURATION" not in workflow
            and jobs.find("GITHUB_TOKEN") < jobs.find(FLEET_TOKEN_ISSUER) < jobs.find(FLEET_TOKEN_STEP)
            < jobs.find(step) < jobs.find(FLEET_SWEEP_STEP)
            and workflow.count(FLEET_SWEEP_STEP) == 1 and workflow.endswith(FLEET_SWEEP_RECEIPT),
            "the fleet workflow must gate the native caller before its Environment and run fleet-token, fleet-root, "
            "then the sweep, with the issuer in the first alone")
    # The token root: the apply's token is a declaration in source, chosen by name and scope and never by id, and the
    # words the entry holds are the words the root writes into its state. The fleet root declares no token.
    token_root = (root / FLEET_TOKEN_CONFIG).read_text(encoding="utf-8")
    entry_module = load_adapter(root)
    names = lambda items: "[" + ", ".join(f'"{name}"' for name in items) + "]"
    require('resource "cloudflare_api_token" "fleet_apply"' in token_root
            and 'data "cloudflare_api_token_permission_groups_list" "all"' in token_root
            and f"  account_names  = {names(entry_module.FLEET_TOKEN_ACCOUNT)}\n" in token_root
            and f"  zone_names     = {names(entry_module.FLEET_TOKEN_ZONE)}\n" in token_root
            and token_root.count("contains(group.scopes, local.") == 2 and "precondition" in token_root
            and token_root.count('"${name}@${local.account_scope}"') == 1
            and token_root.count('"${name}@${local.zone_scope}"') == 1
            and re.search(r"\b[0-9a-f]{32}\b", token_root) is None
            and 'output "fleet_apply" {\n  sensitive = true\n' in token_root
            and "declared = local.declared" in token_root
            and '  backend "http" {}\n' in token_root and token_root.count("output \"") == 1,
            "the fleet's token root must declare the apply's token by the entry's own names and scopes")
    require(set(entry_module.FLEET_TOKEN_DECLARED) == {
        *(f"{name}@com.cloudflare.api.account" for name in entry_module.FLEET_TOKEN_ACCOUNT),
        *(f"{name}@com.cloudflare.api.account.zone" for name in entry_module.FLEET_TOKEN_ZONE)}
            and 'account_scope = "com.cloudflare.api.account"\n' in token_root
            and 'zone_scope    = "com.cloudflare.api.account.zone"\n' in token_root
            and "cloudflare_api_token" not in code,
            "the entry's declaration differs from the token root's, or the fleet root declares a token")
    entry_text = (root / "adapters/jev_api.py").read_text(encoding="utf-8")
    token_body = entry_text[entry_text.index("\ndef fleet_apply_token("):entry_text.index("\ndef fleet_token_reach(")]
    require('"plan"' not in token_body and '"apply"' not in token_body and "ISSUER" not in token_body
            and entry_text.count("fleet_apply_token(root, tools, ") == 3
            and entry_text.count("os.environ.get(FLEET_TOKEN_ISSUER") == 1,
            "the fleet's apply, its sweep and the versa root must take the token from the state alone, and only "
            "the token's entry reads the issuer")
    # The sweep: the one place in this tree that removes what it did not make. Its set is the ingress read's answer (no
    # second test of what an entrance is beyond the read's own two), its limit is the small number this tree decided, it is called by the
    # fleet's entry alone, and nothing else in the adapters sends a DELETE to the zone's or the account's routes.
    sweep = (root / "adapters/fleet_sweep.py").read_text(encoding="utf-8")
    entry = (root / "adapters/jev_api.py").read_text(encoding="utf-8")
    require("\nLIMIT = 2\n" in sweep and sweep.count('api("DELETE"') == 1 and sweep.count('"published_not_declared"') == 1
            and sweep.count("read.read(") == 2 and "urllib" not in sweep and "environ" not in sweep
            and "run: python3 checks/test_fleet_sweep.py\n" in check,
            "the fleet's sweep must take its set from the ingress read, keep its small limit and be tested")
    require(entry.count('source_module("fleet_sweep")') == 2 and entry.count("module.sweep(") == 1
            and all("fleet-sweep" not in path.read_text(encoding="utf-8")
                    for path in sorted((root / ".github/workflows").iterdir())
                    if path.name not in {FLEET_WORKFLOW, "check.yml"}),
            "the fleet's sweep must be called by the fleet's entry alone")
    require({name for _, name in declared_inputs(plane)} <= set(re.findall(r"(?m)^ {10}([A-Za-z_][A-Za-z0-9_-]*):", jobs)),
            "the fleet apply must map every input its plane declares")
    require("schedule:" not in workflow and "tool/git" not in workflow and "git push" not in workflow
            and "ciphertexts/" not in workflow and "\npermissions:\n  actions: read\n  contents: write\n" in workflow,
            "the fleet workflow must be one dispatch whose entry alone writes a ref")
    # The state read holds no credential and writes nothing: it only fetches the public sealed ref.
    state = (root / "adapters/fleet_state.py").read_text(encoding="utf-8")
    require("run: python3 checks/test_fleet_state.py\n" in check and "fleet_state" not in workflow
            and not re.search(r"environ\[|getenv|TOKEN|\"push\"|\"commit\"|urllib|write_", state)
            and state.count('"not_read"') == 1 and state.count("os.environ") == 1
            and state.count("os.devnull") == 1 and state.count('"credential.helper="') == 1,
            "the fleet's state read must be tested, credential-free, read-only and outside the apply")
    require("run: python3 checks/test_fleet_root.py\n" in check and check.count(FLEET_ROUNDTRIP) == 1,
            "check does not test the fleet root's entry and its real seals")
    # The join: text a terminal fetches and runs, so it is plain ASCII (Windows PowerShell 5.1 reads a file without a
    # mark in the machine's own code page). It reads the fleet from one address, written once, and from no variable of
    # the environment but the user's own data directory; it reads every key of the settings and writes none of their
    # values; its id and its row are the reader's, and the row it prints is one the reader takes.
    join_bytes = (root / FLEET_JOIN).read_bytes()
    require(join_bytes.isascii() and b"\r" not in join_bytes and b"\t" not in join_bytes, "the join is not plain ASCII text")
    join = join_bytes.decode("ascii")
    require(join.count(FLEET_JOIN_BASE) == 1 and join.count("http") == 2 and join.count("'^https://[!-~]{1,300}$'") == 1,
            "the join reads from an address other than the fleet's one")
    require(re.findall(r"\$env:(\w+)", join) == ["LOCALAPPDATA"], "the join reads the environment")
    require(all(join.count(f"'{item}'") == 1 for item in (
        "contracts/fleet-settings.jsonl", "contracts/fleet.jsonl", fleet.SETTINGS_KIND, fleet.ID.pattern,
        fleet.RECIPIENT.pattern, fleet.WORD.pattern, fleet.BRANCH.pattern, fleet.SUFFIX.pattern, fleet.DIGEST.pattern,
        fleet.DIRECTORY.pattern, fleet.DOMAIN.pattern, fleet.LOGIN_NAME.pattern))
            and (fleet.SETTINGS.as_posix(), fleet.FLEET.as_posix()) == ("contracts/fleet-settings.jsonl", "contracts/fleet.jsonl")
            and join.count(fleet.SSH_KEY.pattern) == 1
            and f"$FleetTools = @({', '.join(repr(name) for name in fleet.TOOLS)})\n" in join,
            "the join does not hold the reader's shapes")
    require(all(f"{key}" in join for key in ("binaries", "join", "kind", "origins", "sealed", ".ref", ".suffix", ".dir",
                                             ".url", ".sha256", ".zone")),
            "the join does not read every key of the settings")
    require(not any(re.search(rf"(?<![0-9.]){port}(?![0-9.])", join) for port in ports)
            and decided["sealed"]["suffix"] not in join and decided["join"]["dir"] not in join
            and decided["zone"] not in join
            and not any(tool[key] in join for tools in decided["binaries"].values() for tool in tools.values()
                        for key in ("sha256", "url")),
            "the join writes a value that contracts/fleet-settings.jsonl decides")
    system = re.findall(r"(?m)^\$FleetSystem = '([a-z]+)'$", join)
    require(len(system) == 1 and system[0] in fleet.SYSTEMS and system[0] in decided["binaries"],
            "the join is not of one operating system the settings hold tools for")
    # What a seal holds is named by the entry that seals it; the join holds a seal to exactly those names.
    entry = load_adapter(root)
    require(f"$FleetSealKeys = @({', '.join(repr(name) for name in entry.FLEET_KEYS)})\n" in join
            and f"$FleetTunnelKey = {entry.FLEET_TUNNEL_KEY!r}\n" in join
            and all(join.count(f"'{name}'") == 1 for name in (*entry.FLEET_KEYS, entry.FLEET_TUNNEL_KEY)),
            "the join does not hold a seal to the fields the entry seals")
    # The entering side names a place by the reader's own label, and reads what its last run kept, not the address.
    require("function Get-Label([string]$Identity, [string]$Entrance) { return $Identity.Replace('.', '-') + '-' + $Entrance }\n" in join
            and fleet.label("a.b", "ssh") == "a-b-ssh" and join.count("Get-Label ") == 1
            and join.count("(Get-Label $Place $FleetServerWord) + '.' + $settings.zone") == 1,
            "the join does not name a place by the reader's label")
    entering = re.search(r"(?ms)^function Get-EnterPlan\(.*?^\}$", join)
    require(entering is not None and "Get-Fleet" not in entering.group(0)
            and entering.group(0).count("$Dir $false") == 3 and "$Dir)" not in entering.group(0).replace("$Dir) {\n", "", 1).replace("(Join-Path $Dir", ""),
            "entering reads the fleet's address or fetches a tool")
    shape = re.search(r"(?ms)^function Format-Row\(.*?^\}$", join)
    require(shape is not None, "the join does not print a row")
    keys = re.findall(r'"([a-z_]+)":', shape.group(0))
    require(keys == ["id", "kind", "os", "entrances", "recipient", "ssh_key", fleet.HOST_KEY, fleet.LOGIN]
            and set(keys) == fleet.KEYS | {fleet.HOST_KEY, fleet.LOGIN} and f'"kind":"{fleet.KIND}"' in shape.group(0),
            "the join's row is not the reader's row")
    # The NixOS join holds the same address, the reader itself, the same sealed fields and the same row as the Windows one.
    nixos = (root / "adapters/join.py").read_text(encoding="utf-8")
    require(nixos.count(f"BASE = {FLEET_JOIN_BASE[1:-1]!r}\n".replace("'", '"')) == 1 and nixos.count("https://") == 1
            and nixos.count('FLAKE = "github:roccho-org/envs/proposals#join"\n') == 1,
            "the NixOS join reads from an address other than the fleet's one")
    require("SEAL_KEYS = (" + ", ".join(f'"{name}"' for name in entry.FLEET_KEYS) + ")\n" in nixos
            and 'Path(__file__).with_name("fleet.py")' in nixos and "fleet.settings_of(" in nixos and "fleet.row_of(" in nixos
            and "fleet.label(" in nixos and re.findall(r'(?m)^SYSTEM = "([a-z]+)"$', nixos) == ["nixos"]
            and "nixos" in fleet.SYSTEMS, "the NixOS join does not hold the reader's shapes")
    shape = re.search(r"(?ms)^def format_row\(.*?^\n", nixos)
    require(shape is not None and re.findall(r'"([a-z_]+)":', shape.group(0)) == ["id", "kind", "os", "entrances", "recipient", "ssh_key"]
            and f'"kind":"{fleet.KIND}"' in shape.group(0), "the NixOS join's row is not the reader's row")
    require(not any(value in nixos for value in (decided["zone"], decided["join"]["dir"], decided["sealed"]["suffix"])),
            "the NixOS join writes a value that contracts/fleet-settings.jsonl decides")
    # One name stands for the whole workflow: the last job needs every other job, whatever is added later, and is
    # the only one that runs whatever the others ended with.
    jobs = re.findall(r"(?m)^  ([a-z][a-z0-9-]*):$", check.split("\njobs:\n", 1)[1])
    needed = re.findall(r"(?m)^  gate:\n    needs: \[([a-z0-9, -]+)\]$", check)
    require(check.endswith(CHECK_GATE) and jobs[-1] == "gate" and len(jobs) == len(set(jobs))
            and len(needed) == 1 and needed[0].split(", ") == jobs[:-1] and check.count("always()") == 1,
            "check does not end in one gate that needs every other job")
    require(check.count(FLEET_JOIN_NIXOS_JOB) == 1 and check.count("\n  join-nixos:\n") == 1
            and "test_join.py" not in check.replace(FLEET_JOIN_NIXOS_JOB, ""),
            "check does not run the NixOS join's test in a job of its own with the join's own tools")
    require(check.count(FLEET_JOIN_JOB) == 1 and check.count("\n  join-windows:\n") == 1
            and "test_join.ps1" not in check.replace(FLEET_JOIN_JOB, ""),
            "check does not run the join's test in a job of its own under Windows PowerShell 5.1")
    # The sealed ref's name is the settings': the entry and a joining terminal take it from there, so it is written once.
    sealed = fleet.SEALED_REF.rsplit("/", 1)[1]
    require(fleet.SEALED_REF.startswith("refs/heads/") and "/" not in sealed
            and fleet.SEALED_REF not in (plane["state_backend"]["ref"], "refs/heads/proposals"),
            "the fleet's sealed ref is not a branch of its own")
    mirror = fleet.SETTINGS.with_suffix(".json")
    require((root / mirror).read_bytes() == (root / fleet.SETTINGS).read_bytes(),
            "legacy settings mirror differs from fleet-settings.jsonl")
    for path in relative_files(root):
        if path.startswith((".git/", ".worktrees/")) or path in (fleet.SETTINGS.as_posix(), mirror.as_posix()):
            continue
        require(sealed.encode() not in (root / path).read_bytes(),
                f"{path} writes the sealed ref's name a second time")


def inspect(root: Path = ROOT, *, verify_main_compatibility_refresh: bool = False) -> dict[str, Any]:
    check_shape(root)
    check_text(root)
    check_jsonl(root)
    adapter = load_adapter(root)
    contracts = adapter.validate_contracts(root)
    environments = contracts["environments"]
    if (root / adapter.HANDOFF).is_file():
        adapter.load_receipt(root / adapter.HANDOFF)
    if (root / adapter.ORG_HANDOFF).is_file():
        adapter.validate_org_receipt(json.loads((root / adapter.ORG_HANDOFF).read_text(encoding="utf-8")))
    check_workflows(root, environments, author_target_inputs(adapter, contracts), adapter)
    check_ingress_declaration(root)
    check_fleet(root, (root / ".github/workflows/check.yml").read_text(encoding="utf-8"))
    check_zone_read_token(root)
    check_record_copy(root)
    check_toolchain(root, adapter)
    check_placement(root)
    check_readme(root, environments)
    if verify_main_compatibility_refresh:
        check_main_compatibility_refresh(root)
    readiness = adapter.readiness(root)
    require(readiness["consumer_runtime_readiness"] == "OUT_OF_SCOPE", "envs claims consumer runtime readiness")
    return {
        "kind": "envs.repositoryCheck.v1",
        "status": "PASS",
        "canonical_branch": "proposals",
        "retained_compatibility_branch": "main",
        "main_independent_authority_count": 0,
        "main_direct_change_count": 0,
        "provider_handoff": readiness["provider_handoff_receipt"],
        "consumer_runtime_readiness": "OUT_OF_SCOPE",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--verify-main-compatibility-refresh", action="store_true")
    args = parser.parse_args()
    try:
        result = inspect(args.root.resolve(), verify_main_compatibility_refresh=args.verify_main_compatibility_refresh)
    except (RepositoryError, ValueError, OSError) as exc:
        print(f"REPOSITORY_CHECK=RED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
