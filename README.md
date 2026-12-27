# envs

## GitHub Issue Actions: one Org Secret slot

`jev-api.github-actions` binds the existing encrypted SOPS source to the single
`roccho-org/JEV_API_KEY` Actions Org Secret, selected by the stable IDs of
`roccho-org/ops` and `roccho-org/envs`. No Ops Repository or Environment Secret
copy is produced. The existing Cloudflare/local bindings and authoring inputs
are unchanged.

The provided `envs-effect` entry has an owner-only setup command:

```sh
envs-effect --root <exact-source-checkout> project-org-secret \
  --envs-sha <provided-source-sha> \
  --auth-config /work/repos/.auth/roccho-dev/gh \
  --identity /work/repos/.auth/roccho-dev/age/oci-dev.key
```

Without `--apply`, this performs authentication/Org identity/public-key reads
only: no SOPS decryption, encryption, secret write or handoff. The output is a
plan, never a projection receipt. Actual `--apply` needs an explicit effect
grant. The controller must be the existing `roccho-dev` principal; private
inputs must be owned regular files with mode0600 under mode0700 directories.
The controller credential remains in the owner's native process, never CI.

An applied operation uses SOPS plaintext only in the bounded process and gh
encryption stdin, writes only the Org slot using selected repository IDs, and
requires exact name/visibility/repository readback. Only then is
`handoffs/dev-jev-api.github-actions.json` created. It binds the provided source,
target and controller but explicitly records `provider_use: NOT_RUN`. A plan,
CI PASS or that receipt is not evidence of a real Jev evaluation. Existing Org
slot, handoff or unknown write/readback is reconciled, not replayed or overwritten.
Setup needs an exclusive authorized writer; a metadata GET is not an atomic
lock against another administrator.
Rotation/revoke remains separately authorized: replacement real use must precede
provider revocation; this command does not issue or revoke a Jev key.

Normal evaluation runs on GitHub-hosted Actions and does not call, clone or wait
for envs CI. OCI is used only for development and authorized setup, not as an
application ingress or runtime dependency. Consumer admission, finite budget,
same-Issue append/readback and first/next real evaluation are separate app gates.

`envs` holds public environment contracts, performs bounded provider projection, and returns a non-secret exact-SHA handoff.

- canonical branch: `proposals`
- retained compatibility branch: `main`
- accepted handoff identity: exact commit SHA

`main` remains available, but it has no independent meaning, direct changes, pull-request base, Environment effect, or handoff identity. When `main` is refreshed, its push-time check requires that revision to equal the then-current `proposals` revision. There is no continuous synchronization claim; `main` may be stale between explicit compatibility refreshes.

## Ownership

```text
contracts  = public meaning, IDs, relationships, required input names/types/lifecycles, and forbidden dependencies; never values
ciphertexts = versioned dev ciphertext only
adapters   = bounded envs-owned authoring/projection/readback
handoffs   = non-secret provider-effect receipts
checks     = executable repository and adapter specifications
```

`envs` does not own application runtime acceptance, independent consumer execution, generic deployment, UI meaning, live target observation, secret issuance, or target runtime state.

## Pi Worker OAuth preview

`deploy-pi-worker-preview.yml` is a manual, owner-only projection of the accepted
`roccho-org/ops#563` merge to the single `pi` Worker. It resolves the actual merge
commit from GitHub, requires that PR to be merged into the Ops repository's
`proposals` branch and still reachable from canonical `proposals`, and accepts
only its successful `proposals` push artifact. There is no copied SHA input.
It requires the dedicated Pi-only Secret
`dev-projection/PI_CLOUDFLARE_API_TOKEN` and the existing
`dev-projection/CLOUDFLARE_ACCOUNT_ID` in one final native Wrangler step;
neither input is copied to Ops or application bindings. That merge must
already have successful Pi proof, flake-check and review-consumer checks.
The workflow consumes the CI-built screen-only artifact, verifies its native
Actions identity/digest and source, and dry-runs it with the already-provided
envs toolchain before mapping provider inputs. It does not rebuild the app.

The preview is limited to opening the real OAuth screen using existing Pi.
It issues no subscription token and performs no model inference. Worker URL
acceptance and browser proof belong to Ops. Actual subscription credential
persistence, owner-only conversation access and the complete runtime remain
separate acceptance conditions. A stable, non-secret host UUID derives from
this exact account and Worker name and is supplied as `PI_OAUTH_HOST_ID`.
The admitted package contains no chat, DO, asset, secret or service bindings.
This workflow does not change GitHub
Environment branch policies, Cloudflare Access, DNS or other Workers.

After this workflow is accepted on `proposals` and the Ops merge has successful
canonical checks and its screen artifact, dispatch without source parameters:

```sh
gh workflow run deploy-pi-worker-preview.yml --repo roccho-org/envs --ref proposals
```

Before acceptance, the Environment's existing `proposals`-only branch policy
keeps the effect unavailable from a candidate branch. A source PR or CI PASS
does not establish an actual deployment or a functioning public URL.

`PI_CLOUDFLARE_API_TOKEN` is a Pi-only workflow dependency, admitted by
the dedicated Pi oracle. The final step maps it to Wrangler's native
`CLOUDFLARE_API_TOKEN` environment variable. It is distinct from the legacy
`dev-projection/CLOUDFLARE_API_TOKEN` used by other consumers; this change does
not copy that credential, change those consumers or extend their generic
`required_secrets` declaration. A missing Pi input does not fall back to it.

The account-owned token is scoped to the existing `pi` Worker with `Individual
Workers Editor` only and is registered separately by the owner. This workflow
does not create tokens or expand their grants. Regular Wrangler 4.93 `deploy`
can activate a version before its later account-subdomain lookup is refused;
that nonzero exit does not establish an unchanged Worker and must not trigger
an automatic retry.

Before the first write, the final step requires native `wrangler deployments
status --name pi --json` and its safe projection to succeed. It then uses the
provided Wrangler 4.93 `versions upload` command with the unchanged accepted
configuration, `--name pi`, host variable and `--no-bundle`. A fresh native
`WRANGLER_OUTPUT_FILE_PATH` JSONL supplies exactly one valid `version-upload`
record for `pi`. Only that returned UUID is passed to `versions deploy
<version_id>@100% --yes`, with the same configuration and Worker name. An upload
failure or invalid output prevents deployment. This is the standard
[separate upload/deploy workflow](https://developers.cloudflare.com/workers/versions-and-deployments/deployment-management/),
using the native output schema rather than parsing human logs or choosing the
latest version.

The owner-confirmed provider prerequisite is production `workers.dev` ON and
version-preview URLs OFF. Wrangler 4.93's versions path preserves those
settings, routes, domains and Access. The artifact's `preview_urls=false` guard
remains required, but this path does not apply that non-versioned toggle: the
existing provider setting must already be OFF to avoid its optional account
subdomain lookup. No additional API call or permission is added to enforce it.
The defined `observability.enabled=false` setting is still synchronized by
native `versions deploy`.

Every returning attempt, including a prerequisite failure, reaches exactly one
native post-status. The first operation failure is retained; failed post-status
or JSON projection also fails the step. After an otherwise successful operation,
the projected final status must contain only the uploaded dynamic version at
100% traffic. Failed operations report the actual status without demanding a
new version. There is no retry. All credential-bearing CLI stdout/stderr and
native machine output stay in runner-temporary files created under `umask 077`;
logs expose only projected deployment/version IDs, percentages and stage exit
codes. On native failure, a strict diagnostic projection may also show only
the known Cloudflare API path (`/accounts/<hex>/workers/...` or `/memberships`)
and numeric error codes, after stripping terminal formatting. Unknown formats
retain the phase and original exit code. Raw diagnostics, automatic account diagnostics and personal metadata
such as author email are never published or uploaded as artifacts.
The screen-only workflow continues to reject the complete DO runtime package.

## Durable tree

```text
.github/workflows/
flake.nix, flake.lock
contracts/
ciphertexts/       # absent while dev (Jev, rent tunnel) is NOT_CONFIGURED
adapters/jev_api.py
adapters/place.ps1, adapters/rent-receive.sh   # target-run placement entrance and rent receiver
providers/         # disposable probe and state-proof declarations only; never state or lock files
handoffs/          # absent until real projection/readback PASS
checks/
LICENSES/
LICENSE_POLICY.md
THIRD_PARTY_NOTICES.md
```

## Contracts

- `contracts/environments.jsonl` — stage and secret-plane ownership
- `contracts/bindings.jsonl` — application and capability bindings
- `contracts/targets.jsonl` — desired target meaning only
- `contracts/fleet.jsonl` — the terminals that join: one row of public values each, read only through `adapters/fleet.py`; adding a terminal is adding one row
- `contracts/fleet-grants.jsonl` — **offline proposal, not enforcement**. An operator adds or removes one directed edge
  per line, e.g. `{"from":"versa","to":"g6i3","via":"ssh"}`. The triple is the key. Run `python3 -I adapters/fleet.py` to list the
  proposed clients per entrance, and `python3 checks/test_fleet.py` to check the projection. Host rows cannot grant
  access. Resolve `from` to both the terminal's Access token resource key and its SSH public key. Only declared
  targets offering that entrance qualify. No implicit self, reverse or transitive edges. An empty file proposes no access;
  missing or invalid input is an error. Remove dangling edges with the retiring host. Review host/key replacement
  as a change of identity even if the ID stays the same. Never treat an empty list as permission to unprotect an app.
  **Today** the fleet root and Windows join still admit all fleet members. This preview changes neither. Before
  cutover verify the operator-approved matrix, including self access, both enforcement layers and recovery. Existing
  non-fleet roots are outside this preview, not denied or migrated by omission.
- `contracts/fleet-settings.jsonl` — exactly one nested object on one line. Edit this source only. For older joins,
  refresh the legacy URL with `cp contracts/fleet-settings.jsonl contracts/fleet-settings.json` (PowerShell: `Copy-Item`
  with the same paths). CI requires byte equality. Do not remove the mirror until older consumers have migrated.
  The settings are: the zone every entrance's name is in (held to the suffix the declared names share, or the repository's check and the fleet root's entry refuse), the entrance words and operating systems with the port each entrance listens on at the terminal's loopback, the ref and suffix its seals are published under, the lifetime of a terminal's service token (whole hours; no Environment value carries it, so no hand places it), and the pinned tools and the directory of a joining terminal; read by `adapters/fleet.py`, the fleet root and the join (a new entrance word is one line here once the reader knows the connector serves it, and only then a row)
- `adapters/join.ps1` — the fleet's join for a Windows terminal: run on the terminal as its own user (`powershell -ExecutionPolicy Bypass -File join.ps1 <id>`), it creates the terminal's keys, prints its row, and keeps and opens its seal (what the seal holds is opened into memory and never written down); tested by `checks/test_join.ps1` in the check's `join-windows` job. With `-Run`, a terminal whose seal is its own is made what its row says: a row that offers an entrance has the pinned connector running (the Tunnel's token in its environment alone), a row that offers none has none; a row that offers the ssh entrance has, before its connector, the pinned ssh server on this terminal's loopback, keys only, the keys being the list's; running it again changes nothing.
- `adapters/fleet_state.py` — where each terminal stands, read by anyone without a credential: `row` (merged, no seal yet), `sealed` (a seal addressed to the row's recipient is published), `sealed_for_another` (the terminal will refuse it), and the seals no row asks for. Whether a terminal has joined is not read here and is reported as `not_read`.
- `adapters/fleet_sweep.py` — this tree is the one owner of the zone's entrances: after the fleet's apply, a name that points at a tunnel or carries a self-hosted Access application and that no root and no row declares is removed, by the ingress read's own answer. An entrance made by hand or from outside this tree is therefore gone at the next fleet dispatch. Bounded by `LIMIT`, which is 2: up to two such names are removed by one dispatch without a word, and a larger set stops the run before anything is removed (at 0 the set is only reported); records that are not entrances, and tunnels themselves, are never touched.
- `providers/dev-fleet-cloudflare/main.tf` — what Cloudflare holds for the fleet, every resource a `for_each` over those rows; with no row it holds nothing. One dispatch of `project-dev-fleet` applies it for every row and publishes one seal per row, for that row's recipient alone, as the next commit of the fleet's sealed ref; nothing in this tree changes with an apply
- `providers/dev-fleet-token/main.tf` — the Cloudflare token that apply uses, declared by permission-group name and scope: the Tunnels, the Access applications and policies, the Access service tokens and the zone's records, and nothing else. No Cloudflare token of the fleet is an Environment value. The dispatch's first step (`fleet-token`) issues it while `CLOUDFLARE_TOKEN_ISSUER` is placed, into this root's encrypted state and nowhere else; the apply and the sweep take it from that state and are never given the issuer. After the first dispatch the issuer is removed from the Environment: a dispatch without it plans nothing, proves the token the state holds (it answers for itself and reaches each route the apply and the sweep use) and goes on. It stops, naming the issuer, only when the state holds no token for this tree's declaration or the API no longer lets that token in — so a change of the declared permissions is a pull request and one dispatch with the issuer placed
- `contracts/provider-consumer.jsonl` — envs/apps/ops responsibility and normal-path exclusions
- `handoffs/dev-jev-api.json` — real projection/readback PASS after exact-SHA non-secret handoff

### The fleet: the state it is built toward

Every terminal joins the same way, whatever its system: its keys are born on it, one public row is reviewed, and the
apply gives it its entrance and its credentials. A box marked `not built` is part of the state and is not in this tree
yet.

Built: join, row, apply, seal, sweep, connector, ssh server, the task that keeps a terminal, the NixOS join
of a terminal that enters, entering from a Windows terminal. Not built: a NixOS terminal that offers an entrance.

A Windows terminal enters with the join its directory keeps: `<that directory>\join.ps1 <id> -Enter <place> [command]`.
It means what the NixOS `enter` means: the settings, the list and the seal are the ones the last run kept, the place's
login and host key are its row's, the Access service token is in the child's environment alone, nothing is written
under the user's own ssh directory, no lock is taken and no last word is left. A far command that has a word
beginning with a hyphen is given as one quoted argument. The far side is the terminal's own shell: give one command
and its words (`hostname`, `echo a b`); a shell named inside the command (`cmd /c ...`) is not carried whole.

A NixOS terminal that enters others: `nix run github:roccho-org/envs/proposals#join -- <id>` (`adapters/join.py`; its
tools are this flake's lock, the shapes are the reader's own file). It makes the same three keys in
`$XDG_STATE_HOME/<join.dir>` (or `~/.local/state/<join.dir>`), prints its row, and after the merge and the apply takes
its seal. It keeps a link to the join it built there (`join`), so `<that directory>/join/bin/join <id> enter <place>`
enters a place of the list with nothing asked of this address: the place's login and host key are its row's, the name
is the reader's label in the settings' zone, the Access service token is opened from the seal into the environment of
the one child that enters. It writes nothing under `~/.ssh`, runs nothing and keeps no task; an entry that fails is
tried once more only when ssh itself failed and taking the seal and the list again changed what the terminal keeps.
`join.dir` is not changed once a terminal has joined: changing it is retiring every terminal and joining again.

One hand on a new terminal, once: `join.ps1 <id> -Run` (with `-Place` for a terminal that offers the fleet's
entrances). It prints the row and from then on keeps itself: a copy of the join in the terminal's directory and a task
of that user's run it at every logon and every five minutes, so the merged row, the published seal, a changed list, a
changed pin and a newer join reach the terminal without a hand. The tip of this branch is every terminal's join within
about ten minutes. The task is unelevated and holds no password, so a terminal's entrance exists while its user is
logged on. The ssh entrance is a shell: no file subsystem is configured. Its server is started on a desktop of the terminal's
session that is never shown, so what an entry runs opens no window on the screen (a program with a window started from
afar stays there, out of reach of whoever sits at the terminal); a server started before this is started again once,
which can cut whoever is in at that moment. Where a terminal cannot start it so, it is started as before, its
last word says what an entry runs is seen on the screen, and the next start tries again. A join run elevated (by hand,
in an administrator's PowerShell) starts a server whose entries show their commands on the screen even so: its last
word says so, and it is left running: stop it by hand (an administrator's shell, or logging off) and run the join
again, not elevated. One run is at work in a terminal's directory
at a time, and its last word (the moment, the state, the note; nothing sealed) is the file `last` there. A newer join
is taken only if it is plain text that parses, reads the fleet at the same address and can keep itself; one that is
refused does not stop a terminal that has a join. A kept join takes its successor before it reads the settings, so a
key added to the settings or to a row is merged in the same commit as the join that knows it, and every terminal
follows within a few runs. A row that offers an entrance names the account it is entered under (`login`: the account
the join ran as, a local one, public like the rest of the row; a key of the list under any other name is refused).
A join kept in a directory the settings no longer name stops and changes nothing. So what reaches this branch reaches every terminal: the branch is to
be protected (pull request, green `check`, no force push).

#### Bootstrap a Windows SSH destination

1. On the new terminal, from a trusted checkout of `envs`, as its local user (not elevated), run once:

   ```powershell
   .\adapters\join.ps1 newhost -Place -Run
   ```

   Replace `newhost` with the agreed fleet ID. No prior SSH session or manual key installation is needed. Keep the
   **initial public JSON row** from stdout. Verify the ID, login, public keys and `ssh` entrance against that
   terminal over a trusted channel. Never transfer its private keys. A retry without `-Place` before approval
   prints a client-only row; do not substitute that row for the destination. For a client only, omit `-Place`.
2. From the development terminal, review the public row in `contracts/fleet.jsonl` by PR. After merge, the
   authorized operator dispatches `project-dev-fleet` on `proposals` with `expected_source_sha` set to the reviewed
   branch tip. One dispatch covers all rows. Review the sweep scope first: the apply can remove undeclared entrances.
3. With `-Run`, the task retries while that user is logged on. Allow for the cache and task interval; no manual
   rerun is needed. Without `-Run`, rerun the join manually with `-Run` to start the destination. A printed row
   or a pending seal is not proof of access.
4. Wait for the approved Windows client to pick up the new list and its own seal. From its kept join directory
   (`join.dir` in the fleet settings, under `%LOCALAPPDATA%`), substitute the client ID and destination ID:

   ```powershell
   .\join.ps1 myclient -Enter newhost hostname
   ```

   Check the destination's actual hostname. Run the command again to verify a new connection and a successful
   remote operation. This tests the named route, not a LAN alias. It is the only check of a new entrance: the
   destination does not try its own.

The kept Windows join follows `proposals`: merging a join change can update existing clients on their next runs
without a fleet apply. The separate dispatch above is for changes to the declared fleet.

Adding a terminal:

```mermaid
flowchart TB
  Owner["Owner, once: the token issuer in the apply's Environment,<br/>removed after the first dispatch"] --> Apply
  Settings["contracts/fleet-settings.jsonl<br/>every decided value"] --> Join
  Settings --> Apply
  Join["New terminal: join<br/>keys are born here and stay here"] -->|prints one public row| Row["contracts/fleet.jsonl<br/>one row per terminal"]
  Nix["NixOS terminal that enters: join.py<br/>the same keys, the same row"] -->|prints one public row| Row
  Row -->|reviewed PR, merged from a development terminal| Apply["Apply: project-dev-fleet"]
  Apply --> Issued["Cloudflare, once: the apply's own token,<br/>kept in the encrypted state alone"]
  Apply --> Token["Cloudflare, per row:<br/>service token"]
  Apply --> Entrance["Cloudflare, per row that offers an entrance: a tunnel;<br/>per entrance: a name and an Access application"]
  Apply --> Seal["Seal per terminal on its own branch<br/>only that terminal opens it"]
  Apply --> Sweep["Sweep: an entrance no row declares is removed<br/>(two at most in one run)"]
```

A row that is removed: the next apply removes what Cloudflare holds for it and publishes the sealed branch without its
seal (the old seal stays in that branch's history, and what it held is no longer valid); the terminal's own
`join -Run` stops what it started, and a key that left the list cuts whoever entered with it. The task and the
directory stay until a hand on the terminal removes them: with no row they run nothing, and a row that returns is
taken up again.

A terminal that runs, and the way into it: two gates, Access at the name and the list's keys at sshd. Access has one
policy for the whole fleet: any terminal of the list may ask at any entrance, with its own service token; at sshd the
list's keys decide.

```mermaid
flowchart TB
  Task["This user's task: at logon and every five minutes<br/>runs the kept join -Run"] --> Run["join -Run<br/>makes the terminal what its row says"]
  Row["Its row"] -->|decides what runs| Run
  Seal["Its seal"] -->|opened by this terminal alone| Run
  Run --> Connector["Pinned connector<br/>token in its environment alone"]
  Run --> Sshd["Pinned sshd on loopback<br/>keys only, the keys of the list"]
  Other["Another terminal of the list"] --> Client["join enter: pinned ssh and client connector<br/>join enter / join.ps1 -Enter"]
  Client -->|service token: Access| Cloud["Cloudflare: the entrance's name"]
  Cloud -->|tunnel| Connector
  Connector -->|loopback| Sshd
```

One terminal's states. `row` and `sealed` are the words of `adapters/fleet_state.py`; the two before them and
`Running` are known on the terminal alone. A seal addressed to another terminal is refused by the join and changes no
state. A row that offers no entrance rests at `sealed`. A row that is removed takes its terminal back to `Printed`
from any state.

```mermaid
stateDiagram-v2
  [*] --> NoKeys
  NoKeys --> Printed: join makes the keys and prints the row
  Printed --> row: the row is merged
  row --> sealed: the apply publishes the seal
  sealed --> Running: join -Run starts what the row offers
  Running --> Running: join -Run again changes nothing
  Running --> sealed: the row stops offering an entrance
  Running --> Printed: the row is removed and join -Run stops the connector
```

## Environment inputs

`contracts/environments.jsonl` declares each GitHub Environment's `required_secrets` and `required_variables` by name, type, and lifecycle. The actual values live only in the GitHub Environment; the owner sets them there without a commit. Git never stores a value body: before any provider effect the adapter turns a missing or invalid required input RED, and turns RED when a live Variable value appears anywhere in the repository. The only exception is the recipient metadata that sops writes into `ciphertexts/dev-jev-api.sops.yaml`, `ciphertexts/dev-rent-tunnel.sops.yaml`, `ciphertexts/dev-rent-client.sops.yaml` and `ciphertexts/dev-jev-api.oci-dev.sops.yaml`. A binding may declare its own input on an existing Environment (`jev-api.oci-dev` declares `OCI_DEV_AGE_RECIPIENT` on `dev-authoring`); only that binding's authoring reads it.

| Environment input | Kind | Type | Lifecycle |
|---|---|---|---|
| `dev-authoring/JEV_API_KEY` | secret | opaque | one_shot_ingress |
| `dev-authoring/OPENCODE_API_KEY` | secret | opaque | one_shot_ingress |
| `dev-authoring/TYPELLM_API_KEY` | secret | opaque | one_shot_ingress |
| `dev-authoring/COMMAND_CODE_API_KEY` | secret | opaque | one_shot_ingress |
| `dev-authoring/OPENDESIGN_API_KEY` | secret | opaque | one_shot_ingress |
| `dev-authoring/OPENKODO_API_KEY` | secret | opaque | one_shot_ingress |
| `dev-authoring/SOPS_AGE_RECIPIENTS` | variable | age_recipient_list | persistent |
| `dev-authoring/OCI_DEV_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-authoring/VERSAPRO_OWN_OCI_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-authoring/RENT_HOST_AGENTS_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-authoring/RENT_OCI_AGENTS_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-authoring/RENT_SANDBOX_AGENTS_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-authoring/VERSA_PI_W_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-authoring/VERSA_PI_R_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-projection/SOPS_AGE_KEY` | secret | age_identity | persistent |
| `dev-projection/CLOUDFLARE_API_TOKEN` | secret | opaque | persistent |
| `dev-projection/CLOUDFLARE_ACCOUNT_ID` | variable | cloudflare_account_id | persistent |
| `dev-projection/RENT_CLOUDFLARE_API_TOKEN` | secret | opaque | persistent |
| `dev-projection/RENT_CLOUDFLARE_ACCOUNT_ID` | variable | cloudflare_account_id | persistent |
| `dev-projection/RENT_TUNNEL_ID` | variable | cloudflare_tunnel_id | persistent |
| `dev-projection/RENT_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-projection/AWS_ACCESS_KEY_ID` | secret | opaque | persistent |
| `dev-projection/AWS_SECRET_ACCESS_KEY` | secret | opaque | persistent |
| `dev-projection/RENT_STATE_PASSPHRASE` | secret | opaque | persistent |
| `dev-projection/CLOUDFLARE_ZONE_ID` | variable | cloudflare_zone_id | persistent |
| `dev-projection/RENT_SERVICE_TOKEN_DURATION` | variable | opaque | persistent |
| `dev-projection/RENT_STATE_BUCKET` | variable | opaque | persistent |
| `dev-projection/RENT_STATE_KEY` | variable | opaque | persistent |
| `dev-projection/RENT_CLIENT_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-projection/SOPS_AGE_KEY` | secret | age_identity | persistent |
| `dev-projection/ZONE_READ_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-projection/CLOUDFLARE_TOKEN_ISSUER` | secret | opaque | transient |
| `dev-projection/VERSA_STATE_PASSPHRASE` | secret | opaque | persistent |
| `dev-projection/RECORD_COPY_PASSWORD` | secret | opaque | persistent |
| `dev-projection/VERSA_PI_W_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-projection/VERSA_ACCESS_EMAILS` | secret | opaque | persistent |
| `dev-projection/CLOUDFLARE_ZONE_ID` | variable | cloudflare_zone_id | persistent |
| `dev-projection/VERSA_SERVICE_TOKEN_DURATION` | variable | duration_hours | persistent |
| `dev-projection/VERSA_HANDOFF_AGE_RECIPIENT` | variable | age_recipient | persistent |
| `dev-projection/LINODE_API_TOKEN` | secret | opaque | persistent |
| `stg-projection/JEV_API_KEY` | secret | opaque | persistent |
| `stg-projection/CLOUDFLARE_API_TOKEN` | secret | opaque | persistent |
| `stg-projection/CLOUDFLARE_ACCOUNT_ID` | variable | cloudflare_account_id | persistent |
| `prd-projection/JEV_API_KEY` | secret | opaque | persistent |
| `prd-projection/CLOUDFLARE_API_TOKEN` | secret | opaque | persistent |
| `prd-projection/CLOUDFLARE_ACCOUNT_ID` | variable | cloudflare_account_id | persistent |

A host is not a GitHub Environment. The dev stage keeps two functional Environments, `dev-authoring` and `dev-projection`; rent's stage ingress lives in `dev-projection` beside Pages, Mail and Linode, and no host-specific `dev-rent-tunnel`, `dev-rent-client` or `dev-rent-access-probe` Environment is selected or declared. Rent never reads the Pages/Mail `CLOUDFLARE_API_TOKEN`/`CLOUDFLARE_ACCOUNT_ID` slots: its Cloudflare inputs are the distinct `RENT_CLOUDFLARE_API_TOKEN` and `RENT_CLOUDFLARE_ACCOUNT_ID` slots, which the adapter hands to its OpenTofu/API children only under the provider-native names; the zone is the one shared `CLOUDFLARE_ZONE_ID` (one zone, one name). No equality of value or scope between the two token slots is assumed, and no combined token exists. Sharing one Environment is the chosen stage trust boundary: each job maps only its own inputs, which limits exposure but is not job-level secret isolation.

The versa root takes the opposite choice for its two environment coordinates only: it reads the Environment's shared Variables `CLOUDFLARE_ACCOUNT_ID` (the one already declared for Pages, Mail and the OpenCode Worker, not a second copy) and `CLOUDFLARE_ZONE_ID`. Everything else stays its own: the Secrets `VERSA_STATE_PASSPHRASE` and `VERSA_ACCESS_EMAILS`, the Variable `VERSA_SERVICE_TOKEN_DURATION` (a service token lifetime is a per-token security policy, not an environment coordinate) and the Variable `VERSA_HANDOFF_AGE_RECIPIENT` (its storage boundary). Every one of these is a single declared name with no fallback to another slot; an unset one is RED at `gate` before any child. Its Cloudflare token is no Environment value at all: it is the fleet's
apply token, taken from that token root's state (see the versa root's plan and apply below).

`dev-projection` carries the rent planes: the standalone tunnel token GET (`dev.rent-tunnel`, no workflow) and the persistent root (`dev.rent-root`), which the hard-inactive workflow would run and which reads every rent input above except `RENT_TUNNEL_ID`. `RENT_TUNNEL_ID` stays declared for that standalone entry only; nothing creates or invents its value. `opaque` inputs are checked only for presence and for not appearing in the repository; OpenTofu and the provider decide whether a hostname, origin service or duration is valid, so this document names inputs and never their values.

There are no stg or prd authoring Environments. The disposable Access probe and R2 state proof (`dev.rent-access-probe`, `dev.rent-state-proof`), their workflows, provider roots and parent token inputs are retired; their earlier runs remain history only, and any leftover provider cleanup is a separate owner decision.

A plane row's `github_environment` names where the contract declares that plane's inputs; it is not an instruction to provision a GitHub Environment. The claim runs one way: a plane row alone does not require a live Environment, and a workflow job that selects one with `environment:` requires it for that run. `ACTIVE` still records only a sealed envelope. `dev.rent-client` is an output plane with no Environment of its own: `ciphertexts/dev-rent-client.sops.yaml` is sealed by `rent-root`, which reads its one recipient, `dev-projection/RENT_CLIENT_AGE_RECIPIENT`, as the producer, and whose job is hard-inactive (`if: ${{ false && ... }}`); the standalone `rent-client` entry reads the same producer declaration. Likewise `stg.projection` and `prd.projection` are `NOT_CONFIGURED` declarations; they do not require live Environments to be provisioned. Conversely, the absence of a selecting job does not show that an existing Environment is unneeded or may be deleted: it may serve a future stage, hold retained state or credentials, or be selected by a workflow on another ref.

### Temporary one-time rent Secret relocation

Until it is retired, `relocate-dev-rent-secrets` is the only workflow that still selects the old `dev-rent-tunnel` Environment. It is manual, gated before the Environment to `roccho-org/envs`, the branch ref `refs/heads/proposals` (never a tag), `workflow_dispatch`, the dispatched `expected_source_sha` (its only input), run attempt 1 and the `roccho-dev` controller, with `contents: read` only. It builds the locked nixpkgs Python with PyNaCl and runs a synthetic self-test before its one seal step maps the four existing Secrets `CLOUDFLARE_API_TOKEN`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `RENT_STATE_PASSPHRASE`; that job is one trusted Environment boundary, and the step mapping is not job isolation. `adapters/relocate_rent_secrets.py` seals their exact environment bytes (no strip, normalization or format check; only non-empty and at most 48 KiB each) with a standard libsodium sealed box to the existing `dev-projection` public key fixed in source, and writes one encrypted receipt (destination names `RENT_CLOUDFLARE_API_TOKEN` and the three unchanged names, `key_id`, run and Environment identities) uploaded for three days. No value, length or hash is printed, and nothing here can decrypt it. The owner registers each ciphertext through the standard Environment Secret API and copies the nine Variables privately; the old `MAIL_CONFIG` is not moved and `RENT_TUNNEL_ID` is not created. This proves byte-preserving transport and API receipts only, not provider or runtime acceptance. The workflow, entry, its tests, the repository-check exception and its `check` steps are retired, and the receipt artifact deleted, before `dev-rent-tunnel` is deleted.

## Dev Jev flow

```text
dev-authoring/SOPS_AGE_RECIPIENTS
+ dev-authoring/JEV_API_KEY
→ author-dev-jev-api, target jev-api
→ ciphertext PR
→ merge to exact proposals SHA
→ dev-authoring/JEV_API_KEY may then be deleted by the owner (one-shot ingress);
  author stays RED until it is set again

ciphertext
+ dev-projection/SOPS_AGE_KEY, CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID
→ project-dev-jev-api
→ provider effect + name-only readback
→ non-secret handoff PR (no account ID)
```

`envs` never deletes an Environment input; deleting the one-shot source is a separate owner effect.

`author-dev-jev-api` requires one declared target; there is no default. Each target has one literal step that receives only its own inputs, and `author --target jev-api` is the unchanged Cloudflare authoring above.

## Dev OCI Jev target (roccho-dev/adrs#460)

The trusted WSLC OCI dev target (owned by `roccho-dev/windows`) starts the apps dev server with `JEV_API_KEY` in one child process. envs owns only the target-bound ciphertext:

```text
dev-authoring/JEV_API_KEY + dev-authoring/OCI_DEV_AGE_RECIPIENT
→ author-dev-jev-api, `author --target jev-api.oci-dev` (manual dispatch on proposals only)
→ ciphertexts/dev-jev-api.oci-dev.sops.yaml, encrypted to exactly that one recipient
→ ciphertext handoff PR → merge to exact proposals SHA
```

- The binding `jev-api.oci-dev` keeps capability `jev-api` and declares `OCI_DEV_AGE_RECIPIENT`, a single age recipient; a list is RED. This target never reads `SOPS_AGE_RECIPIENTS`, and the Cloudflare target never reads `OCI_DEV_AGE_RECIPIENT`.
- OCI authoring writes only its ciphertext. It changes no plane state, no handoff, and no other target's ciphertext; its readiness is only that ciphertext validating at an exact commit (fields exactly `JEV_API_KEY` plus SOPS metadata, exactly one recipient).
- The key reaches SOPS on stdin only; a key or recipient value already in a tracked file is RED before SOPS runs.
- `checks/test_jev_api.py` proves the gates with fake sops, and in `check` it runs the real locked sops with check-only `age-keygen` identities: the target identity decrypts, and another identity or a tampered ciphertext is RED.

Not proven here, and not owned by envs: the target's identity, applying the ciphertext on the target, the launcher, application runtime acceptance, and any deployment. Source and CI PASS is not a real authoring PASS.

## Dev OpenCode Go VersaPro own OCI authoring (roccho-dev/resources#10)

`opencode-go.versapro-own-oci` is the Go source capability for the VersaPro own OCI's
target-bound Pi resolver. Its authoring selects only its own secret and its own single age
recipient, under the existing `dev-authoring` GitHub Environment:

```text
dev-authoring/OPENCODE_API_KEY + dev-authoring/VERSAPRO_OWN_OCI_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opencode-go.versapro-own-oci` (manual dispatch on proposals only)
→ ciphertexts/dev-opencode-go.versapro-own-oci.sops.yaml (exactly OPENCODE_API_KEY + SOPS metadata; one recipient)
→ ciphertext-only source PR → accepted canonical proposals revision
```

- The target is exactly `{"repository":"roccho-dev/resources","host":"versapro-own-oci","kind":"pi_auth_command"}`,
  the one the resolver built for that OCI compares as a whole value; host `versapro` is RED.
- `dev.opencode-go-authoring` declares the Go source separately from `dev.authoring` (Jev).
  The workflow's literal target steps never pass `OPENCODE_API_KEY` to a
  Jev step or `JEV_API_KEY` to a Go step. Cloudflare's `SOPS_AGE_RECIPIENTS` list
  is not a Go author input.
- Each target reads only its own declared recipient: `OCI_DEV_AGE_RECIPIENT` is never a fallback for
  this target, and `VERSAPRO_OWN_OCI_AGE_RECIPIENT` never reaches another target's step.
- The selected Go source is encrypted to precisely one age recipient by the locked SOPS tool
  using stdin, not argv or process environment. Input leaks into tracked Git, wrong recipients,
  added fields, non-SOPS plaintext or missing inputs are RED before an accepted handoff.
- The existing `checks/test_jev_api.py` fixture tests Go/Jev input isolation, encrypted dummy
  source roundtrip with check-only target/wrong age identities, tampering and rejection cases.
- The recipient is the public key the target creates in place with its own bounded `jev-age-init`;
  no private identity leaves the target.
- Declared is not usable: this binding has no ciphertext until it is authored and accepted at an
  exact envs revision, and the target resolver then checks that ciphertext, its one recipient and
  this exact target before any key is released to Pi.

## Dev OpenCode Go rent authoring (roccho-dev/resources#179)

`opencode-go.rent` is the same Go source capability for the agents on rent's host (W and R, whose
key resolver is resources' `windows/rent-agents-key.ps1`). It reads the same Go source plane but its
own single recipient:

```text
dev-authoring/OPENCODE_API_KEY + dev-authoring/RENT_HOST_AGENTS_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opencode-go.rent` (manual dispatch on proposals only)
→ ciphertexts/dev-opencode-go.rent.sops.yaml (exactly OPENCODE_API_KEY + SOPS metadata; one recipient)
→ ciphertext-only source PR → accepted canonical proposals revision
```

- The target is exactly `{"repository":"roccho-dev/resources","host":"rent","kind":"pi_auth_command"}`,
  the one the host's resolver compares as a whole value.
- The recipient is the public key of the host user's age identity, held there as a DPAPI blob; no
  private identity leaves the host. It is the host place's only: rent's sandbox and OCI places keep
  their own keys where their owners are, and none of them is a fallback here. It is not `dev-projection/RENT_AGE_RECIPIENT` (the rent tunnel
  token's recipient, another key), and no other recipient is a fallback for this target.
- Declared is not usable: this binding has no ciphertext until it is authored and accepted at an
  exact envs revision, and the host's resolver then checks that ciphertext, its one recipient and
  this exact target before any key is released.

## Dev OpenCode Go rent.oci authoring (roccho-dev/resources#201)

`opencode-go.rent-oci` is the same Go source capability for the agents on rent.oci (W and R, whose key
resolver is in resources' rent.oci declaration, which names the target `rent-oci`). It reads the same Go
source plane but its own single recipient:

```text
dev-authoring/OPENCODE_API_KEY + dev-authoring/RENT_OCI_AGENTS_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opencode-go.rent-oci` (manual dispatch on proposals only)
→ ciphertexts/dev-opencode-go.rent-oci.sops.yaml (exactly OPENCODE_API_KEY + SOPS metadata; one recipient)
→ ciphertext-only source PR → accepted canonical proposals revision
```

- The target is exactly `{"repository":"roccho-dev/resources","host":"rent-oci","kind":"pi_auth_command"}`,
  the one rent.oci's resolver compares as a whole value.
- The recipient is the public key of rent.oci's own age identity; no private identity leaves rent.oci.
  It is not `dev-authoring/RENT_HOST_AGENTS_AGE_RECIPIENT` (rent's host place) and not
  `dev-projection/RENT_AGE_RECIPIENT` (the rent tunnel token's recipient); no other recipient is a
  fallback for this target.
- Declared is not usable: this binding has no ciphertext until it is authored and accepted at an
  exact envs revision, and rent.oci's resolver then checks that ciphertext, its one recipient and
  this exact target before any key is released.

## Dev OpenCode Go rent.sandbox authoring (roccho-dev/mono#548)

`opencode-go.rent-sandbox` is the same Go source capability for the agents base on rent.sandbox (the Windows
Sandbox on rent, whose key resolver is in mono's rent.sandbox declaration, which names the target
`rent-sandbox`). It reads the same Go source plane but its own single recipient:

```text
dev-authoring/OPENCODE_API_KEY + dev-authoring/RENT_SANDBOX_AGENTS_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opencode-go.rent-sandbox` (manual dispatch on proposals only)
→ ciphertexts/dev-opencode-go.rent-sandbox.sops.yaml (exactly OPENCODE_API_KEY + SOPS metadata; one recipient)
→ ciphertext-only source PR → accepted canonical proposals revision
```

- The target is exactly `{"repository":"roccho-dev/resources","host":"rent-sandbox","kind":"pi_auth_command"}`,
  the one rent.sandbox's resolver compares as a whole value.
- The recipient is the public key of rent.sandbox's own age identity, made in the sandbox's kept state; no
  private identity leaves it. It is not `dev-authoring/RENT_HOST_AGENTS_AGE_RECIPIENT` (rent's host place),
  not `dev-authoring/RENT_OCI_AGENTS_AGE_RECIPIENT` (rent.oci's) and not `dev-projection/RENT_AGE_RECIPIENT`
  (the rent tunnel token's recipient); no other recipient is a fallback for this target.
- Declared is not usable: this binding has no ciphertext until it is authored and accepted at an
  exact envs revision, and rent.sandbox's resolver then checks that ciphertext, its one recipient and
  this exact target before any key is released.
## Dev OpenDesign and Command Code rent.sandbox authoring (roccho-dev/mono#548)

`opendesign.rent-sandbox` and `commandcode.rent-sandbox` are the second and third seats of the agents base on
rent.sandbox, beside `opencode-go.rent-sandbox`. Each selects its own source plane and the sandbox's one recipient:

```text
dev-authoring/OPENDESIGN_API_KEY + dev-authoring/RENT_SANDBOX_AGENTS_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opendesign.rent-sandbox`
→ ciphertexts/dev-opendesign.rent-sandbox.sops.yaml

dev-authoring/COMMAND_CODE_API_KEY + dev-authoring/RENT_SANDBOX_AGENTS_AGE_RECIPIENT
→ author-dev-jev-api, `author --target commandcode.rent-sandbox`
→ ciphertexts/dev-commandcode.rent-sandbox.sops.yaml
```

Both targets are exactly `{"repository":"roccho-dev/resources","host":"rent-sandbox","kind":"pi_auth_command"}`.
Each ciphertext holds its one source field and SOPS metadata for the one recipient; no other recipient is a
fallback, and declared is not usable until the ciphertext is authored and accepted at an exact envs revision.
## Fireworks Nexus for agents

Select one target per authoring run. Both use `dev-authoring/FIREWORKS_API_KEY`.

| Target | Recipient variable in dev-authoring | Handoff |
| --- | --- | --- |
| fireworks.versa-pi-w | VERSA_PI_W_AGE_RECIPIENT | ciphertexts/dev-fireworks.versa-pi-w.sops.yaml |
| fireworks.rent-sandbox | RENT_SANDBOX_AGENTS_AGE_RECIPIENT | ciphertexts/dev-fireworks.rent-sandbox.sops.yaml |

Each target receives only its own ciphertext. Pin the accepted envs revision on each consumer before enabling the seat.

## Dev OpenCode Go pi pair authoring

`opencode-go.versa-pi-w` and `opencode-go.versa-pi-r` are the same Go source capability for a pi pair's two
roles, each run as its own uid. They read the same Go source plane; each binding has its own single recipient:

```text
dev-authoring/OPENCODE_API_KEY + dev-authoring/VERSA_PI_W_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opencode-go.versa-pi-w` (manual dispatch on proposals only)
→ ciphertexts/dev-opencode-go.versa-pi-w.sops.yaml (exactly OPENCODE_API_KEY + SOPS metadata; one recipient)
→ ciphertext-only source PR → accepted canonical proposals revision

dev-authoring/OPENCODE_API_KEY + dev-authoring/VERSA_PI_R_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opencode-go.versa-pi-r` (manual dispatch on proposals only)
→ ciphertexts/dev-opencode-go.versa-pi-r.sops.yaml (exactly OPENCODE_API_KEY + SOPS metadata; one recipient)
→ ciphertext-only source PR → accepted canonical proposals revision
```

- The targets are exactly `{"repository":"roccho-dev/resources","host":"versa-pi-w","kind":"pi_auth_command"}`
  and `{"repository":"roccho-dev/resources","host":"versa-pi-r","kind":"pi_auth_command"}`, each compared as a
  whole value by its role's resolver.
- Two bindings, two recipients: each role's uid makes its own age identity and keeps it, so no private identity
  is carried between the two uids. Both ciphertexts wrap the same Go key; the split is not a boundary between
  the key values.
- Neither recipient is a fallback for the other, and no other recipient is a fallback for these targets.
- Declared is not usable: these bindings have no ciphertext until each is authored and accepted at an exact
  envs revision, and the role's resolver then checks that ciphertext, its one recipient and its exact target
  before any key is released.

## TypeLLM VersaPro own OCI authoring

`typellm-api.versapro-own-oci` selects the existing TypeLLM source plane and the
VersaPro own OCI's existing public recipient. It does not reuse the OCI dev
ciphertext or the OpenCode Go source key.

```text
dev-authoring/TYPELLM_API_KEY + dev-authoring/VERSAPRO_OWN_OCI_AGE_RECIPIENT
→ author-dev-jev-api, `author --target typellm-api.versapro-own-oci`
→ ciphertexts/dev-typellm-api.versapro-own-oci.sops.yaml
→ ciphertext-only PR → accepted exact proposals revision
```

The selected literal workflow step receives only those two inputs. The dev
recipient is not a fallback, and an unselected recipient never reaches SOPS.
The envelope contains exactly `TYPELLM_API_KEY` plus SOPS metadata for one
recipient. The closed consumer target is
`{"repository":"roccho-dev/resources","host":"versapro-own-oci","kind":"process_env","secret_name":"TYPELLM_API_KEY"}`.

This source binding adds no ciphertext, target deployment or model invocation.
The source plane remains `NOT_CONFIGURED`; authoring, when manually dispatched,
records target application and application runtime as `NOT_RUN`. Acceptance at
an exact envs revision and the target-owned resources receiver are separate
steps. The existing own public recipient may be reused only after matching it
to the existing target identity; neither the identity nor a plaintext key is
copied off the target. The own Go binding is retained.

## Command Code VersaPro own OCI authoring

`command-code-api.versapro-own-oci` selects its own source plane and the VersaPro
own OCI's existing public recipient. It has no OCI dev target.

```text
dev-authoring/COMMAND_CODE_API_KEY + dev-authoring/VERSAPRO_OWN_OCI_AGE_RECIPIENT
→ author-dev-jev-api, `author --target command-code-api.versapro-own-oci`
→ ciphertexts/dev-command-code-api.versapro-own-oci.sops.yaml
→ ciphertext-only PR → accepted exact proposals revision
```

The selected literal workflow step receives only those two inputs. The envelope
contains exactly `COMMAND_CODE_API_KEY` plus SOPS metadata for one recipient. The
closed consumer target is
`{"repository":"roccho-dev/resources","host":"versapro-own-oci","kind":"pi_auth_command"}`.
Authoring records target application and application runtime as `NOT_RUN`.

## OpenDesign pi pair (w) authoring

`opendesign.versa-pi-w` selects its own source plane and the pi pair's existing w
recipient. It is a second seat of the w role, beside `opencode-go.versa-pi-w`.

```text
dev-authoring/OPENDESIGN_API_KEY + dev-authoring/VERSA_PI_W_AGE_RECIPIENT
→ author-dev-jev-api, `author --target opendesign.versa-pi-w`
→ ciphertexts/dev-opendesign.versa-pi-w.sops.yaml
→ ciphertext-only PR → accepted exact proposals revision
```

The selected literal workflow step receives only those two inputs. The envelope
contains exactly `OPENDESIGN_API_KEY` plus SOPS metadata for one recipient. The
closed consumer target is
`{"repository":"roccho-dev/resources","host":"versa-pi-w","kind":"pi_auth_command"}`.
Authoring records target application and application runtime as `NOT_RUN`.

## Command Code pi pair (w) authoring

`commandcode.versa-pi-w` selects its own source plane, which reads the same
`COMMAND_CODE_API_KEY` as `command-code-api.versapro-own-oci`, and the pi pair's existing w
recipient. It is a third seat of the w role, after `opencode-go.versa-pi-w` and `opendesign.versa-pi-w`.

```text
dev-authoring/COMMAND_CODE_API_KEY + dev-authoring/VERSA_PI_W_AGE_RECIPIENT
→ author-dev-jev-api, `author --target commandcode.versa-pi-w`
→ ciphertexts/dev-commandcode.versa-pi-w.sops.yaml
→ ciphertext-only PR → accepted exact proposals revision
```

The selected literal workflow step receives only those two inputs. The envelope
contains exactly `COMMAND_CODE_API_KEY` plus SOPS metadata for one recipient. The
closed consumer target is
`{"repository":"roccho-dev/resources","host":"versa-pi-w","kind":"pi_auth_command"}`.
Authoring records target application and application runtime as `NOT_RUN`.

## OpenKodo (versa) authoring

`openkodo.versa-pi-w` is the key of one seat of versa's agents base. Only versa's w recipient opens it.

```text
dev-authoring/OPENKODO_API_KEY + dev-authoring/VERSA_PI_W_AGE_RECIPIENT
→ author-dev-jev-api, `author --target openkodo.versa-pi-w`
→ ciphertexts/dev-openkodo.versa-pi-w.sops.yaml
→ ciphertext-only PR → accepted exact proposals revision
```

The closed consumer target is `{"repository":"roccho-dev/resources","host":"versa-pi-w","kind":"pi_auth_command"}`.
Authoring records target application and application runtime as `NOT_RUN`.

## Record copy (versa): its bucket and key (roccho-dev/mono#998)

`record-copy.versa-pi-w` lets versa put its daily copy of the agents base's record in one private R2 bucket. The copy
runs as versa's uid `pi`, so it uses the pi pair's w recipient; it is not a seat.

```text
dev-projection/CLOUDFLARE_TOKEN_ISSUER + VERSA_STATE_PASSPHRASE + RECORD_COPY_PASSWORD
  + CLOUDFLARE_ACCOUNT_ID + VERSA_PI_W_AGE_RECIPIENT
→ project-dev-versa-tunnel, `issue: record-copy` (`record-copy`) applies providers/dev-record-copy
→ ciphertexts/dev-record-copy.versa-pi-w.sops.yaml on a handoff branch → its PR → accepted exact proposals revision
```

The root makes the bucket `versa-record-copy` and a token that reads, writes, lists and deletes that bucket's objects and
reaches nothing else. It has to delete, because old copies are forgotten; so whoever acts as versa's `pi` can also erase
every copy. The issuer can only make tokens, so the root also makes the token that makes the bucket: R2 has that permission for
a whole account only, so this one stays in the root's encrypted state and is given to nobody. No apply removes or
replaces the bucket (`prevent_destroy`).

The envelope's one field, `RECORD_COPY`, is the base64, on one line, of three lines: the restic password, the S3 access
key id (the token's id) and the S3 secret (the SHA-256 of its value). The S3 endpoint is
`https://<CLOUDFLARE_ACCOUNT_ID>.r2.cloudflarestorage.com`.

`RECORD_COPY_PASSWORD` is 16 to 200 printable characters without a space, and is kept in `dev-projection` alone (the User,
2026-12-26). Do not replace or delete it: without it nobody opens the copies, and another one does not open what is already there. A missing or
misshapen input stops the run at `gate`, before anything is made. A second run changes nothing on Cloudflare and seals the
same values again.

To change or repair a key, delete its token in Cloudflare (`versa-record-copy`, or `versa-record-copy-bucket` for the one
that makes the bucket) and dispatch again: the root makes a new one, and the envelope holds the first. Do not roll or
disable one: Cloudflare then refuses the value the state holds, and the run stops (`RECORD_COPY=RED: envs at key: refused`
for the first, RED at `apply` for the other) until the token is deleted.

The closed consumer target is `{"repository":"roccho-dev/resources","host":"versa-pi-w","kind":"pi_auth_command"}`.

## Jev VersaPro own OCI authoring

`jev-api.versapro-own-oci` selects the existing one-shot Jev source and the
VersaPro own OCI's existing public recipient. It does not reuse the OCI dev
ciphertext or another target's source key.

```text
dev-authoring/JEV_API_KEY + dev-authoring/VERSAPRO_OWN_OCI_AGE_RECIPIENT
→ author-dev-jev-api, `author --target jev-api.versapro-own-oci`
→ ciphertexts/dev-jev-api.versapro-own-oci.sops.yaml
→ ciphertext-only PR → accepted exact proposals revision
```

The selected literal workflow step receives only those two inputs. The OCI dev
recipient is not a fallback, and an unselected recipient never reaches SOPS.
The envelope contains exactly `JEV_API_KEY` plus SOPS metadata for one
recipient. The closed consumer target is
`{"repository":"roccho-dev/resources","host":"versapro-own-oci","kind":"process_env","secret_name":"JEV_API_KEY"}`.

This source binding adds no ciphertext, target deployment or model invocation.
Authoring, when manually dispatched, records target application and application
runtime as `NOT_RUN`. The OCI dev and GitHub Actions Jev bindings are retained.

## Dev rent tunnel flow (windows #14)

The rent OCI host runs `cloudflared` from a token file. envs owns only the step from the provider-issued Named Tunnel token to a ciphertext that exactly one target can open:

```text
dev-projection/RENT_CLOUDFLARE_API_TOKEN, RENT_CLOUDFLARE_ACCOUNT_ID, RENT_TUNNEL_ID, RENT_AGE_RECIPIENT
→ envs-effect rent-tunnel (the standalone entry; the workflow now runs rent-root below)
→ one bounded GET of the tunnel token (30 s, 64 KiB, no redirect, entry-owned CA bundle)
→ token in memory → sops stdin, SOPS_AGE_RECIPIENTS = the one target recipient
→ ciphertexts/dev-rent-tunnel.sops.yaml + dev.rent-tunnel ACTIVE
→ ciphertext handoff PR → merge to exact proposals SHA
```

- Inputs are declared, not valued: until the owner configures these `dev-projection` slots, the plane is `NOT_CONFIGURED` and every missing or malformed input is RED before any provider call. `RENT_AGE_RECIPIENT` is a single age recipient; a list is RED, and the ciphertext must name exactly that recipient and carry only `RENT_TUNNEL_TOKEN`.
- The token and the API token never enter argv, a log line, an error message, or the result JSON, and the adapter writes neither to Git. If either is already in a tracked file, the run is RED: the API token before the provider call, the tunnel token before SOPS or any write. The ciphertext is public and permanent in history; recovering from a leaked target identity means rotating the tunnel token, not deleting the file.
- `checks/test_rent_tunnel.py` proves the gates and failure cases with a fake provider and fake sops, and in `check` it runs the real locked sops with check-only `age-keygen` identities: the target identity decrypts, another identity and a tampered ciphertext are RED. `age` is a separate `check-age` output, and `check` proves it is absent from the provided artifact.

## Retired dev rent Access SSH probe (windows #14)

The disposable Access SSH probe (`dev.rent-access-probe`, its manual workflow, provider root, adapter entries and fake/real-ssh checks) is retired from source. It never became a current operation; its earlier runs and their exact-ID cleanup facts remain only in their own run history. Retirement neither deletes nor proves the absence of any provider resource it may have created; any such cleanup is a separate owner decision. `check` still asserts the closure `cloudflared` version and its service-token flags.

Not proven here, and not owned by envs: a real provider retrieval or dispatch of this workflow, the Cloudflare API token scope it needs, the target's age identity, applying the ciphertext on the target, the client credential, and unattended SSH. (Actions may not open the handoff pull request: the workflow pushes the branch and a person opens it.)

## Dev rent persistent Cloudflare root (windows #14-E)

`providers/dev-rent-cloudflare/main.tf` declares the persistent SSH path the rent will use: one named Tunnel (`config_src = "cloudflare"`) with its ingress, the DNS CNAME, a self-hosted Access application and a Service Auth (`non_identity`) policy for exactly one service token. It reuses the resource shape the disposable probe ran against the real provider, without its `create` gate, and pins the same standard provider (5.21.1). Its entrance — the one name and the origin behind it — is in the root's `locals`, in source and in one place; the account, zone and `service_token_duration` are required inputs with no default; nothing adopts, imports or moves an existing resource. A name bound by the caller instead would live in two places (this source and the apply's inputs), which is what the ingress read refuses.

It is applied only by `rent-root` under a separate effect grant: the manual `project-dev-rent-tunnel` workflow runs that one entry from the verified artifact, and nothing else plans or applies it. `check` initializes it without its backend and validates it with network access closed, and the repository check refuses the four things native validation accepts: a local (plaintext) backend instead of the locked native S3 backend, unenforced state or plan encryption, a credentials output that is not sensitive, and a service-token lifetime fixed in source. The output being sensitive does not keep the secrets out of state: the Tunnel token and the service-token secret are stored there, encrypted.

```text
dev-projection/RENT_CLOUDFLARE_API_TOKEN, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, RENT_STATE_PASSPHRASE,
  RENT_CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_ZONE_ID, RENT_SERVICE_TOKEN_DURATION,
  RENT_STATE_BUCKET, RENT_STATE_KEY, RENT_AGE_RECIPIENT, RENT_CLIENT_AGE_RECIPIENT
→ project-dev-rent-tunnel (manual dispatch on proposals only; hard-inactive) → envs-effect rent-root
→ the RENT_CLOUDFLARE_* slots reach OpenTofu only as CLOUDFLARE_API_TOKEN, TF_VAR_account_id and TF_VAR_zone_id
→ tofu init (-backend-config bucket and key; the R2 endpoint of RENT_CLOUDFLARE_ACCOUNT_ID) → tofu apply
   TF_ENCRYPTION is built from RENT_STATE_PASSPHRASE with the fixed key provider and method name k0
→ tofu output -json credentials, in memory → tunnel token sealed to RENT_AGE_RECIPIENT and the service token
   pair to RENT_CLIENT_AGE_RECIPIENT, both before any write
→ ciphertexts/dev-rent-tunnel.sops.yaml + ciphertexts/dev-rent-client.sops.yaml
   + dev.rent-tunnel, dev.rent-client and dev.rent-root ACTIVE → ciphertext handoff PR
```

- The same workflow's second job, `drift`, is the ingress read (R1): read-only, and on the daily schedule alone (the
  apply job runs the same read after its apply; see below). It reads the account's Access applications and the zone's DNS records
  with the Environment's existing token (no new Secret, and the passphrase is not mapped), takes an entrance to be a name
  with a self-hosted Access application or a record that is a CNAME to a tunnel, and compares both directions with the
  root's `locals`, the block the records and the rent applications are derived from. Every other record of the zone —
  whatever its type, and whatever its name: `_dmarc`, `x._domainkey`, MX, SRV, a wildcard, an uppercase or trailing-dot
  spelling — is not an entrance, is not compared, and is not a reason to refuse; a self-hosted application's host is the
  name (a path is not part of it), and a wildcard or underscore name that carries an entrance is compared as the world
  writes it, so it reads as published and not declared rather than stopping the read or vanishing from it. The zone it
  compares in is the suffix the declared names share (the design's unit of an entrance is a name the zone answers), so an
  Access application on another domain — a Worker's dev hostname — is named in `published.outside_the_zone` and not
  compared: no root of this zone can declare it, and a difference carrying it could never clear. A record of the zone that
  is outside that suffix refuses the read (`dns_zone`) instead of comparing names of two zones; that guard is one-way, so
  an application the read cannot place is named, never dropped, and the receipt's `not_read` says which case it cannot
  tell apart. The receipt (`envs.versaIngressDrift.v1`) names the declared names, the published ones, each entrance
  and the difference, and holds no token, account or zone identifier and no response body; it is kept as the run's
  artifact `envs-versa-ingress-<sha>`.
- The declared side is **both roots' `locals`** — versa's and rent's — because a name lives in one place in source and
  this read holds it to the zone; a tunnel's ingress is not read for the names, since a name in one place has nothing to
  be compared against in a config. One entrance is read further, **versa-base's edge** (the issues gate's [edge_drift]
  ③): its one ingress rule (the origin `service`, `originRequest.access.required`, `teamName`, and `audTag` equal to its
  Access application's audience), that application (exactly one, self-hosted, on `local.http`) and its policy (exactly
  one, `allow`, email rules only, no `require` or `exclude`) are compared with the versa root's own declaration of them.
  The receipt carries it as `edge` (`name`, `status`, `difference` in closed words such as `service` or `aud_tag`); a
  difference there makes the whole receipt RED, and the read changes nothing. Which emails the policy admits is not
  compared: they are bound at deployment from a Secret and are not in source. The run places are **after the apply** (one step at the end of the apply job, so a difference it
  leaves is RED in the run that made it, while neither the apply nor the handoff waits on it) and **daily** (the
  read-only job, `schedule` only). Nothing reads the zone before an apply: a name-changing apply always starts from a
  world that differs from its declaration, so a gate in front of it would stop the one change that clears the
  difference (the stage that drops `local.rent.oci` could never run). Both runs pass `--gate`, so a difference is RED.
- The receipt is written **in every case**, and its `status` says which: `GREEN` (no difference), `RED` (the difference's
  lines) or `REFUSED` — the read could not be made, and the names of what it lacks are there (`missing`, with a closed
  `reason` such as `access_apps_http_auth`), never their values. A reason is `<scope>_<reason>` from two closed sets
  (`declaration`, `token`, `access_apps`, `dns`, `tunnel`, `tunnel_config`, `access_policies`; `http_auth`, `http_not_found`, `http_rate`, `http_other`, `response`,
  `page_shape`, `moving`, `bound`, `row`, `shape`, `locals`, `derivation`, `missing`), so one word does not stand for ten
  checks: no record's name and nothing else about the world is in it.
- **The read's token is declared, issued and sealed, in a root of its own.** `providers/dev-zone-read-token/main.tf`
  declares a `cloudflare_api_token` (`versa-zone-read`) whose two policies are the endpoints the read actually takes and
  nothing that writes: `GET /accounts/{account}/access/apps` (and an application's policies) gets `Access: Apps and
  Policies Read` and the edge's `GET /accounts/{account}/cfd_tunnel` and its configuration get `Cloudflare Tunnel Read`,
  both scoped to the account, and `GET /zones/{zone}/dns_records` gets `DNS Read` scoped to the zone. Each group is chosen by name **and** scope
  (`Access: Apps and Policies Read` is in both tables), and a declaration that resolves no group stops at a precondition
  before anything is issued. It is a separate root from the versa root because its permission
  groups are resolved from the provider by name at plan time (a data source read), and the versa root is proved by a plan
  with the network closed; this root is planned and applied online by the issuing dispatch alone (`versa-zone-read-token`,
  `issue: zone-read` of `project-dev-versa-tunnel.yml`), and CI only validates it. Its own state path
  (`state/dev-zone-read-token.json`) sits on the same encrypted ref and passphrase as the versa root. After the apply, a
  refresh-only plan answers whether the token the API holds still has exactly the declared policies, and the entry seals
  it into `ciphertexts/dev-zone-read.sops.yaml` for the recipient named by `ZONE_READ_AGE_RECIPIENT`: one envelope, one
  recipient, read the way every envelope here is read (the recipient's metadata through the same `RECIPIENT_METADATA`,
  which is what the closure sops actually writes — the recipient is the second key of the age item, without a `-`) and
  with the key set, the one recipient and the absence of plaintext checked there. A refusal at the seal names its check
  (`token`, `live`, `recipient`, `sops`, `plaintext`, `metadata`), the way the gate names its input. `apply` is a no-op
  on a second dispatch, and the result's `token_source` says whether the value came from the state (`STATE`) or had to be
  taken from a replaced token (`REPLACED`). Before the envelope is written, the entry reads the read's own two GETs with the issued token: a scope too
  narrow fails closed there (`..._http_auth`), so the read never runs with a token that cannot do its job. The read opens
  the envelope with the Environment's `SOPS_AGE_KEY` and never maps an apply's token. A refusal
  at the entry's inputs says which input it was and one closed reason — `VERSA_ZONE_READ_TOKEN=RED: envs at gate:
  CLOUDFLARE_TOKEN_ISSUER missing`, with `missing`, `shape` (not the form its plane declares), `stored` (the value is in a
  tracked file) or `target` (a well-formed account that is not its binding's) — and carries no value, part of one or its
  length. A failure that is not about an input names the stage instead (`contracts`, `toolchain`).
  What remains hand-placed on Cloudflare's side is one root token whose only permission is
  the one that creates tokens: the User keeps it, and it is placed as `CLOUDFLARE_TOKEN_ISSUER` in `dev-projection` for the
  issuing dispatch, then removed — no token lives in an Environment between dispatches. `ZONE_READ_AGE_RECIPIENT` is a
  public age recipient, not a secret: it is the public half of the key the read opens the envelope with, so it appears in
  the `recipient:` line of any existing envelope that same key already opens, or the User derives it with
  `age-keygen -y` from the key. A different recipient is not a difference in the world: the read's decryption refuses and
  the receipt says `REFUSED` with a closed reason, never a wrong answer. While the envelope is absent, the
  read is `REFUSED` with `ciphertexts/dev-zone-read.sops.yaml` in `missing`, and R1 cannot be called true. The artifact
  step keeps the receipt when it exists and never fails for want of one (`No files were found` is not a red anyone can
  act on). Tests: `checks/test_versa_ingress_read.py` (both roots' declarations, today's world, the world that drops
  `local.rent.oci`, a refusal from the zone, and each missing input) and `checks/test_versa_root.py` (the closed plan of
  the versa root, and the validate-only reading of the token's root).

- Secrets reach only the OpenTofu and SOPS children, by environment; the root output exists only in captured process memory. No value enters argv, the outer log, the result JSON, a plain file, a PR or an artifact; a failure prints `RENT_ROOT=RED: <kind> at <stage>`, nothing else.
- `RENT_STATE_PASSPHRASE` must be 64 lowercase hex characters, the format `secrets.token_hex(32)` produces. That is a format check, not proof of strength or of a recoverable copy: the owner keeps its recovery custody, the name `k0` is fixed for the state's life, and rotation is not part of this entry.
- Failures: before the first write (init, apply, output, parse, either seal), existing ciphertext and plane-state files are unchanged. At or after a write, a filesystem, plane-update or validation failure can leave an unpublished partial diff; the run fails, no handoff branch is pushed and nothing is claimed. Nothing is cleaned up or rolled back, and a successful apply's provider resources and encrypted remote state stay as they are: no destroy, import, adoption or retry.
- `ACTIVE` records only that the envelopes were sealed (declared plane state); it does not prove that the Environment, the provider or the backend is configured.
- The handoff commit names the repository owner (roccho); the pushing actor is the workflow token and the commit is unsigned. **A handoff ends with its branch pushed and named** (`echo "handoff branch: …"`, the run's own `git push` reply also offers the compare URL): this repository does not let a workflow create a pull request (`can_approve_pull_request_reviews` is false), so the job asks for no `pull-requests` permission and runs no `gh`, and a person opens the pull request from the run — the same person who reads and merges it. The words for that pull request (title, body) are the comment above each handoff step. Before merge, the handoff's exact head must have successful `check` runs: a pull request opened by a person runs them without an approval, and a head that has none after reconciliation gets a separately authorized `check` dispatch on that branch, never both.
- `checks/test_rent_tunnel.py` proves the entry's routing, refusals, ordering, scoped environments, redaction and failure semantics with fakes; in `check` the closure `tofu` applies an encrypted schema-only fixture root whose synthetic credentials arrive only as `TF_VAR_credentials`, and the production sealer turns its real output into both envelopes with the real sops.

Not proven here: a real Cloudflare apply, the R2 backend's existence, ownership, locking and durability, the state key's recovery, real issued values, credential rotation, any dispatch or approval, and anything on a target. The existing owned bucket, a least-scoped principal, the backend credential, the state-key custody and each target's own age identity are owner prerequisites of the effect grant. The retired disposable R2 proof was design evidence only; a denied connection still needs provider Access evidence, and the exact Windows client, reboot and cutover are later windows #14/#8 gates.

## Dev rent placement (windows #14-E)

One G6I3 normal-user Access service credential serves every surface of the `windows-rent` alias; the rent gets only its Tunnel token. envs owns the projection, the envelopes and the target-run entrance; windows owns each slot's format, the client slot's writer and the consumer (windows PR #37).

```text
tofu output -json credentials (the persistent root's sensitive output) → stdin of `rent-client`
→ the service token pair, each one line of the windows slot rule → sops stdin, one recipient
   (dev-projection/RENT_CLIENT_AGE_RECIPIENT, the producer's declaration) → ciphertexts/dev-rent-client.sops.yaml
   + dev.rent-client ACTIVE

on the target, from the verified envs-placement-<sha> distribution (pinned official sops.exe 3.13.2, the locked
sops version, by its release digest; adapters/place.ps1; adapters/rent-receive.sh; this source's ciphertexts):
place.ps1 -Target client -Identity <the target's own age identity> -WindowsDist <verified windows-dist>
→ sops.exe stdout into memory → '<id>LF<secret>LF' on the stdin of win.ps1 -Mode RentAccess
place.ps1 -Target rent -Identity <identity> -RentImage ghcr.io/roccho-dev/windows-rent@sha256:<digest>
→ token on the stdin of a one-shot `wslc run --rm -i` of that exact image running rent-receive.sh
```

- The plaintext exists only in `place.ps1`'s memory and its private child pipes: never printed, logged, in argv, environment or a file. The writer's exit code is the only result; a refusal is one fixed line. `rent-receive.sh` uses only the image's own bash and coreutils, holds no quote or backslash so it travels as one argument, and replaces the slot rent-start checks (regular file, 0:0, mode 600, 1-4096 bytes, not blank) only while an existing one is exactly that owned shape; any other object is refused and kept, and the same value changes nothing. Both `/var/lib/rent` and `/var/lib/rent/cloudflared` must be real directories owned by uid 0 with no group or other write bit (rent-start lays the state root out 0:0 755; any such mode is accepted), so no other user can redirect or replace the slot. `place.ps1` reads each decrypted value into one fixed buffer of its bound (1024 per client line, 4096 for the token) plus a line break, stops sops beyond it, and discards every other child stream unread.
- `rent-client` projects only the service token pair from a root output given on stdin and never applies the root; `rent-root` above applies it and seals both envelopes. Until an envelope is sealed, its plane is `NOT_CONFIGURED`.
- `placement-gate` in `check` uses each platform's actual CI output from one run: `placement-artifact` builds the Windows distribution, `placement-author` seals synthetic values with the provided Linux artifact, `placement-windows` binds the exact published windows Release named in `contracts/provider-consumer.jsonl` (the tag names that commit; github-actions[bot] published it from a push run whose scope, build, Windows proof, rent image and publish jobs passed; every asset equals GitHub's digest; the ZIP equals its `.sha256`; `rent-image.json` names that source) and runs `place.ps1` in Windows PowerShell 5.1 into windows' own released `ReadRentAccessInput` and `Get-RentAccessProblem`, and `placement-rent` runs `rent-receive.sh` in the rent image that Release names, by digest, after the registry tag resolves to it. Until that Release exists the gate is RED, never assumed.
- Distribution to targets: after every `check` job of a canonical `proposals` push passes, `placement-publish`, the only job with `contents: write`, takes that run's exact `envs-placement-<sha>` directory, requires its closed member set (`SOURCE` naming the commit; `place.ps1`, `rent-receive.sh`, the license texts, the notice and every committed ciphertext byte-equal to the source, `ciphertexts/dev-rent-tunnel.sops.yaml` included; `sops.exe` by its pinned digest; `age-keygen.exe`), writes one ZIP with root members, checks every CRC and byte against the directory, and publishes exactly those bytes with their `.sha256` as Release `envs-placement-<sha>`, whose tag must resolve to that commit (not latest). Pull requests, `main` and manual dispatch never publish. A tag naming another commit, an existing Release with other bytes or uploader, or a failed read without a definite not-found stops the job with nothing created, replaced or retried. A target downloads `envs-placement.zip` without credentials, accepts it only when its size and SHA-256 equal that asset's GitHub digest (the trust anchor; the `.sha256` only has to agree) and its `SOURCE` names the expected commit, extracts it into an absent directory and runs `place.ps1` from there, as above.

Not proven here: the production `-Mode RentAccess` glue (G6I3 normal-user caller, ledger lock, owner-only write; the windows proof covers the writer functions), WSLC (Docker stands in for the receiver), the target identities and their bootstrap, real issuance or placement, Cloudflare acceptance and denial, no-browser behaviour, and packaged Windows Codex.

## Retired dev rent R2 state proof (windows #8/#14)

The disposable R2 state proof (`dev.rent-state-proof`, its manual workflow, bucket and backend roots, adapter entry, evidence parser and checks) is retired from source, and its parent token is no longer an input of any plane. Its earlier runs stay in their own run history only. Retirement deletes and proves nothing about provider buckets, objects or the parent and temporary credentials; old R2 credential and cleanup status remains a separate owner matter.

- History: the parent token ID was once registered as a variable, and as a variable its value was printed in the public step log (run 36797154456); that exposure remains part of the record. A 2026-10-15 audit observed it registered in `dev-rent-access-probe` as a Secret, not a Variable. That observation is not evidence of rotation, revocation or cleanup, and no rent or projection plane reads it.

## Dev versa Cloudflare root (roccho-dev/mono#495)

`providers/dev-versa-cloudflare/main.tf` declares versa's public paths: one named Tunnel (`config_src = "cloudflare"`)
with ingress `versa-ssh.roccho.com` → `ssh://127.0.0.1:22` and `versa-base.roccho.com` → `unix:/run/atlas-tunnel/tunnel.sock` (whose
`origin_request.access` requires the `roccho` team's JWT for that application's `aud`) and a 404 catch-all; a proxied
CNAME for each name; a self-hosted Access application for each; a Service Auth (`non_identity`) policy for exactly the
one `muse` service token on `versa-ssh`; and an `allow` policy on `versa-base` (the HTTP Access application and its
policy are both named `versa-base`) with one email include rule per entry of the `access_emails` list (the owner and
the people they invite, each admitted through SSO for read/write; Access ORs the rules), and beside it, at precedence
2, a Service Auth (`non_identity`) policy `versa-base-dots` for exactly the one `dots` service token (the Dots VM's,
#924 ②), and at precedence 3 `versa-base-muse` for exactly the one `tmp-muse` token, the one muse uses (the older
`muse` token is another one). The User made dots' token in the dashboard and placed its secret on the VM; like muse's,
both are inputs and never managed, so their secrets are in no state, envelope or log. Names, origins and the team
are source literals; the account, zone, email list and token lifetime are inputs. The root pins the same provider
(5.21.1) and is checked like the rent root: partial `backend "http" {}`, enforced state and plan encryption, a
sensitive `credentials` output and a token lifetime that is an input; `access_emails` is a sensitive `list(string)`
that refuses an empty list or entry.

The same Tunnel also carries rent's two SSH paths, with no connector on rent: `rent-oci.roccho.com` →
`ssh://rent.home.arpa:2224` and `rent-sandbox.roccho.com` → `ssh://rent.home.arpa:2223` (no `origin_request`),
each with a proxied CNAME and its own self-hosted Access application (`rent-oci`, `rent-sandbox`) that
shares the reusable `ssh` Service Auth policy, so the one `muse` token admits all three SSH names. `rent.home.arpa` is
declared in `/etc/hosts` by mono's `versapro.nix`, so no LAN address is in this repository. The six `dev-projection`
inputs below and the three-key handoff envelope are unchanged by these routes.

All four public names are one label directly under `roccho.com` of the form `<端末名>-<論理名>.roccho.com` (host, then
the entry's logical name; http or ssh is declared by the ingress, not the name): `versa-base` (http), `versa-ssh`,
`rent-oci` and `rent-sandbox` (ssh). No bare host name is published; the Tunnel itself keeps the connector name `versa`.

```text
dev-projection shared coordinate Variables: CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_ZONE_ID
+ dev-projection versa-only boundary: Secrets VERSA_STATE_PASSPHRASE, VERSA_ACCESS_EMAILS;
  Variables VERSA_SERVICE_TOKEN_DURATION, VERSA_HANDOFF_AGE_RECIPIENT + the job's GITHUB_TOKEN
→ project-dev-versa-tunnel (manual; one dispatch by roccho-dev on the accepted proposals SHA) → envs-effect versa-root
→ gate: each of the six declared names must be set and well-formed (no fallback name); CLOUDFLARE_ACCOUNT_ID,
   CLOUDFLARE_ZONE_ID, VERSA_SERVICE_TOKEN_DURATION → TF_VAR_account_id, TF_VAR_zone_id, TF_VAR_service_token_duration;
   VERSA_ACCESS_EMAILS (one email, or a comma/newline list) → TF_VAR_access_emails (JSON list, environment only)
→ the fleet's apply token from its token root's state (state/dev-fleet-token.json: tofu init and output only, no
   issuer), then GET verify and each route the fleet's resources use; a missing or refused token stops here
→ refs/heads/tofu-state created once if missing (one empty orphan commit, create-only push)
→ GET the account's service tokens: the ids of muse, dots and tmp-muse (exactly one each), as TF_VAR_muse_token_id,
   TF_VAR_dots_token_id and TF_VAR_tmp_muse_token_id
→ loopback terraform-backend-git (only it gets GITHUB_TOKEN) → tofu init -lock=true → tofu plan -out → tofu show -json
   → refuse a delete or a replace → tofu apply <that plan>
   state/dev-versa-cloudflare-v2.json on that ref, encrypted by TF_ENCRYPTION from VERSA_STATE_PASSPHRASE (k0);
   lock ref refs/heads/locks/state/dev-versa-cloudflare-v2.json while an operation holds it
→ tofu output -json credentials, in memory → VERSA_TUNNEL_TOKEN, MUSE_ACCESS_CLIENT_ID, MUSE_ACCESS_CLIENT_SECRET
   sealed to VERSA_HANDOFF_AGE_RECIPIENT → ciphertexts/dev-versa-cloudflare.sops.yaml + dev.versa-root ACTIVE
→ ciphertext handoff PR
```

The dispatch's `versa_root` choice is `plan` unless it names `apply`. The plan job is read-only on the repository and runs
`envs-effect versa-root --plan`: the same gate and inputs, `tofu init` and `tofu plan` with `-lock=false` and no state
ref made, then `tofu show -json`, and a receipt of each changed resource's address, actions and the path of each changed leaf
(`config.ingress[1].service`; `envs.versaRootPlan.v1`, `writes: NONE`), never a value. Nothing is applied, locked, pushed or sealed, and the plan
file is removed before the entry returns. The apply job runs only with `versa_root=apply`.

Neither job maps a Cloudflare secret. The versa root's resources are the fleet root's kinds, so both take the fleet's
apply token (declared in `providers/dev-fleet-token`, issued by the fleet's own dispatch while `CLOUDFLARE_TOKEN_ISSUER`
is placed) from that root's encrypted state with `VERSA_STATE_PASSPHRASE`, the passphrase both states already use; the
plan takes it with `-lock=false`. Before anything is planned or applied the token answers `verify` and each route the
fleet's resources use: a missing token, one issued for another declaration, or one a route refuses stops the run at
`token` or `cloudflare_<route>_<reason>`. Replacing or removing the fleet's token therefore stops the versa root too,
until the fleet's dispatch issues it again. That token can write: the plan's "writes nothing" is held by the code (no
apply, lock, ref or seal) and by the job's `contents: read`, not by the token's scope.

- Inputs: the account and zone are the environment's coordinates, so the root reads the Environment's shared
  `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_ZONE_ID` Variables; there are no `VERSA_`-prefixed copies of them. The service
  token lifetime is a per-token security policy, so it stays versa's own `VERSA_SERVICE_TOKEN_DURATION` Variable and is
  not promoted to a shared slot. Its kind is `duration_hours`: a whole number of hours (`[1-9][0-9]{1,5}h`), checked by
  that shape alone. A non-secret policy value is not scanned for in the tree, since an equal number elsewhere (the
  fleet's decided lifetime, a fixture) is not a leak. The state passphrase and the email list are versa's own
  Secrets, and the handoff recipient its own Variable, so the versa credential and storage boundary is not shared with
  Pages, Mail, the OpenCode Worker or rent. The workflow maps each name to itself only (`NAME: ${{ vars.NAME }}` or
  `${{ secrets.NAME }}`), never `A || B`, and the adapter reads only those names: an unset one is RED at `gate`.
- Upstream v0.1.12 answers a missing ref with 500 (`reference not found`) and an existing ref without the state with
  204, so the entry creates the ref only when `git ls-remote --exit-code` says it is absent, with
  `--force-with-lease=refs/heads/tofu-state:`; an existing ref is never moved. That push and the handoff use the
  checkout's workflow credential, which needs `contents: write`.
- `VERSA_ACCESS_EMAILS` holds one email, or several separated by commas or newlines (LF or CRLF); blanks around an
  entry are trimmed. At `gate`, before any child, an empty entry (a stray or trailing comma, a blank line, a trailing
  newline), an entry that is not one plain ASCII address (exactly one `@`, a non-empty local part, a domain of two or
  more labels, no blank or control character) or a case-insensitive duplicate is RED; the message names no entry. The
  root's `access_emails` variable is sensitive and its validation refuses an empty list or entry as well.
- The email list is a Secret, not a Variable: the public run log prints every step's Variables, and no address is
  written in source. The whole Secret and each of its emails on its own are RED before any child if they appear in a
  tracked file. Every Variable value is RED likewise; the account may equal the Workers target account already in
  source.
- Failure prints `VERSA_ROOT=RED: <kind> at <stage>` only (`gate`, `muse`, `dots`, `tmp-muse`, `state_ref`, `backend`, `init`,
  `plan`, `show`, `refuse`, `apply`, `output`, `seal`, `write`). A plan is admitted only when every change's actions are
  `no-op`, `read`, `create` or `update` (`VERSA_ACTIONS`): a delete or a replace is RED at `refuse`, and a refused plan
  prints its receipt (`refused` names the addresses) and `VERSA_ROOT_PLAN=RED: refused`, and exits 1. Before `write` no file changes. A held lock refuses at `apply`; nothing is unlocked, destroyed,
  imported by `tofu import` or retried. A rerun converges on the same state and reseals the envelope.
- Adopted (2026-12-21): the root's first state, `state/dev-versa-cloudflare.json` (2026-12-04), was sealed by a
  hand-run apply under a passphrase nobody holds. It stays on the `tofu-state` ref, retained and never read. The
  objects it recorded were adopted into `state/dev-versa-cloudflare-v2.json` on the same ref by import blocks the entry
  wrote in its scratch (envs#251–#256; apply run 50770245217, `ciphertext: KEPT`; the plan after it was empty), and the
  adopt's code was then removed. Rotating the muse token and the Tunnel token, whose old values are in the retained
  state of this public repository, encrypted, is a gate of its own.
- muse's service token is neither managed nor read by the root: provider 5.21.1 plans a secret version (schema
  default 1) on an adopted token that has none in state, which rotates its secret, and its data source failed the
  plan. The entry finds the token by name in the account's inventory (stage `muse`: exactly one, else `missing`,
  `ambiguous` or `identifier`) and passes its id as `TF_VAR_muse_token_id` (sensitive; never source, a log or the
  receipt). The credentials carry neither its client id nor its secret, so the apply is `KEPT`. The muse rotation
  gate declares it again, with `service_token_duration` (kept bound), and removes the input.
- A failed `tofu` step whose cause is otherwise `unknown` is named `diagnostic_<word>` when an error summary is
  one of `DIAGNOSTIC_WORDS` (matched whole, never printed).
- What the root keeps as the world has it (`lifecycle { ignore_changes }`, and nothing else, checked by
  `checks/repository.py`): the ssh policy's `include` list, which in the world also admits one undeclared service
  token besides muse's (the adopt read it in use within 7 days). Once the token's owner is known, one change declares
  or removes it and removes the ignore.
- The owner opens the envelope with the identity of `VERSA_HANDOFF_AGE_RECIPIENT` (`sops --decrypt --extract
  '["VERSA_TUNNEL_TOKEN"]'`, and the two `MUSE_ACCESS_*` keys) and places each value out of band.
- `checks/test_versa_root.py` proves the order, scoped environments, refusals and closed output with fakes, and the
  email list: one email and comma, LF and CRLF lists reach OpenTofu as one JSON list, and every malformed list or one
  invited email stored in a tracked file is RED at `gate`. In `check` it plans the versa root itself with the closure
  tofu and cloudflare/cloudflare 5.21.1, network closed, for one and several emails (one email include rule each; an
  empty list or entry refused by the variable), and runs the closure git, terraform-backend-git, tofu and sops against
  a loopback Git server: the missing ref created once, only `encrypted_data` anywhere in its history (no email either),
  the lock ref released, and the envelope opened only by its own throwaway identity.

Not proven here: a real Cloudflare apply, the token's scope, any dispatch, the handoff pull request's checks (a person
opens it from the run's branch), and placement or use on versa or muse.

## Effect toolchain

### Mail plan lifecycle

The Owner adopted [Mail M0 without persistent plans](https://github.com/roccho-dev/adrs/issues/578#issuecomment-6143250867).
The matching operating contract is [ops PR #535](https://github.com/roccho-org/ops/pull/535);
the helper pins its exact candidate commit/tree and unchanged native resources.
The manual Mail entry previews changes with native
`plan -input=false -lock=true -detailed-exitcode`, without `-out`.
An Owner-selected apply uses
`apply -input=false -lock=true -auto-approve -json`; OpenTofu re-plans the approved
fixed source and target at execution time. Approval concerns convergence to
that declaration, not byte equality with an earlier speculative plan.

There is no plan bucket/key, saved-plan show, R2 plan transfer or ETag gate.
The strict private `MAIL_CONFIG` now contains 13 explicit fields: account,
zone, literal alias, Gmail destination, priority, state bucket/key, verified
destination ID and four managed/preflight flags. `plan_bucket` and `plan_key`
are rejected. The existing four credential/passphrase slots remain separate.
The state backend, encryption, lock and recovery still require independent
qualification; this change does not migrate Mail state to a GitHub ref.

Native outputs remain private. A public result may expose only a non-secret
summary; an earlier CI diff never authorizes an apply or a retry. After an
approved apply, independently read the state/provider outcome and require
native no-op exit 0; exit 2, errors, timeout and unknown outcomes are unfinished.
Each fresh runner initializes the selected backend, then performs exactly
one preview or apply. Init failure prevents the operation; there is no
preview-to-apply chain or automatic retry. A preview delta is reported as
`DELTA`; its private native JSON capture yields only fixed resource labels,
action names and consistent add/change/remove counts. Native messages,
attributes, IDs and output values never enter that summary. Missing,
unrecognized or inconsistent inventory is `PREVIEW_UNPROVEN`, not permission
to apply. Its fixed rejection reason and finite native exit distinguish parser
rejection from native operation failure without exposing event payloads.
OpenTofu uses apply-style hooks for data-source reads during planning. Preview
accepts paired `action=read` hooks only for the two fixed verification data
sources, before the plan summary; resource mutation hooks remain rejected.
The supplied native toolchain checks this with a local synthetic data source.
No provider authentication, real state or mail setting is used by that fixture.
Apply success is only `APPLIED_UNVERIFIED`. A failed apply remains
`OPERATION_UNPROVEN`; its bounded private JSON capture may identify fixed resource
labels and numeric HTTP/API codes. Native diagnostic text, URLs and values are
discarded. Unsupported or malformed evidence yields `UNCLASSIFIED`, with the
failure/timeout exit retained. Init failures expose only the fixed init stage.
No failure summary authorizes a retry or recovers a discarded older capture.

`operate-dev-mail-routing` is manual and restricted to the exact canonical
SHA, `roccho-dev`, first attempt and serialized runs. Its closed operations
are `qualify`, `preview` and `apply`, defaulting to qualification.
Target data is never a dispatch input. It always selects the static
`dev-projection` Environment: `MAIL_CONFIG`, its Cloudflare token and
`MAIL_STATE_INPUTS`; it never reads the rent `RENT_*` or `AWS_*` slots.
The state-input Secret is one JSON object containing only `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` and the unchanged `RENT_STATE_PASSPHRASE`. Its exact
field/type/ASCII/passphrase checks precede private native composition.
The real age identity stays on the Owner's computer; Mail maps no private
age-key Secret and does not use the unrelated existing `SOPS_AGE_KEY`.

Qualification is a separate GET-only step with only target config/token.
It does not receive state inputs or enter crypto. Preview/apply consume the
state-input Secret in memory, copy the pinned Ops files to owner-only scratch,
and use the same-SHA provided effect artifact. Preflight precedes backend init;
init precedes exactly one native operation, with no saved plan or automatic
retry. The packed Secret does not reach native child environments; only the
selected backend/provider inputs do. Native streams remain private and are
never uploaded. No arguments or unsupported operations still return
`INACTIVE / NOT_RUN`, exit78 before reading protected input.

The one-time recovery operation, which once selected the former rent
Environment solely to seal its three state slots to the existing owner public
recipient, has completed and is retired with its `recipient` input, dynamic
Environment selector and upload step. The fixed
`ciphertexts/dev-mail-state.sops.json` remains a recovery copy, not a CI
decryption dependency. Local restoration with the Owner's existing identity
provides only the three necessary values for the projection Secret. Credential
entry and submission in the browser belong to the Owner. Private keys and the
unrelated projection identity are not replaced.

The adopted carrier came from canonical recovery run38511433848,
artifact11869414743. Exact ZIP digest/member bytes were independently
verified, archived under an owner-only ACL, and authenticated decryption to
private memory passed the three-field contract. Source adopts identical
encrypted bytes. No plaintext file or decrypted value/key hash was produced.
Shared age-key holders can open this backup. Structural Source checks reject
duplicate members, plaintext fields/comments, extra documents and alternative
key mechanisms; they do not replace authenticated recovery verification.

Before dispatch, establish the exact target/preflight, operation permissions
and state/lock access. Initial destination/DNS apply keeps the rule unmanaged.
After human Gmail verification and fresh ready/verified readback, a separate
rule apply preserves flags of already-owned resources. A later preview must
return no-op0, and actual delivery needs an independent test message. Input
recovery does not prove existing-state restoration, backend/lock access or
Mail delivery. Source merge does not register inputs or dispatch an operation.

`flake.nix` and `flake.lock` define the only toolchain for authoring and projection: Python, SOPS, Wrangler, Git, GitHub CLI and curl from the locked nixpkgs input, plus the `envs-effect` entry running this source's adapter. `.#effect-artifact` is that entry's complete store closure as one tar with an `ENTRY` pointer.

```text
check (secret-free)   nix build .#effect-artifact → upload envs-effect-<source sha>  # provided artifact
clean-start / effect  obtain by source SHA → verify digest → extract to /nix/store     # no checkout build, no Nix
                      envs-effect --root <checkout> toolchain | author | project        # store paths only
```

`check` checks out, builds, and names the artifact after the exact source commit (the PR head, never a merge ref), and Nix records that commit (`self.rev`) as the artifact's `SOURCE` and manifest `source`; GitHub records its artifact id (locator) and `sha256` digest. The consumer step, identical in `check`'s effect-shape and clean-start jobs and both effect workflows, resolves the one unexpired `envs-effect-<sha>` artifact, requires its producing run to be this repository's `check.yml` for that SHA and branch and either a successful `push` run or the current run, verifies the downloaded bytes against GitHub's digest, requires `SOURCE` to equal the SHA, and only then extracts it without installing Nix. The effect-shape job runs the provided entry over a checkout of the same commit with `--root`, exactly as the effect workflows do before secrets. Effect workflows resolve by the dispatched `github.sha`, so each `proposals` commit consumes the artifact its own post-merge `check` push run provided; no SHA is copied by hand. They record `envs-effect toolchain` before the secret-bearing step and then run only provided store paths; the repository check rejects any rebuild, Nix, other executable, absolute path, command chaining, or substitution there. The runner image (recorded as `ImageOS`/`ImageVersion`), its shell/curl/jq/coreutils/tar/unzip/sudo, and SHA-pinned Actions are the platform boundary; Nix is installed only by the producer.

The entry carries a manifest of its exact tools and nixpkgs lock; before SOPS or Wrangler starts, the adapter turns RED when that manifest is absent, outside the Nix store, differs from the data root's `flake.lock` or adapter, lacks a tool, or is not running on its own Python. `check` also proves Nix regenerates the committed `flake.lock` byte-for-byte, executes each closure tool (including Wrangler's `pages secret put|list --help`), and proves missing, altered, and mismatched artifacts RED in the clean-start job.

This is source and CI evidence only. It does not claim a real authoring or projection effect.

Normal apps/ops execution uses only target-native auth. It does not start or wait for envs, use envctl as a parent, decrypt SOPS, or receive an age identity.

## Checks

```text
python3 checks/repository.py
python3 checks/test_repository.py
python3 checks/test_jev_api.py                                        # --sops/--age-keygen in check: real OCI roundtrip
python3 checks/test_rent_tunnel.py
python3 checks/test_versa_root.py                                      # --tools/--age-keygen in check: real ref roundtrip
nix build .#effect-toolchain .#effect-artifact --no-update-lock-file   # check workflow, toolchain job
nix build .#check-age --no-update-lock-file                             # check-only, real SOPS roundtrip
```

The repository oracle calculates accepted structure and state. Its tests deliberately create invalid states and require RED rather than repeating only happy-path execution.

### GitHub-ref transition: inspect only (caller-gated)

The `dev.rent-root` apply/handoff job stays **source-hard-inactive at its job
admission guard** (`false && roccho-org/envs && proposals`), before any
Environment secret, artifact/child, native apply, ciphertext write or Git/PR
handoff. All other five effect workflows and the independent R2 state proof
retain their prior source and ownership.

A separate `inspect` job in the same workflow runs the bounded, read-only
`envs-effect rent-root-inspect` entry, and only when its caller gate holds before
the Environment: repository `roccho-org/envs` (id 1391871347), ref
`refs/heads/proposals`, a `workflow_dispatch` whose `expected_source_sha` input
equals the dispatched SHA, the first run attempt, and actor and triggering actor
`roccho-dev` (id 40359643). Its job permissions are repository read only. The
source cannot bound how often it is dispatched: one dispatch per explicit
operator grant is an operator rule, not something this source enforces.

The entry classifies the old R2 S3 state and its lock PRESENT/ABSENT from HEAD
observations, pulls the native encrypted state into memory only when it is
present and unlocked, and counts the Cloudflare world with GET-only finite pages;
an unanswerable read is RED at its stage. Its receipt carries that
classification, the state's lineage and serial and the counts, with
**NOT_PROVEN** world/state equivalence. The runner prints each step's env in the
public job log: the four Secrets are masked there, while the nine non-sensitive
configuration variables appear in plain text. The entry itself prints only the
closed receipt, or a closed failure kind and stage. CI simulates the read path
with fixture tools; it never performs real inspection. No key/ref/backend
migration, provider apply, transport or credential change is authorized by this
source.

The effect toolchain carries the same pinned upstream `terraform-backend-git`
v0.1.12 release binary as windows `infra/git-state` (manifest tool
`terraform_backend_git`). Building the toolchain runs only its `--help` and
requires the loopback `--address` flag.

`providers/dev-rent-cloudflare/main.tf` now declares only a partial standard
`backend "http" {}`; resources, providers and enforced encryption are
unchanged. Its state location is the `state_backend` of `dev.rent-root` in
`contracts/environments.jsonl`: repository `roccho-org/envs` (stable id
1391871347), ref `refs/heads/tofu-state`, state `state/dev-rent-cloudflare.json`
and the upstream lock ref `refs/heads/locks/state/dev-rent-cloudflare.json`.
For one operation a transient loopback `terraform-backend-git` child serves that
ref; only that child receives the workflow's ref principal (`GITHUB_TOKEN`),
with the fixed non-secret `GIT_USERNAME=x-access-token` that upstream v0.1.12
HTTPS authentication requires beside a token.
The rent-root flow above, with `-backend-config` bucket and key, is the
**former R2 S3 era**: that apply (`rent-root`) is now closed in source.

Two future entries are composed but closed in source:
`envs-effect rent-root-migrate` (standard `tofu init -migrate-state` from the
former S3 backend, read through a source-declared legacy root, onto the empty
GitHub ref, holding both locks; it requires the same lineage and resources and
at most one serial step, and retains the former object) and
`envs-effect rent-root-plan` (the unchanged root planned against the existing
GitHub-ref state must be empty; any change refuses, nothing is applied or
saved). `rent-root`, `rent-root-migrate` and `rent-root-plan` each refuse at
`source_guard` before any contract, tool, secret or child.
No workflow selects migrate or plan yet; activation, real transport,
custody and every live effect need their own later phase grants.

## Family calendar Cloudflare Pages (bounded exception)

The static product bytes are owned by `roccho-dev/apps/packages/calendar/src`. This repo owns only one explicitly authorized provider upload of an exact, CI-green apps source to the fixed `roccho-family-calendar-2026` Direct Upload Pages project. `dev-projection` supplies its existing `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` to a single bounded effect step. No secret is transferred to apps, no Pages secret is projected into the browser, and this is not a generic deployment platform.

On [envs Issue #69](https://github.com/roccho-org/envs/issues/69), the existing `roccho-dev` principal comments `/deploy-calendar <40-character apps SHA>`. The comment becomes data for a strict validator; envs only fetches that commit after its `calendar acceptance` and `nix-check` runs are both success. It uses the envs exact-commit Nix toolchain artifact, deploys only the two static files to Pages, and accepts completion only after public byte-for-byte readback of both. A failure never represents success. All data in `events.jsonl` is public. The provider secret scope must independently include `Pages Write` (a working zone read alone does not prove it).


## Pi Worker OpenCode key projection

The selected `opencode-go.pi-worker` binding reuses the existing author/project pipeline.
It reads `dev-authoring/OPENCODE_API_KEY` and the existing `SOPS_AGE_RECIPIENTS` only in its literal author step,
then hands public SOPS ciphertext to the separate `dev.pi-opencode-projection` plane on existing `dev-projection`.
Only existing `PI_CLOUDFLARE_API_TOKEN`, `SOPS_AGE_KEY` and the declared account reach that projection.
No OCI recipient, generic Cloudflare principal, org-secret widening or host plaintext copy is a fallback.
The existing Worker is checked before decryption; the shared native-provider PUT cannot create a missing Worker.
A strict OPENCODE-only payload is required before write, followed by name-only Wrangler readback.
The separate receipt and plane become ACTIVE only after actual projection; name presence is not model entitlement.
Legacy Jev authoring/projection inputs, target semantics and NOT_CONFIGURED states remain separate.

```mermaid
flowchart TB
  Source["🔐 Existing dev-authoring key"] --> Author["📦 Existing SOPS authoring · exact configured recipients"]
  Author --> Cipher["🧾 Reviewed ciphertext-only PR"]
  Cipher --> Project["☁️ Existing pi preflight · limited principal · SOPS decrypt"]
  Project --> Secret["🗝️ Native Worker secret · exact name readback"]
  Secret --> Receipt["📋 Projection receipt · inference NOT_RUN"]
  Receipt --> Runtime["🧪 Independent actual Pi→Jev→recreated-conversation proof"]
  Project -->|mismatch or UNKNOWN| Stop["🛑 No fallback · no automatic resend"]
```

The `opencode-runtime` selector resolves accepted Ops #631 from its actual merge,
checks canonical source/CI and its distinct `pi-opencode-runtime` artifact, and
requires the canonical target projection receipt before deployment. It reuses the
existing Wrangler recovery body. API mode receives no authoring OpenCode key or
Jev key from the deployment Environment and performs no secret write; both names
must already be bound on the existing Worker. Final current/code/namespace/owner
and privacy guards still apply. This registration/deployment evidence is separate
from successful inference. The API proof disconnects its owner socket without
keepalives or probes, then requires a new DO and exact neutral recall; its native
operator retains only nonsecret expected data in memory within one process.


### Explicit PAYG recovery after the first rejected Go request

`opencode-credit-runtime` admits the separate accepted Ops PAYG recovery artifact.
It uses the existing built-in `opencode` provider, current general Responses base,
same GPT 6 Luna model and already-registered key. The historical
`opencode-go.pi-worker` ciphertext/receipt identifier records key delivery; it is
not evidence of a Go subscription. No key reauthoring, projection or secret write
occurs during this correction. Existing Go, OAuth, screen and diagnostic scopes
retain their own admission paths.

The failed first model admission remains consumed in the same session and
conversation. Explicit manual recovery requires its unique settled 403 history
and no pending work before a new prompt. The cumulative cap is four: historical
failure one, new code review and Jev consumption two/three, actual new DO and
same-conversation neutral exact recall four. This is one authorized operator
invocation, not a durable retry service; crash/UNKNOWN never automatically rearms.
Actual inference success still requires independent live evidence.

```mermaid
flowchart TB
  Key["🔐 Existing projected key · unchanged custody"] --> Pi["☁️ Same Worker · explicit PAYG provider"]
  Pi <--> Model["🧠 GPT 6 Luna · general Responses"]
  Pi <--> Jev["⚡ One typed judgment"]
  Pi <--> History["💾 Same conversation · failed admission retained"]
  History --> Recall["♻️ Actual new DO · exact neutral recall"]
```
