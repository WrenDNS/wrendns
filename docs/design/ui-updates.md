# Updates from the UI: a root helper on each native node and one cluster rollout — design

Status: design only, Proposed in ADR-1124; milestone M43 in `spec/10` (T43.1 to T43.8); requirements OPS-903, OPS-904, CLU-902 and API-910 in `spec/01`. The owner's request (2026-11-29): "we need a way to apply the updates from the ui. Currently it tells you an update is available and to run a sudo command. We need to be able to see an update button that upgrades the cluster." The owner's four decisions of the same day bind this design (section 2). Everything the owner has not decided is listed in section 13 with a recommendation.

Revised on 2026-11-29 after a security review and a form review (section 14 lists what changed and the two findings not taken). ADR-1123, M42, CLU-901 and API-907 to API-909 belong to the device link (merged on `main`); OPS-902 is reserved by T36.12 and API-906 by the companion plugins design, so this design uses the next free numbers.

Every statement about today's code below was checked on `origin/main` at `7d2e9439` (the code is the same as at `0c0c0e7f`). Line numbers are from that commit.

## 1. What exists today

### The command (ADR-038)

- `wrendns self-update` (`crates/wrendns/src/selfupdate.rs`) reads `SHA256SUMS` and `SHA256SUMS.minisig` from the channel's release (`base_url`, `selfupdate.rs:68-73`), verifies the signature with the release key built into the binary (`RELEASE_KEY`, `selfupdate.rs:19`; `verify_signature`, `:152-159`), and compares this binary's SHA-256 with the release's (`:126-130`). It does **not** compare versions: whatever release differs is installed, so `sudo wrendns self-update` on an edge node with no `--channel edge` installs the latest stable build, even if it is older (the flag defaults to `stable`, `crates/wrendns/src/main.rs:418-421`).
- The install (`install`, `selfupdate.rs:185-215`) creates `.wrendns.new` beside the binary with `File::create` (which follows an existing link), makes it executable, test-runs `--version` **as root**, removes `wrendns.old` and then links the current binary to that name (two separate steps, `:209-212`), and renames the new file over the binary. `--restart` runs `systemctl` found by name (`scrubbed("systemctl")`, `:101`). Containers are refused (`in_container`, `:75-79`). `Options.base_url` and `Options.exe` exist for the tests only; the CLI never sets them (`main.rs:1719-1725`).
- Tests (`selfupdate_tests.rs`) use the fixtures in `crates/wrendns/testdata/selfupdate` (a throwaway key, `test.pub`, and `make.py`).

### The daily check (ADR-046)

- `crates/wrendns/src/updates.rs` fetches the channel's signed `releases.json` once a day and compares versions (`compare`, `updates.rs:58-65`; an edge build sorts by run number, a release after its edge builds). The channel is the one **stamped into the build** (`build_info::CHANNEL`, `updates.rs:37`), not a setting. `[updates] index_url` overrides the URL, still verified with the built-in key (`updates.rs:31-42`); it is a credential field (a password in the URL is redacted, `crates/wrendns-config/src/credentials.rs:96`).
- The index today has `channel`, `version`, `commit`, `date`, `notes` and per-target `assets` (`deploy/release/index.py`). It does not yet carry "the oldest version it can upgrade from" that ADR-046 describes.
- `how()` (`updates.rs:67-88`) writes the step the panel shows: for a native install, `sudo wrendns self-update --restart` (with `--channel edge` on edge).
- `[updates]` is a node-managed kind since ADR-1006 (`PUT`/`DELETE /api/v1/updates-settings/{node}`, admin-only, applied at the next start). Every configuration key can also be set from the environment (`WRENDNS_UPDATES_FROM_UI` and the like, `crates/wrendns-config/src/env.rs:95-125`).

### The service (ADR-038)

`deploy/systemd/wrendns.service`: `User=wrendns` (line 10), `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` (31), `NoNewPrivileges=yes` (32), `StateDirectory=wrendns` (35), `ProtectSystem=strict` (37), `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` (58). The node cannot write its own binary, cannot gain a capability, and cannot write anywhere but its data directory. The install prefix is `WRENDNS_PREFIX` (default `/usr/local`, `deploy/systemd/install.sh:39`), and `install.sh` keeps the `ExecStart` of a migrated unit, so a unit may run another `-c` path.

**What the node user can write today** (the boundary of section 4): `/var/lib/wrendns` and everything under it (`state.db` with the node-managed and guarded entries, the cluster directory, the secrets key, the query log), its private `/tmp`, and nothing else. `/etc/wrendns/wrendns.toml` is `root:wrendns 0640` in a `root:wrendns 0750` directory (`install.sh:523-529`): the node reads it and cannot write it. The binary is `root 0755` in `$PREFIX/bin` (`install.sh:498-499`). Settings an admin changes in the UI (`[updates]` included) live in `state.db`, so they are node-writable; a value that arrives in the node-managed blob was written by the primary, another node process.

### The UI

The panel is **Settings → System → Version and updates** (`ui/src/pages/Settings.svelte:1043-1075`): the build, the status, **Check now** (admins), and `info.update.how` as text. The Cluster page lists every node's version (`ui/src/pages/Cluster.svelte:578`). Nothing installs.

### Guarded actions, the pieces this design reuses

- **The guard.** `require_admin_session` (`crates/wrendns-api/src/guarded_api.rs:76-104`): agent tokens 403 `agent_not_allowed`, other tokens and Basic 403 `reauth_required`, non-admins 403, a wall display 403. `Auth::recent_sign_in` (`crates/wrendns-api/src/auth/mod.rs:890-910`, `RECENT_SIGN_IN_SECS = 600` at `:95`): a session signed in within the last 10 minutes. The UI's `GuardedChange.svelte` asks for the password, and an authenticator code when the account has TOTP (`needTotp`, `ui/src/lib/components/GuardedChange.svelte:62-63, 170`), and signs in again. The node's OIDC code sends PKCE but neither `prompt` nor `max_age` (`crates/wrendns-api/src/auth/oidc.rs:505-506`).
- **Users across the cluster** (ADR-045, T9.1): users and their password hashes made on the primary work on every node.
- **Actions.** The guarded registry has `Mode::Action` rows (`crates/wrendns-config/src/guarded.rs:28`), such as "Restart now" (ADR-956 §4a).
- **Maintenance** (ADR-118): `maint.set` RPC over the cluster channel (`crates/wrendns/src/maintenance.rs:36`), taken from any full member (`crates/wrendns/src/federated.rs:545-555`), a request older than 30 s dropped, the primary's hand-over with a 60 s limit.
- **Staged rollouts** (ADR-116): the guard read from heartbeats (readiness, apply errors, probe failures, the SERVFAIL share), `bake_secs`, `rollout_failed`, `rollout_status` for MCP. A replica's `rollout.call` is taken by the primary from any non-ephemeral peer, with the `by` string the peer sends (`crates/wrendns/src/rollout/surface.rs:435-475`). This design does **not** copy that pattern for anything that restarts a node (6.1).
- **Drills** (CLU-014): preconditions refuse a drill when no other node can answer. Section 6.5 applies the same rule to every restart.
- **The compatibility gate** (`crates/wrendns-cluster/src/gate.rs`): a feature waits until every member's build announces it.

### Decisions that touch this

ADR-038 (assets, signing, self-update), ADR-045 (users on every node), ADR-046 ("the UI never self-updates a node"), ADR-059 and CLU-010 (N and N−1, the protocol window), ADR-116, ADR-118, ADR-1006 (`[updates]` node-managed), ADR-1062 (the key manifest), ADR-1066 (opt-in managed updates: a root `wrendns-update` helper unit, the order, `.prev`; Accepted, not built; T36.19).

## 2. The owner's decisions this design follows (2026-11-29, by question)

- **D1 Trust.** A click may install any release that today's `sudo wrendns self-update` would install: the release key's signature and the built-in checks. Not the two signatures and the 24-hour release log of ADR-1066 (that bar stays for unattended managed updates). Edge builds included.
- **D2 Default.** A small root helper unit replaces the binary; it only installs a verified, newer WrenDNS release. It is installed by one last root step (the next `sudo wrendns self-update`, or `install.sh`). Once present, the button is on by default for native installs; `[updates] from_ui = false` turns it off. Container and Helm installs keep today's instructions.
- **D3 Who.** Administrators only, re-entering the password at the click (a guarded action). Never agents or API tokens: they get the plan only. On the LAN and, later, through the cloud's remote UI under the same rule.
- **D4 Scope.** One click updates the whole cluster in order: replicas one at a time, then the primary last after it hands its role over; each node comes back healthy before the next starts; a node that fails is put back on its previous binary and the rollout stops. Progress on the Cluster page; a per-node Retry.

## 3. Overview

```
 browser (admin, password)                     primary                          each native node
 ─────────────────────────                     ───────                          ────────────────
 Update  ──plan──▶  POST /updates/plan  ──▶ the plan (order, skips,
                                             the safety check)
         ──start─▶  POST /updates/rollout ─▶ checks the password itself;
                    (password, TOTP)          rollout record (replicated
                                              in heartbeats, stamped)
                                              │ update.step (cluster RPC,   ──▶ node: sender is the
                                              │ sender = lease holder)          lease holder? record
                                              │                                 names me? nobody else
                                              │                                 mid-job? then connects
                                              │                                 to its helper socket:
                                              │                                 {"op":"install","expect":V}
                                              │                                        │
                                              │                     root helper (wrendns-update@)
                                              │                     a child as wrendns-upd fetches;
                                              │                     root verifies the raw bytes,
                                              │                     stages, swaps, keeps .prev,
                                              │                     restarts wrendns, waits "ready"
                                              │                     job socket, run by .prev:
                                              │                     ready, commit, restore, extend
                                              │◀── heartbeats (version, update state) ──┘
                                              guard + bake → next node … primary hands over, last
```

One helper and one order serve both this feature and ADR-1066. ADR-1066 later adds only its own trigger (the primary inside a maintenance window, from a hint) and its stricter trust bar (section 11).

## 4. The helper and its trigger

### 4.1 The mechanism: socket-activated root units

Six units, embedded in the binary and written only by root (7.1):

| Unit | What it is |
|---|---|
| `wrendns-update.socket` | `/run/wrendns-update.sock`, `SocketUser=root`, `SocketGroup=wrendns`, `SocketMode=0660`, `Accept=yes`, `MaxConnections=4`. Starts one `wrendns-update@.service` per connection. |
| `wrendns-update@.service` | Runs `$PREFIX/bin/wrendns update-helper serve` as root with the connection as standard input and output. Takes `install` and `status`. |
| `wrendns-update-job.socket` | `/run/wrendns-update-job.sock`, the same ownership and limits. Starts one `wrendns-update-job@.service` per connection. |
| `wrendns-update-job@.service` | Runs `$PREFIX/bin/wrendns.prev update-helper serve-job`: **the previous binary**, which is the code that started the open job (4.7). Takes `ready`, `commit`, `restore` and `extend`. With no open job it answers `no_job`. |
| `wrendns-update-recover.service` | A root oneshot, `ConditionPathExists=/var/lib/wrendns-update/private/swapped`, running `$PREFIX/bin/wrendns.prev update-helper recover`. |
| `wrendns-update-recover.timer` | `OnBootSec=30s`, `OnUnitInactiveSec=60s`: at boot and every minute; the condition makes it a no-op when no job is past its swap. |

The node needs no new permission: its unit already allows `AF_UNIX`, and connecting to a socket does not need a writable file system (journald's socket works the same way under `ProtectSystem=strict`; T43.2's test proves it on a real systemd).

The helper checks the peer with `SO_PEERCRED`: only the `wrendns` user's uid is served; anything else is closed with no answer. Root does not use the sockets: `wrendns update-helper status|install|remove|disable|enable|recover` and `wrendns self-update` act in their own process, under the same lock and journal (4.7), so a full socket never starves an operator.

**The trigger limit is not the rate control.** When a socket unit reaches systemd's trigger limit it fails and stops listening until root restarts it; a node that opens many connections could then switch off updates, restores included. Both sockets set `TriggerLimitIntervalSec=10s` and `TriggerLimitBurst=1000`, far above what `MaxConnections=4` and the helper's own refusals allow a well-behaved node, and the rate control is the helper's (4.5), which refuses before any work. A socket that fails anyway is reported: the node sees its connection refused and raises the health note `update_helper_unreachable` with the root command (`sudo systemctl restart wrendns-update.socket wrendns-update-job.socket`), and `update-helper status` says so. Whether systemd counts connections it refuses at `MaxConnections` toward the trigger limit is checked on a real systemd in T43.2, which sets the final numbers.

**Alternatives refused:**
- *A path unit on a request file* (`PathChanged=` on a file the node writes). The node would need a writable path outside its data directory (or the helper would watch a directory the node owns), which opens symlink and hard-link games, a request the node can rewrite while the helper reads it, and a directory the node can fill. A socket carries one bounded message with the sender's identity, and leaves nothing behind for the node to tamper with.
- *polkit* (a rule letting `wrendns` start a unit). It needs `polkitd`, which minimal Pi images lack, its rules are JavaScript, and the granted action ("start this unit") carries no argument the helper can bound.
- *sudo with a rule for the node user.* `NoNewPrivileges=yes` stops a setuid program in the node's unit, and a sudoers line is a second root policy to keep correct.
- *A long-running root daemon.* Root code running all the time for an action taken a few times a month; socket activation runs it only while there is work.
- *The node replacing its own binary* (write access to `$PREFIX/bin`, or a capability). A compromised node could then install anything.
- *One socket served by the current binary for every verb.* After the swap the current binary is the release under judgment; a release with a broken helper could then not be restored from the UI (4.7).

### 4.2 What crosses the boundary

One line of JSON, at most 512 bytes, read with a 5-second timeout; anything longer, slower, not UTF-8, or with an unknown field is refused (`bad_request`). The verbs:

| Socket | Request | Meaning | What the helper trusts from it |
|---|---|---|---|
| main | `{"op":"install","expect":"1.4.0"}` | "Act now: install the newest release of my channel, if it is `expect`." | Only that it was asked, and the version string to compare with what it finds itself (strict semver plus `-edge.N`, at most 40 characters; anything that does not parse is `bad_request`). |
| main | `{"op":"status"}` | Read the status (also readable as a file). | Nothing. |
| job | `{"op":"ready","job":"<id>"}` | "The node you just started is serving." | Only as a signal to stop waiting; the helper also checks the unit's state itself (4.6). |
| job | `{"op":"commit","job":"<id>"}` | "The cluster's guard passed; end the probation." | Nothing beyond ending the probation of that job. |
| job | `{"op":"restore","job":"<id>"}` | "The guard failed; put the previous binary back." | Accepted only during that job's probation, after the hash checks of 4.7. |
| job | `{"op":"extend","job":"<id>"}` | "A new primary bakes this step again; keep the probation open." | Extends the probation by at most 90 minutes, never past 3 hours from the start check (4.7). |

The answer is one line: `accepted` with a job ID, or a refusal code (4.5). The request carries no URL, no key, no channel, no path, no asset name and no hash.

### 4.3 What the helper reads, and from where

- **The binary it runs as** is `$PREFIX/bin/wrendns` (the unit's `ExecStart`, written by root), so its code, its release key and its channel are the root-owned binary's own: the key built into it (`RELEASE_KEY`), the channel stamped into it at build time (`build_info::CHANNEL`: `stable` or `edge`; a `dev` build refuses every install), and the **version stamped into it**, which is the "running version" every check compares with. A version the node reports is never used, and a stamp or index version that does not parse refuses the install (`bad_version`).
- **systemd's own view of `wrendns.service`**, read as root (`systemctl show wrendns.service -p ExecStart -p Environment -p EnvironmentFiles -p User`): the unit definition is root's. From it the helper takes the configuration path (`-c` or `--config` in `ExecStart`, default `/etc/wrendns/wrendns.toml`) and any `WRENDNS_UPDATES_FROM_UI` or `WRENDNS_UPDATES_INDEX_URL` set in `Environment=`. A unit whose `ExecStart` runs another binary than the helper's own path is refused (`unit_mismatch`): the helper would replace a file the service does not run. An `EnvironmentFile=` is read under the same rules as the configuration file below.
- **The configuration file, read directly** and only for two keys: `[updates] from_ui` and `[updates] index_url` (a mirror for air-gapped sites, still verified with the built-in key; `https` only, anything else is `config_untrusted`). It is opened with `O_NOFOLLOW`, and the opened descriptors of the file and of each directory from `/` down are checked with `fstat`: owned by root, not writable by group or others, not a link. **It fails closed:** a file that exists but fails that check, cannot be read, or does not parse makes the helper refuse every install with `config_untrusted` (it still serves `status` and every job verb). Only a missing file means the defaults. The helper reads no environment of its own (its unit sets none and the reader ignores `WRENDNS_*` there), no `state.db`, no node-managed entry, nothing under `/var/lib/wrendns`.
- **A root-only off switch,** `/var/lib/wrendns-update/disabled`, written by `sudo wrendns update-helper disable` and removed by `enable`. The helper always reads it, whatever the configuration file says.
- **Its own state,** `/var/lib/wrendns-update/` (the units' `StateDirectory`, root `0755`): only `status.json` (root `0644`) and `disabled` are in it directly; the lock, the job journal, the probation record, the rate counters and the installed units version are in `private/`, root `0700` (4.8).

`disabled` (4.5) holds when any of these says off: the marker, `from_ui = false` in the file, or `WRENDNS_UPDATES_FROM_UI` false in the unit's environment. The **UI switch** (8.4) is stored in `state.db`, which the helper never reads; the node and the primary honour it (6.1, 6.3), but it is not a lock against a compromised node. The UI says so.

### 4.4 What the index gains

`deploy/release/index.py` adds three signed fields (T43.1): `upgrade_from` (the oldest version that may upgrade straight to this one; absent means no limit, as today), `protocol` (the cluster protocol this build speaks, for the plan's CLU-010 check, section 6.8) and `units` (the helper-units version this build needs, section 7.3). Older nodes ignore unknown fields (serde's default); an index without them is read as "no limit, protocol unknown, units 1".

### 4.5 What the helper refuses, and in which order

Each refusal is a code in the answer, in `status.json` and in the helper's journal line. The checks that need no network come **first**, and every `install` request counts toward the request limit whether it is refused or not:

1. Before anything else: `rate_limited` (more than one `install` request in 60 s or more than 30 in 24 hours, counted from the root-owned counters, which are written and `fsync`ed before the request is looked at further), `busy` (the lock is held, or a job is open: started and not committed, restored or failed), `disabled` (4.3), `config_untrusted` (4.3), `unit_mismatch`, `unsafe_prefix` (4.6), `state_unwritable` (4.8), `not_native` (no `wrendns.service`, or the binary runs in a container), `units_outdated` for the installed units against the binary's own.
2. Then the job limit: `rate_limited` also when more than 6 jobs started in a rolling 24 hours or the last one started less than 10 minutes ago (restores and commits don't count).
3. Only then the network, in the unprivileged child (4.9): the index and its signature. After the signature is verified over the raw bytes: `bad_signature`, `channel_mismatch` (the index's signed `channel` is not the binary's own; a stable node is never moved to edge by a request or a file; switching channel stays a root command), `not_newer` (the index's version is not above the binary's stamp; equal means up to date: nothing is installed and nothing restarts), `expect_mismatch` (shown as `index_moved`: the index's version is not the `expect` the request carried), `too_old` (the stamp is below the index's `upgrade_from`), `units_outdated` (the release needs a units version above the installed one, 7.3), `no_asset` (no asset for this target), `bad_version`.
4. The asset: `too_large` (above 128 MiB, as today), `no_space` (less free space beside the binary than twice the asset's size plus 64 MiB), `bad_hash`, `wont_run` (the test run fails or exceeds its time), `version_mismatch` (the downloaded binary's `--version` does not report the index's version and commit).

`disabled` refuses only `install`: `status` and every job verb are still served, so an open probation can still end, and an operator's `sudo wrendns self-update` is unaffected. Once ADR-1066 is built, an `install` that meets the managed bar is served while disabled by file (section 11).

### 4.6 The install, the restart and the start check

0. **The prefix check,** at `update-helper install` and at every `install` request: `$PREFIX/bin` and each directory above it, the binary and `wrendns.prev` are owned by root and not writable by group or others; otherwise `unsafe_prefix`. `systemctl` is run by absolute path from a fixed list (`/usr/bin/systemctl`, `/bin/systemctl`), never found through `PATH`.
1. Lock, write the journal's intent (`fsync`), write `status.json` (`downloading`), run the checks of 4.5 in their order.
2. The child (4.9) streams the asset through a pipe. Root unlinks any `.wrendns.new`, creates it with `O_CREAT|O_EXCL|O_NOFOLLOW` and mode `0600`, writes what it reads from the pipe while hashing those same bytes, checks the SHA-256 against the index and `SHA256SUMS` (both signed), `fsync`s and `fchmod`s the **same descriptor** to `0755`. The staged file is never reopened by name before the swap.
3. Test-run `.wrendns.new --version` as the dedicated user `wrendns-upd` (4.9) and compare the version and commit with the index's.
4. **The swap**, recorded in the journal with the SHA-256 of the "from" (running) and "to" (staged) binaries: link the running binary to `.wrendns.prev.tmp` (a copy when a link is not possible), `fsync` it, `rename` it over `wrendns.prev`; create `private/swapped`; `rename` `.wrendns.new` over `wrendns`; `fsync` the directory. Each step is one rename, so a crash leaves either the old binary in place or the new one with the matching `.prev` beside it; the journal and the hashes say which (4.7).
5. `systemctl restart wrendns.service`; `status.json` says `waiting_ready`.
6. **The start check:** within 180 s, the unit is `active` and has not restarted since the helper's restart (`NRestarts` and `ExecMainStartTimestampMonotonic` read with `systemctl show`), and the node has sent `ready` for this job on the job socket. The node sends it once its listeners are bound and its configuration is applied (the meaning of `/readyz?startup=1`, ADR-118). The helper cannot read the node's API address from a file it trusts, so the signal comes over the socket; a lying node can only keep a genuine newer binary or make the helper restore the one it just ran.
7. Pass: `status.json` says `probation`. Fail: restore (4.7) with the error `start_failed`.

`self-update` and the helper share one module for steps 0 to 4, so the checks are written once. The previous binary is called `wrendns.prev` on both paths from now on (ADR-1066's name); the one-time step removes an old `wrendns.old`. `sudo wrendns self-update` takes the same lock and writes the same journal; while a job is open it refuses (`an update from the UI is in probation: run 'sudo wrendns update-helper status'`) unless the operator passes `--rollback` (the restore below) or `--close-probation` (commit), so it never rewrites `.prev` under an open probation.

### 4.7 Probation, restore, commit and recovery

**Who acts.** The instance that installs is the binary that was running, and after the swap that binary is `wrendns.prev`. Every later action on the job, `ready`, `commit`, `restore`, `extend` and recovery, is served by `wrendns.prev` through the job socket and the recovery unit (4.1). So the release under judgment never judges or restores itself, and the code reading the journal is the code that wrote it. The new release's helper code first acts at the next `install`, after its probation is closed.

**Probation.** After the start check passes, the job is in probation for 90 minutes (long enough for the longest bake, 60 minutes, plus the step's waits). `extend` adds up to 90 minutes, never past 3 hours from the start check, so a primary that takes over during the longest bake and bakes the step again (6.9) can still have a failing node restored. During probation:
- `restore` (from the node, on the primary's order after a failed guard) proceeds only when the SHA-256 of `wrendns.prev` equals the journal's "from" and that of `wrendns` equals its "to"; otherwise it leaves the binary alone and reports `restore_mismatch` (severe health note). It renames `.prev` back over the binary (link to a temporary name, then rename), restarts the unit, and runs the same start check, or `status.json` says `restore_failed` (section 9).
- `commit` ends the probation; `.prev` stays on disk for an operator's manual rollback.
- At its end with neither, the job closes as committed with the note `committed_unjudged` (the primary vanished or the cluster could not judge): the genuine newer binary stays.

**Time.** The probation record holds the boot ID, `CLOCK_BOOTTIME` and the wall time at the start check. Every instance (the job service, the recovery unit, the CLI) checks expiry and the rate limits from this root-owned record before acting, and takes the stricter reading: expired if either clock says so. A wall clock that goes backwards closes the probation as committed. The node is often the host's resolver and could steer an unauthenticated NTP lookup, so wall time alone is never enough to keep a probation open.

**Recovery.** The recovery unit runs at boot and every minute while `private/swapped` exists, with the job's own code (`wrendns.prev`). It finishes a swap the journal says was in progress (or undoes it when the staged file's hash is not the journal's "to"), runs the start check when the installing instance died before it ended (power loss, `MemoryMax`, `RuntimeMaxSec`) and restores on failure, and closes an expired probation as `committed_unjudged`. **After a new boot** inside a probation it runs the start check once more (the new binary must come up within 180 s), restores on failure, and closes the probation as committed on success, since a reboot breaks the clock record. When the job ends it removes `private/swapped`, and the timer's condition makes later runs no-ops.

**State versions.** The journal and the probation record carry a format version. A binary that finds a version it does not know refuses every install (`state_unknown`) and still serves `status`; a restore of the recorded `.prev` stays possible, because the job socket runs the code that wrote the record. After a restore the binary that runs is the one that wrote the record.

After probation, `restore` is refused (`not_in_probation`): the node cannot move itself back to an older release later. An operator can (`sudo wrendns self-update --rollback`, a root command).

### 4.8 The result, reported back, and the helper's state

`/var/lib/wrendns-update/status.json` (root `0644`; the node reads it, cannot write it): job ID, verb, from and to versions and commits, state (`downloading`, `verifying`, `installing`, `waiting_ready`, `probation`, `committed`, `committed_unjudged`, `restored`, `restore_failed`, `refused`, `failed`), the code and a sentence, times, the helper's own version, the installed units version, which off switches are set, the index's host (never a user name or password from `index_url`: user information is stripped from the URL before it is written anywhere, the answer and the log included), and the index's signed date. The node reads it at start and on each heartbeat tick, and reports a summary in its heartbeat (6.2). `wrendns update-helper status` prints it.

The lock, the journal, the probation record and the rate counters are in `private/` (root `0700`), so no other user can open the lock file to hold a `flock` on it. They are small files allocated at `update-helper install`. The journal's intent and the request counter are written and `fsync`ed **before** any action; if that write fails (the node filled the shared file system), the helper refuses with `state_unwritable` and acts on nothing, so it never runs without its rate limit or its recovery record.

### 4.9 The helper's own hardening, and what it does not contain

**Privilege split.** Root code never parses bytes it has not verified. The network work, DNS lookups, TLS and HTTP, runs in a child under the dedicated system user `wrendns-upd` (created by the one-time step, no shell, no home, not the node's uid and not in the node's group), which returns raw bytes through pipes with fixed size bounds (index 256 KiB, signature 1 KiB, `SHA256SUMS` 64 KiB, asset 128 MiB). Root verifies the minisign signature over the raw index bytes and only then parses the JSON; root hashes the asset bytes it writes. The child can only cause a refusal.

**The children** (the fetch and the test run): `setgroups` to empty, then `setgid`, then `setuid` to `wrendns-upd`; standard input, output and error on `/dev/null` (the fetch child gets its pipes only); every other descriptor close-on-exec, so the socket connection is never inherited; an empty environment; working directory `/`; a time limit of 10 s for the test run and 10 minutes for the fetch, then killed and refused (`wont_run`, `fetch_failed`). Their output is only ever a reason to refuse, never a reason to trust.

**The unit** `wrendns-update@.service` (and the job and recovery units alike): root, `NoNewPrivileges=yes`, `CapabilityBoundingSet=CAP_SETUID CAP_SETGID` (for the children; it writes only root-owned paths as their owner, so it needs no `CAP_DAC_OVERRIDE` or `CAP_CHOWN`), `ProtectSystem=strict` with `ReadWritePaths=$PREFIX/bin` and `StateDirectory=wrendns-update`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, the `Protect*` and `Restrict*` set of the node's unit, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service` minus `@mount @module @reboot @swap @raw-io @clock @debug @cpu-emulation @obsolete` (not minus `@privileged`, which holds `setuid`), `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `MemoryMax=128M`, `TasksMax=16`, `RuntimeMaxSec=30min`, `UMask=0077`. T43.2's test proves each of these on a real systemd, and `systemd-analyze security` is recorded.

**What the sandbox does not contain.** The helper is uid 0 with access to systemd's private socket, which it needs for the restart. A helper that is subverted can ask systemd to start any transient root unit, which is full root. The sandbox limits mistakes and narrows what a bug can touch directly; it is not the defence. The defence is that root never parses unverified input (the split above), that the request is one bounded line with a closed set of fields, and that the code root runs is the root-owned binary.

### 4.10 How the helper is updated

The helper **is** the WrenDNS binary (`wrendns update-helper ...`), so every update of the binary updates the helper: the main socket's next connection after the probation runs the new code, and the job socket runs the code that started each job. Only the unit files are not the binary's, and only root can change them. The unit files are embedded in the binary (`include_str!` of `deploy/systemd/wrendns-update*.{socket,service,timer}`) with a units version; the one-time step writes them (section 7). The helper never writes unit files: a release that needs changed units says so in the index (`units`), the helper refuses it with `units_outdated`, and the UI shows the root command that writes the new units. **Refused:** letting the helper rewrite its own units (or `wrendns.service`) after an install. That would be a signed release editing root's service definitions without a person, and it would also let the helper write `wrendns.service`, the one file that decides whether the node runs as root.

## 5. Threat model

**Assets:** root on each host; the release that runs; DNS answering. **Actors:** a network attacker; someone with an admin's browser session but not the password; someone with an API or agent token (an operator's `ops:maintenance` token included); the cloud service; a holder of the stolen release key; a compromised node process, on a replica or on the primary (the main case, below).

- **Network attacker:** TLS to the release host, the release signature over the index, and the index's hashes over the asset. A replayed old index is "not newer" when it is at or below the running version. A mirror or path that serves an older signed index than the newest (a frozen index) can hold a node at an older release, or offer one release above the running one but below the newest; it can never cause a downgrade. Today's `self-update` has the same exposure; D1 accepts it for clicks, the plan dialog shows the index's date, and `index_url` must be `https`. A freshness rule is an open point (section 13, point 14).
- **A session without the password:** start, Retry and Continue carry the password (and the TOTP code where the account has one) in the request, and the primary checks it itself (6.1, 8.1). A session alone can only Cancel (section 13, point 5).
- **Tokens and agents:** plan only, whatever the scopes (403). An `ops:maintenance` token cannot end a step's maintenance (6.4), and a node it holds in maintenance is shown as skipped, not silently left out (6.3).
- **The cloud:** it carries the remote UI's requests but has no admin session; until the remote UI is decided, sessions that arrive through the tunnel are refused for start, Retry, Continue, Cancel and turning `from_ui` on (8.1). It never hands a node a byte to install (ADR-1066 point 2 holds for clicks too).
- **The release key alone:** D1 accepts it as the bar for clicks; nothing installs without a click or a compromised node (below).

### 5.1 What a compromised node process gains

The attacker runs code as the `wrendns` user (the node or one of its workers). What it can do:

| Attempt | Result |
|---|---|
| Ask for an update at will | Only the newest release of the node's own channel, signed by the release key, newer than the binary's own stamp and naming that exact version. When the node is up to date nothing happens. At most one request a minute and 30 a day reach the network; at most 6 jobs a day, 10 minutes apart. |
| Make root parse hostile bytes | DNS, TLS and HTTP run in the `wrendns-upd` child; root parses only bytes whose signature it has verified. The request limit bounds how often the child runs. |
| Cause restarts | Only through installs (as above) or restores inside a probation. A flood of connections is held by `MaxConnections` and refused cheaply; if a socket fails anyway, it is reported and the node's service is not restarted by it. |
| Race or tamper with the request | There is no request file: one bounded line on a socket, checked by peer uid. |
| Tamper with the status or the lock | `status.json` is root `0644`; the lock, journal, probation record and counters are in a root `0700` directory, so the node cannot open the lock to hold it. The node can lie *about* the status in its heartbeat (6.2), which misleads the UI but changes nothing on disk. |
| Fill the disk | The node can fill its own data directory, which may share a file system with `$PREFIX/bin`. The helper checks free space first (`no_space`), and refuses (`state_unwritable`) when it cannot write its journal or counters; the result is a refused update, not a broken binary or a lost limit. |
| Pin an old, vulnerable release | It cannot: the request carries no version to install, only one to expect, and the helper refuses anything not above its own stamp. Restore is only possible inside the probation, only back to the binary whose hash the journal recorded as "from". |
| Switch channel (stable to edge) | It cannot: the channel is the root-owned binary's stamp, and the index's signed `channel` must match it. "Edge builds included" (D1) means an edge node can click; it does not let a file write move a stable node to edge. |
| Point the helper at another server | It cannot: the URL is built in, or comes from the root-owned configuration file or unit only, `https` only. As the node is often the host's DNS resolver, it can answer the helper's lookups falsely; TLS and the release signature still hold, so the result is a failed fetch. |
| Feed a fake binary or key | The key is in the root-owned binary; the asset's hash is in the signed index. |
| Turn the off switch's file into "on" | It cannot: the file is root's; a file that fails the ownership or parse check refuses every install (`config_untrusted`), so a broken lock never reads as "on". |
| Forge a start, Retry or Continue (a replica) | The primary checks the admin's password itself against the replicated users (6.1). A replica can only pass on a click an admin really made on it, with a password the admin typed there. |
| Forge a Cancel (a replica) | It can: Cancel needs a session only and is taken from the entry node's word. It only stops new steps; nothing restarts. Every cancel names its entry node in the audit and the event (section 13, point 5). |
| Order steps directly (a replica) | A node takes `update.step`, `update.commit`, `update.restore` and `update.extend` only from the mTLS identity its own elector holds as lease holder at that epoch (6.1). |
| Order steps as the primary | A compromised primary can start a rollout without a click (to the newest genuine release). Each node still checks for itself that no other member is mid-job and that the record names it as the current step, so nodes restart one at a time, and each refuses when no other node would answer DNS (6.1). |
| Veto the cluster's update | A replica that fails its guard after every install stops each rollout there. An admin can **Continue without this node** (6.7). |
| Pause a rollout until it chooses | A pause longer than 60 minutes becomes a stop that needs an admin's Retry (6.6). |
| Make the helper run code | The helper parses one line of JSON with a fixed set of fields, runs no command named by the request, and executes only `systemctl` by absolute path, the root-owned binary and `.prev` as its units name them, and a hash-checked, signed binary as `wrendns-upd` for the test. |

**The result:** no code execution as root beyond a genuine signed release, no downgrade (apart from the probation's return to the binary that ran just before), and no install of anything not signed by the release key for this channel. The residuals D1 and this design accept: a stolen release key plus a compromised node is a malicious install (a site that wants ADR-1066's two-signature bar for every install turns the helper off by file or marker, section 11); a frozen index holds nodes back; a compromised replica can cancel rollouts; a compromised primary can start one without a click.

## 6. The cluster rollout

### 6.1 Who orders it, and who is believed

The primary. A start, Retry or Continue made on a replica's UI is checked there (the guard) and forwarded to the primary as a write (CLU-002) **with the password and TOTP code the admin typed**, over the mTLS cluster channel. **The primary checks them itself** against the users it replicates to every node (ADR-045), with the login rate limits, and binds the check to the `planId` and the operation; a replica's word is not enough. The password is never logged, stored or put in the audit. An admin who exists only on a replica cannot start (the primary cannot check them). Cancel is taken on the entry node's word (5.1). Each is audited on both nodes with the entry node named; a start whose entry node is not the primary is marked so in the event.

The primary runs the rollout on its own task, off the query path, and tells each node over the cluster channel with the RPCs `update.step`, `update.commit`, `update.restore` and `update.extend` (rollout ID, target version and commit, step number, sent time). **A node takes them only when the mTLS peer identity of the sender is the node its own elector currently holds as lease holder, at the epoch in the order**; an order more than 30 s old is dropped; a self-order (the primary's own step in place) applies only on the node that holds the lease. The `maint.set` pattern (any full member) is refused for these RPCs.

**Each node also checks for itself** before it asks its helper for an install: the rollout record it holds (from the primary's heartbeats) names this node as the current step with this step number; no other member's heartbeat shows an update job `installing`, `waiting_ready` or in probation without a commit; in its own view another full member is serving DNS and out of maintenance (a single node excepted, 6.5); and its own `[updates] from_ui` (the UI switch included) is on. Otherwise it refuses (`step_refused` with the reason) and nothing restarts.

No node ever sends a binary to another: each helper fetches its own asset for its own target.

### 6.2 What nodes report

Heartbeats gain optional fields (new tags; older nodes ignore them): `update_helper` (absent, present, unreachable, off and by which switch, units outdated; the helper's version and units version), `update_job` (job ID, state, code, from, to) taken from `status.json`, and, on the primary only, `update_rollout` (section 6.9). A node announces the gate feature `ui_updates` (`crates/wrendns-cluster/src/gate.rs`) so the primary knows it understands these RPCs; a member that doesn't is listed as "update this node by hand".

### 6.3 The order, and who is not updated

The plan lists every member once, in this order:
1. replicas named in `[cluster.rollout] canaries` (ADR-116), one at a time;
2. the other replicas, one at a time, by node name;
3. witnesses, one at a time (they vote, so they go before the hand-over);
4. the primary, last, after handing its role over (6.5).

Not updated, each with its reason and the manual step: container and Helm members (their orchestrator owns the image: the Compose or `helm upgrade` text of today), ephemeral members (listed by site, not one by one), nodes without the helper, with an unreachable helper or with outdated units (the one-time root command), nodes off by any switch (the file, the marker, the unit's environment or the UI switch), nodes on another channel, nodes too old (`upgrade_from`), nodes whose target has no asset in the index, nodes in operator maintenance (ADR-118), offline nodes, members without `ui_updates`, and nodes already at or above the target. A node skipped because it is offline or in operator maintenance is shown as a **warning** in the plan, and a rollout that ends with such nodes ends as `finished_with_skips`, not `finished`.

### 6.4 The per-node step and its guard

0. **The safety check** (6.5) passes for this node, or the rollout pauses with `too_few_nodes`.
1. The primary sends `update.step`. The node makes its own checks (6.1) and asks its helper; a refusal ends the step as `failed` with the code and nothing restarted.
2. The node puts itself in maintenance for the step (ADR-118, reason "update to V", `by` the rollout). **The window is owned by the rollout:** it lasts at most the step limit (20 minutes), ends on every terminal state of the step (`updated`, `failed`, `restored`, `restore_failed`, `timed_out`, cancelled), and only the rollout or an admin's session may end it early; an `ops:maintenance` token or an agent cannot. During it the node reports not ready, so balancers drain it and `node_down` and `probe_failing` stay quiet during the restart. It keeps answering until the process stops.
3. The helper downloads, verifies, swaps and restarts (4.6). The download has 10 minutes; the start check 180 s.
4. When the node is back with the target version and has told its helper `ready`, it ends its step's maintenance (the maintenance file survives the restart, ADR-118).
5. **The guard** (ADR-116's, per node), read from the node's heartbeats for the bake (default 300 s; the admin chooses 1 to 60 minutes at the start): fail at once if the node is not serving, reports an apply error (`sync_error`), its listener probes fail (`probe_failing`), its version is not the target, it restarts (its start time changes), or it is silent for more than 30 s; fail during the bake if its SERVFAIL share rises above `max(before + 2 points, servfail_pct)` with at least 50 answers (ADR-116 as amended). Too little traffic passes, as in ADR-116.
6. Pass: the primary sends `update.commit`; the node tells its helper `commit`; the next node starts. **Fail:** the primary sends `update.restore`; the node tells its helper `restore`; the step ends `restored` with the reason, and the rollout **stops**.

The whole step has 20 minutes from the order to the start of the bake; past it, the step fails as `timed_out` (restore asked if the helper is in probation).

### 6.5 The safety check, the primary's hand-over, two nodes and one

**The safety check.** Before every step, the primary's own included, the primary checks that the cluster can lose that node: **without it, a majority of the voters is still connected** (where failover is automatic), **and at least one other full member is serving DNS and is not in maintenance**. If not, the rollout pauses with `too_few_nodes` (6.6); it never goes on without the check. The plan refuses to start for the same reason (409 `update_blocked`, reason `too_few_nodes`). This is the drill's rule (CLU-014: refused when no other node can answer) applied to every restart. Scenario: three voters with one powered off: the plan refuses; a cluster of two with the replica offline: the plan refuses.

- **Three or more voters, or a witness** (automatic failover): when every other step is done, the primary hands its role over (ADR-118) **only when every member that could be elected announces `ui_updates` and runs the target version**; otherwise the rollout stops before the primary's step with `handover_unsafe`, naming the members, and the primary is shown with the manual command. In the hand-over the primary stops renewing its lease and declines candidacy; a replica is elected (writes unavailable for the usual 15 to 30 s); that new primary reads the rollout record (6.9) and orders the old primary's step as a replica's, after the safety check. If the hand-over fails (ADR-118's 60 s), the rollout stops with `handover_failed` and nothing is installed on the primary. The old primary's maintenance from the hand-over lasts at most 20 minutes; at its end the old primary leaves maintenance by itself, and if its step has not started, whichever primary holds the record marks the rollout `stopped` (`handover_timed_out`).
- **Two nodes with manual failover, or no other eligible candidate:** the primary updates in place, last, after the safety check (the replica must be serving and out of maintenance). DNS stays answered by the replica; writes are unavailable for the restart. After its restart the primary reads the rollout record from its own disk, judges its own guard from its own figures, and asks its own helper to commit or restore.
- **A single node (no cluster):** the same steps on itself: the plan has one entry, the record lives in `<data_dir>/update-rollout.json`, and the guard is its own. The safety check cannot hold, so the plan says **"DNS stops on this node during the restart, about a minute, up to 4 minutes if it has to be restored"**, and the start must carry `acknowledgeDnsGap: true` (otherwise 409 `update_blocked`, reason `dns_gap_unacknowledged`).

### 6.6 What stops a rollout, and the state left

A rollout stops when a step fails (refusal, start check, guard, time-out, hand-over). The failed node is back on its previous binary (or `restore_failed`, section 9); nodes already updated stay updated; nodes not reached stay where they were. The cluster runs mixed versions, which CLU-010 allows for N and N−1, and the plan (6.8) made sure the window holds. The Cluster page shows who runs what and why it stopped, and says that the remaining nodes are still on the old version. Nothing restarts by itself.

A rollout **pauses** (before the next node, never in the middle of one) while the cluster is pinned (ADR-116), a configuration version is baking, a failover drill runs (CLU-014), the next node is offline, or the safety check fails (`too_few_nodes`); it resumes when that ends, **within 60 minutes of the pause**. A pause longer than 60 minutes turns into `stopped` (`paused_too_long`), which needs an admin's Retry with the password: no node restarts hours after the admin's click with nobody present. A drill cannot start while a software rollout runs (409 `update_running`).

### 6.7 Retry, Continue without this node, and cancel

- **Retry** (one node, admin with the password again): allowed for a node whose step ended `failed`, `restored`, `timed_out` or `skipped` because it was offline or in maintenance, and for a rollout stopped by `paused_too_long`, `handover_unsafe` or `handover_timed_out` (Retry on the next node). It is planned again first (the index may have moved, the safety check must pass); if it passes and the rollout had stopped, the rollout resumes with the nodes after it.
- **Continue without this node** (admin with the password): for a node whose step ended `failed`, `restored`, `restore_failed` or `timed_out`, marks it skipped and resumes with the rest, subject to the safety check. One faulty or compromised node can then no longer hold every other node back from a security release. The rollout ends as `finished_with_skips`.
- **Cancel** (admin's session): no new step starts. A step in progress finishes (a binary swap is never interrupted; a node in its bake is judged to the end, and restored if it fails). The rollout ends `cancelled`.

### 6.8 Versions against CLU-010

The plan refuses to start (409 `update_blocked`, reason `protocol_window`) when the target's `protocol` (from the index) would be more than one above the lowest protocol among the members that will **not** be updated (containers, Helm, nodes without the helper): the updated nodes would be outside their window. It names those members and says to update them first. A node below the index's `upgrade_from` is skipped with `too_old` and the stepwise manual update. An index without `protocol` (older releases) is treated as one protocol above the primary's, the conservative reading.

### 6.9 Where the rollout state lives

One record, at most 8 KiB for 64 members: ID, target version and commit, channel, who started it, from which entry node, and why, the bake, the order, each node's step (state, from, to, times, code, the guard's last readings), and the rollout's state (`running`, `paused` with the reason and since when, `stopped`, `cancelled`, `finished`, `finished_with_skips`). It is stamped `(epoch, rev)` under the primary's lease, carried in the primary's heartbeat (the new optional `update_rollout` field) and saved by every full member in `<cluster dir>/update-rollout.json`. A new primary resumes from the newest stamp it holds, and a restarted primary from its own file, **only when the record advanced within the last 60 minutes** (a bake advances it with each reading); an older record is marked `stopped` (`stale`). A step whose bake was interrupted by a primary change is baked again from its start, and the new primary sends `update.extend` first so that the node's probation covers the new bake (4.7). **Refused:** the configuration manifest (a configuration version per step would fill ADR-116's 20 kept versions and start canary bakes of nothing), and the primary's disk only (ADR-116's `rollout.json` is lost at a failover, and D4 needs the hand-over to continue the rollout).

### 6.10 Mixed architectures

Each helper takes the asset for the target it was compiled for; the plan checks the index has an asset for each node's target (from the build identity in its Hello) and skips a node with `no_asset`. One index serves every architecture (ADR-046), so the versions are the same everywhere.

## 7. The one-time step and upgrades

### 7.1 Installing the units

`wrendns update-helper install` (root) checks the prefix (4.6 step 0), creates the system user `wrendns-upd` if it is missing, writes the six units from the binary's embedded copies (with the install prefix), records the units version in `/var/lib/wrendns-update/private/units`, allocates the state files, runs `systemctl daemon-reload` and `enable --now wrendns-update.socket wrendns-update-job.socket wrendns-update-recover.timer`. It **refuses** when `wrendns.service` runs another binary than this one (`unit_mismatch`), and **warns** when its `ExecStart` uses another configuration path, naming the path the helper will read. `wrendns update-helper remove` takes the units away (refused while a job is open); `wrendns update-helper status` shows the state; `disable` and `enable` set the root-only marker (4.3). Then:
- **`install.sh`** calls `"$PREFIX/bin/wrendns" update-helper install` after installing the binary and the service unit, on a new install and on every re-run (`--no-update-helper` leaves it out). Its uninstall removes the helper units, the user `wrendns-upd`, `wrendns.prev` and an old `wrendns.old`.
- **`sudo wrendns self-update`** from a build with this feature runs the new binary's `update-helper install` after the swap, and the running binary's own when it is already up to date; so one root command after the feature ships installs or refreshes the helper.

### 7.2 Nodes without the step

A native node whose heartbeat says the helper is absent shows, on the panel and the Cluster page, "This node can't install updates from here yet. Run this once on it: `sudo wrendns self-update --restart` (add `--channel edge` on the edge channel). It installs the small update helper; after that, Update works from here." A node running a build from **before** this feature cannot install the helper with its own self-update (its code doesn't know the helper): it needs `install.sh` once, or `sudo wrendns self-update` twice (the first brings the new build, the second installs the helper). The owner's cluster runs an edge build installed natively, so each of its nodes needs that one root step once after M43 reaches edge.

### 7.3 Changed units later

When a later release changes the helper units, its index raises `units`; nodes with older units refuse it (`units_outdated`) and show the same one-time command, which writes the new units. The release notes say so. `wrendns.service` itself is never changed by the helper; `install.sh` remains the way to refresh it, as today.

## 8. The API and the UI

### 8.1 Operations

| Route | Who | What |
|---|---|---|
| `GET /api/v1/updates` | viewers; agents with `config:read` | Every member's build, install type, channel, update status, helper state, and the current rollout (or the last one). |
| `POST /api/v1/updates/plan` | operators and up; agents with `config:read` | The plan: from and to per node, the order, who is not updated and why with the manual step (warnings for nodes offline or in maintenance), the notes link, the index's date, the blockers, whether DNS stops (a single node), a `planId` valid 10 minutes. Changes nothing. |
| `POST /api/v1/updates/rollout` | an admin's interactive session, with `password` (and `totp` where the account has one) in the body | Starts: `planId`, `bakeSecs` (60 to 3600, default 300), optional `reason`, `acknowledgeDnsGap` on a single node. 202 with the rollout. |
| `POST /api/v1/updates/rollout/cancel` | an admin's interactive session | Cancels (6.7). |
| `POST /api/v1/updates/rollout/nodes/{node}/retry` | an admin's interactive session, with `password` (and `totp`) | Retries one node (6.7). |
| `POST /api/v1/updates/rollout/nodes/{node}/skip` | an admin's interactive session, with `password` (and `totp`) | Continue without this node (6.7). |

**The proof at the click.** Start, Retry and Continue are not accepted on a recent sign-in: each request carries the password (and the TOTP code) typed in the dialog, and the node that enforces the guard, the primary, verifies it (6.1), with the login rate limits; a wrong one is 403 `reauth_failed`, too many is 429 `too_many_attempts`. One rule, whatever the session's age, so there is no second window to set. **OIDC admins** have no password the node can check: until the owner decides how they re-authenticate (section 13, point 3) they get the plan only, and these three operations answer 403 `local_factor_required`.

Agents and API tokens get the plan only: start, retry, skip and cancel answer 403 `agent_not_allowed` for agent tokens and 403 `reauth_required` for other tokens and Basic, whatever the scopes, as guarded changes do (ADR-956). **Through the cloud's remote UI** (D3, "later"): until that remote UI and its rule are recorded, start, Retry, Continue, Cancel and turning `from_ui` on are refused for a session that arrives through the tunnel (403 `remote_not_allowed`); the plan and the status are read as usual.

**Problem codes:** `update_not_available` (409, nothing to update), `plan_stale` (409, the index, the members or their versions changed since the plan), `update_running` (409), `update_blocked` (409 with `reason`: `cluster_pinned`, `config_bake`, `drill_running`, `protocol_window`, `too_few_nodes`, `dns_gap_unacknowledged`), `update_disabled` (409, every updatable node is off), `update_retry_invalid` (409, that node's step cannot be retried or skipped), `node_unknown` (404), `primary_unreachable` (503), `reauth_failed`, `reauth_required`, `local_factor_required`, `remote_not_allowed`, `agent_not_allowed` and `forbidden` (403), `too_many_attempts` (429). A step's helper code (4.5) and a node's `step_refused` reason are in the rollout's node entry, not a problem.

### 8.2 Records and signals

- **Audit:** `update.plan` is not audited (a dry run); `update.start`, `update.cancel`, `update.retry`, `update.skip` on the entry node and the primary (who, from which entry node, the plan, the reason; never the password); `update.node.install`, `update.node.commit`, `update.node.restore` on each node, attributed to the rollout and the admin who started it; `update.step_refused` on a node that refused an order, with the sender and the reason.
- **Events** on the Cluster page timeline: `update.started` (marked when the entry node is not the primary), `update.node_started`, `update.node_updated`, `update.node_restored`, `update.node_skipped`, `update.paused`, `update.stopped`, `update.cancelled` (with the entry node), `update.finished`.
- **Health notes:** `update_stopped` (degraded, while a rollout is stopped with a node restored), `update_restore_failed` (severe, a node could not get its previous binary back), `update_restore_mismatch` (severe, the binaries are not the ones the journal recorded), `update_helper_unreachable` (degraded, the socket refuses connections), `update_helper_units_outdated` (info).
- **Alert:** `update_failed` (warning, once per rollout, when a step ends restored, restore failed or with a mismatch), with the chart rule `WrenDNSUpdateFailed`.
- **Metrics:** `wrendns_update_rollouts_total{outcome}` (finished, finished_with_skips, stopped, cancelled), `wrendns_update_steps_total{outcome}` (updated, restored, failed, skipped, refused) and `wrendns_update_helper{state}` (1 for the node's state: absent, present, unreachable, disabled, units_outdated).

### 8.3 MCP

`update_status` (read, `config:read`; the name ADR-1066 gave it): the same as `GET /api/v1/updates`. `plan_update_cluster` (`config:read`): the plan of `POST /api/v1/updates/plan`; `apply_plan` refuses it with any agent token (403 `agent_not_allowed`): applying is the admin's click in the UI, as for CMDB plans (`spec/13` §3.2). Start, retry, skip and cancel go on `spec/13`'s "Not for agents" list.

### 8.4 The UI

- **Where the button is.** On **Settings → System → Version and updates**, beside the status, when an update is available and the admin can act: **Update cluster** (or **Update this node** on a single node). On the **Cluster page**, a banner over the node table when any member has an update: "Version 1.4.0 is available for 3 of 4 nodes", with **Update**; and an **Update** column in the table with each node's state.
- **Before the click,** a dialog shows the plan: from and to per node, the release notes link and the index's date, the order as a numbered list (canaries, replicas, witnesses, the primary last with "hands over its role first", or "updates in place: writes pause for about a minute" in a two-node cluster), the nodes not updated with their reason and the step for each (the one-time root command, the Compose or Helm text of today), nodes offline or in maintenance as warnings, the bake time (5 minutes, choosable from 1 to 60), and an optional reason. Blockers (a pin, a bake, a drill, the protocol window, too few nodes) disable the start and say why. On a single node the dialog says DNS stops during the restart and has a checkbox the start needs.
- **The password.** **Start update** always asks for the admin's password in the dialog, and the authenticator code when the account has TOTP (the reauth block of `GuardedChange.svelte`, with its code field), and sends them with the start. An OIDC admin sees the plan and "Updating from the UI needs a local password for now" (8.1).
- **Progress per node:** waiting, downloading, checking, restarting, starting, baking (time left and the guard's readings), updated, restored (with why), failed (with the helper's code in words), skipped (with why). The page polls every 5 s, as it does today.
- **Failure and restore:** a warning notice "Update stopped. pi-b failed its check (its listener probes failed) and is back on 1.3.2. pi-a runs 1.4.0; pi-b and pi-c still run 1.3.2. Mixed versions are allowed while you decide." with **Retry pi-b** (password again), **Continue without pi-b** (password again) and **Cancel update**.
- **Missing helper:** the wording of 7.2, with the command in a copy box. **Unreachable helper:** the restart command. **Container:** today's Compose text. **Helm:** today's Helm text. Off by file, marker or unit: "Updates from the UI are locked off on this node by root (`[updates] from_ui = false` in `/etc/wrendns/wrendns.toml`, or `sudo wrendns update-helper disable`)."
- **The switch.** **Settings → System** gains *Allow updates from the web UI* (`[updates] from_ui`, per node, admin-only, on by default; turning it on needs a recent sign-in and is refused through the tunnel). A file value is shown read-only, as ADR-040 does for file settings. Its help text says: "This switch hides the Update button for this node and makes it refuse the cluster's update order. It is not a lock: the update helper runs as root and does not read it. To lock updates from the UI on this node, set `[updates] from_ui = false` in `/etc/wrendns/wrendns.toml` or run `sudo wrendns update-helper disable`."
- Help topics `updates` (extended) and `update-rollout` (new); Playwright tests for each control (API-901).

## 9. Failure cases

| Case | What happens |
|---|---|
| The download fails or times out | The step fails; nothing restarted; Retry. |
| The new binary does not start | The installing instance restores `.prev` within the start check (180 s) and the step ends `restored` (`start_failed`). If that instance died first, the recovery unit (the previous binary's code) runs the start check and restores. |
| It starts but fails the guard | The primary orders a restore; the previous binary's code restores it; the step ends `restored`; the rollout stops. |
| The new release's helper code is broken | Nothing depends on it during the job: `ready`, `commit`, `restore`, `extend` and recovery run the previous binary (4.7). A missing `ready` fails the start check and restores. |
| The restored binary does not start either | `restore_failed`: the severe health note, the alert, and on the panel the manual steps (`sudo systemctl status wrendns`, `sudo wrendns self-update --rollback`). The safety check (6.5) made sure another node was answering DNS when the step started; on a single node the admin acknowledged the gap. |
| The binaries are not the ones the journal names | `restore_mismatch`: nothing is changed; the severe health note and the manual steps. |
| The primary is lost mid-rollout | The new primary resumes from the record (6.9) if it advanced within 60 minutes; a step in its bake is extended and baked again. |
| The host reboots inside a probation | The recovery unit runs the start check again at boot; it restores on failure and commits on success. |
| The node loses power mid-swap | The journal, the hashes and the rename order (4.6) leave a whole binary; the recovery unit at boot finishes or undoes the swap. |
| The index moves (a new edge build) mid-rollout | The next step is refused `index_moved` without a restart; the rollout stops; the UI offers **Update to the newer build** (a new plan and the password again). |
| The helper is removed mid-rollout | Removal is refused while a job is open; a node whose units are gone before its step fails it (`helper_missing`). |
| The node floods its helper socket | Connections are bounded and refused cheaply; if the socket fails, `update_helper_unreachable` with the root command. |

## 10. Tests

What CI can prove, without a real device:
- **The helper's refusals** (T43.1), against a local fake release server serving indexes and assets signed with a throwaway key (the generator in `crates/wrendns/testdata/selfupdate/make.py`, extended for `releases.json` with the new fields): every code of 4.5 and that the checks before the network make no connection (the fake server counts requests), the request and job limits (every request counted, refused or not), the swap and `.prev` with the hashes in the journal, restore inside and outside probation and with a mismatched `.prev`, `extend` and its cap, expiry by either clock with a test clock, a backwards wall clock, a new boot ID, the auto-commit, `no_space` and `state_unwritable` (a small file system), an unknown state version, the configuration file failing closed (a link, group-writable, not root's, not parsing), `self-update` refusing during a probation. Names `ops_903_*`.
- **The boundary** (T43.2): a hostile peer: over-long, slow, malformed, unknown-field and wrong-uid requests; a request with a URL, key or channel field; 100 connections at once and then a valid request that is served; a request during a job; the job socket served by `wrendns.prev`; a release whose own helper code exits at once, which is still restored; a crash of the installing instance between restart and start check, recovered by the timer; the children's uid, groups, descriptors and environment; `systemd-analyze security` of the units.
- **The one-time step** (T43.3): in the `native` CI job (`deploy/systemd/e2e.sh`): `install.sh` installs the units and the user, `self-update` refreshes them, uninstall removes them, an index with a higher `units` is refused until the step runs, a unit running another binary is refused, a group-writable `bin` is refused.
- **The node's side** (T43.4): a native node on the systemd runner updates itself against the fake release server; a release whose binary exits at once is restored by the start check; the node reports the job in its heartbeat; the node refuses an order from a sender that is not the lease holder, one while another member is mid-job, and one when no other member serves DNS.
- **The three-node rollout** (T43.5), in the three-node CI job (on merges to `main` and nightly, not inside build waves): three systemd containers installed by `install.sh` from the fake release server. One e2e build serves every fake release: an `e2e`-feature build reads a trailer appended to its own file for its reported version and for an injected fault, so no second build is needed. Cases: a good release reaches every node in order with DNS answered throughout; a release whose node fails its guard is restored on the first replica and the rollout stops; Retry after the fault is removed continues it; Continue without the node finishes with skips; a primary killed during the longest bake hands the rollout to the new primary, which extends and still restores a failing node; one node powered off makes the plan refuse with `too_few_nodes`; a member without `ui_updates` makes the primary's step stop with `handover_unsafe`; a forged `update.step` from a replica is refused; a pause longer than 60 minutes (test clock) stops; a two-node variant updates the primary in place.
- **Mixed architectures:** the plan's asset choice and `no_asset` skip in unit tests with heartbeats of three targets; the helper's asset choice by compiled target in unit tests; the helper's refusal tests run for `aarch64` under QEMU user emulation in the nightly workflow.
- **The API and UI** (T43.6, T43.7): the guard (agent token, other token, Basic, operator, an admin without the password or with a wrong one, an OIDC admin, a tunnel session), the primary checking a forwarded password itself, every problem code, the audit rows, MCP `apply_plan` refusing `plan_update_cluster`, and Playwright tests for the dialog, the password and the TOTP code, the progress, the failure view, Retry, Continue, the missing-helper wording and the switch, against a mocked API.

## 11. What ADR-1066 shares, and what it still adds

**Shared:** the helper, its sockets and units, its checks and refusals, the privilege split, `.prev`, probation, restore, commit and recovery; the one-time step; the order, the safety check, the per-node guard, the hand-over, the stop and restore, the record and where it lives; `update_status`; the audit, events, alert and metrics.

**ADR-1066 adds:** its trigger (`[updates] managed`, the maintenance window, the primary starting a rollout from the platform channel's hint, no person), and its stricter bar as one more helper check: a request the primary marks `managed` needs the release's second signature (the owner's update key, scope `release_auto`) and a release-log entry at least 24 hours old by the helper's own first sighting. Because the helper cannot tell a click from a compromised node's request (both arrive on the same socket), the stricter bar protects against a stolen release key only where clicks are locked off by root: with `[updates] from_ui = false` in the root-owned file or the `disabled` marker, the helper takes an install request only when it meets the managed bar, whatever the request says it is. ADR-1066's "the helper refuses any version below the running one, except when restoring `.prev`" is this design's rule as well.

## 12. Cost

No new crate: the socket and the peer check are tokio's (`UnixStream::peer_cred`, which reads `SO_PEERCRED` with no `unsafe` in our code; tokio is already a dependency). The connection systemd passes as standard input is taken with safe calls only (`stdin().as_fd().try_clone_to_owned()`, then `UnixStream::from(OwnedFd)`), and the children are started with `std::process::Command` and its safe `uid`, `gid` and `groups` settings, so the `wrendns` crate keeps `#![forbid(unsafe_code)]` (NFR-003). `O_NOFOLLOW` and `O_EXCL` are `OpenOptionsExt::custom_flags` and `create_new`. An estimated +70 to +100 KiB in the binary (the helper's code, the rollout task, the routes); the UI adds a dialog and a column to existing pages, about +4 KiB gzipped (budget 512 KiB). Nothing on the query path.

## 13. Points the owner has not decided (recommendations)

1. **Rate limits:** one `install` request a minute and 30 a day reach the network; 6 jobs a day and 10 minutes apart per node. *Recommendation:* keep; an edge cluster rarely needs more, and a compromised node is held to that.
2. **The probation:** 90 minutes, extendable by a new primary's re-bake to at most 3 hours, then commit without a judgment; after a reboot the start check runs again. *Recommendation:* commit (keep the genuine newer binary) rather than restore, since restoring on silence would let a node that cut itself off downgrade.
3. **OIDC admins at the click:** they have no password the node can check. Until this is decided they get the plan only (8.1). *Recommendation:* send them to the provider with `max_age=0` and `prompt=login`, and accept the start only with an ID token whose `auth_time` is within the last 2 minutes, bound to the `planId`; when the provider returns no `auth_time`, refuse and ask for a local factor (a TOTP code on the account).
4. **The password window on the server** (asked before the review) is replaced by the proof in the request (8.1): the password and TOTP code are checked for each start, Retry and Continue, whatever the session's age. *Recommendation:* accept this rule; nothing remains to choose here.
5. **Cancel** without the password (an admin's session only), and taken on the entry node's word, so a compromised replica can cancel rollouts. *Recommendation:* yes; cancelling only stops new steps, every cancel names its entry node, and asking the password to stop would make stopping a bad rollout slower.
6. **An edge index that moves mid-rollout:** stop with `index_moved` and ask again. *Recommendation:* keep asking (the admin saw another build), not follow the newer build by itself.
7. **`self-update`'s default channel:** today `--channel` defaults to `stable` even on an edge build, so the one-time step on an edge node must say `--channel edge`. *Recommendation:* default to the running build's own channel (a change to the CLI the owner should approve, since `sudo wrendns self-update` on an edge node would no longer move it to stable).
8. **`self-update` and downgrades:** the CLI installs any release whose hash differs, an older one included; the helper refuses downgrades. *Recommendation:* leave the CLI as it is in M43 (D1 names it as the bar) apart from the lock and the probation rule (4.6), and decide separately whether it should refuse a lower version without `--allow-downgrade`.
9. **Nodes on another channel** in the same cluster are skipped. *Recommendation:* keep; a mixed-channel cluster is updated per channel by hand.
10. **The previous binary's name:** `wrendns.prev` on both paths, `wrendns.old` removed. *Recommendation:* keep (one name, ADR-1066's).
11. **The bake choice in the dialog** (1 to 60 minutes, default 5) rather than a setting. *Recommendation:* keep; ADR-1066 adds the managed bake as its own setting.
12. **A `--no-update-helper` flag for `install.sh`.** *Recommendation:* offer it, so a site that never wants the button can leave the units out instead of only switching them off.
13. **Continue without this node** (6.7), a new admin action beside D4's Retry, so one faulty node cannot hold the others back. *Recommendation:* offer it, with the password and the safety check; D4's "the rollout stops" still holds until an admin chooses it.
14. **A frozen index** (a lagging mirror or a path that withholds the newest index). *Recommendation:* accept it as a residual for clicks under D1 (today's `self-update` has it too), show the index's date in the dialog, and add a freshness rule with ADR-1062's timestamp key (T36.18) rather than an age limit on the index's `date`, which a stable release can legitimately exceed.
15. **The UI switch is not a lock** (4.3, 8.4): only the file, the unit's environment and the root marker lock the helper. *Recommendation:* keep, with the help text of 8.4; a switch in node-writable storage cannot bind root.
16. **A cluster that has lost nodes** (the safety check fails): refused, with no override. *Recommendation:* keep it refused; the admin brings the node back or removes it from the cluster first. A single node is allowed with the acknowledged DNS gap only because there is no other node to wait for.
17. **A member that could be elected but cannot take part** (a container, an old build): the rollout stops before the primary with `handover_unsafe`. *Recommendation:* stop rather than update the primary in place, since an in-place restart in an automatic-failover cluster can elect that member anyway; the admin updates it first or updates the primary by hand.
18. **The dedicated user `wrendns-upd`** for the fetch and the test run, created by the one-time step. *Recommendation:* create it; running the network work and the test as the node's uid would let a compromised node stop or trace them.
19. **Sessions through the cloud's tunnel** are refused for start, Retry, Continue, Cancel and turning `from_ui` on until the remote UI is decided (D3, "later"). *Recommendation:* keep until the remote UI's record says how the password reaches the primary through it.
20. **An admin who exists only on a replica** cannot start (the primary cannot check the password). *Recommendation:* accept; ADR-045 makes the primary's users the cluster's.

## 14. Review record (2026-11-29)

A security review and a form review found 23 points. All but two were taken; what changed: the safety check and `too_few_nodes` (6.5); the primary checking the password itself (6.1, 8.1); the sender's identity and each node's own checks (6.1); the off switch failing closed, the unit's view, the root marker and the switch's wording (4.3, 8.4); the recovery unit, the clocks and the job socket run by the previous binary (4.1, 4.7); the hashes in the journal, the atomic `.prev` and the CLI under the lock (4.6); the trigger limit no longer used as the rate control (4.1); the hand-over only to members that take part, with a time limit (6.5); Continue without this node (6.7); every request counted before any network use and the privilege split (4.5, 4.9); one proof rule at the click and OIDC plan only until decided (8.1); the prefix check, `O_EXCL` staging and `systemctl` by path (4.6); the children's limits (4.9); the private state directory and writes before action (4.8); the pause and record age limits (6.6, 6.9); `https` only and the index's date (4.3, 8.4); the step's maintenance window, skips as warnings, tunnel sessions refused, the version from the binary's own stamp (6.3, 6.4, 8.1, 4.3); probation extension for a re-bake (4.7); the TOTP code (8.4); the numbers.

**Not taken:** the suggestion to use OPS-902 for the helper, because T36.12 reserves OPS-902 for the cloud resolver; and the suggestion to make the API family gap-free, because API-906 is reserved for the companion plugins (`docs/design/companion-plugins.md`), so API-910 is the next free number.
