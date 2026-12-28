# WIN9X.md — provenance of the Win9x layer

## The pin

| | |
|---|---|
| upstream | `https://github.com/tailscale/tailscale` |
| pinned release | **v1.106.7** (tag commit `d2641f8fb`) |
| live branch | **`pin-v1.106.7`** |
| delta from the tag | **53 files (29 new + 24 modified) + the `.github/` deletion** |

Note: raw `git diff --stat v1.106.7..pin-v1.106.7` also counts the deliberate
`.github/` deletion (see below) and these two documentation files.
To see the code delta alone:

```
git diff --stat v1.106.7..pin-v1.106.7 -- . ':(exclude)README-98.md' ':(exclude)WIN9X.md'
```

This repository carries **Tailscale's full upstream history**, so rebasing works
offline and the delta stays auditable against the tag.

The pin is deliberate and standing: **no main, no nightlies**.

## Branches

| branch | what it is |
|---|---|
| `pin-v1.106.7` | **the only branch we maintain.** Full upstream history + our Win9x layer. This is what `ts98` builds against and the repository default. |

Upstream's own branches are not mirrored here. Add `upstream` (below) when you
need another release.

### History notes

- The previous working copy of this fork was a **shallow clone with 3 commits** —
  the boundary sat on the `v1.106.4` tag, so no upstream history was present. That
  made it unpushable and made rebasing impossible. This repository was rebuilt from
  a full clone and the layer re-applied as a patch; the delta was verified
  byte-identical against the tag.
- The v1.106.6 pin (Dec 2026) was landed as a **merge** (`retest-1066`), against
  the standing rule below. The v1.106.7 re-pin linearised the stack:
  `git rebase --onto v1.106.7 v1.106.6 pin-v1.106.6` replayed all 52 commits with
  a single conflict (`feature/taildrop/fileops_fs{,_test}.go`, g98#59 vs upstream
  70a147954 — resolved taking our os.Root removal, as the merge had already ruled).
  Final tree verified byte-identical to the pre-re-pin tip except `VERSION.txt`.
  Merges are why this was painful: they bake conflict resolutions into the merge
  commit, where a linear rebase cannot see them.

## The delta — 53 code files

Twenty-four are **modifications to upstream files**; twenty-nine are new. (Plus
`.github/dependabot.yml` modified and the 29 workflow files deleted on purpose.)

**Licence note:** `net/ts98tun/` (three files) is our own MIT-licensed code that
moved here from the `ts98` repo so `cmd/tailscaled` can consume it behind
`--tun=ts98`. The files carry their MIT headers; the fork's BSD-3 licence is
unchanged. New directory = no rebase-conflict surface. Every modification is a
future rebase conflict point, so this list is the thing to keep small.

| file | kind |
|---|---|
| `atomicfile/atomicfile_windows.go` | M |
| `clientupdate/canupdate9x_other.go` | **A — new** |
| `clientupdate/canupdate9x_windows.go` | **A — new** |
| `clientupdate/clientupdate.go` | M |
| `cmd/tailscale/quit9x.go` | **A — new** |
| `cmd/tailscale/quit9x_other.go` | **A — new** |
| `cmd/tailscale/tailscale.go` | M |
| `cmd/tailscaled/exitroute9x.go` | **A — new** |
| `cmd/tailscaled/logfile9x.go` | **A — new** |
| `cmd/tailscaled/quit9x.go` | **A — new** |
| `cmd/tailscaled/quit9x_other.go` | **A — new** |
| `cmd/tailscaled/tailscaled.go` | M |
| `cmd/tailscaled/tailscaled_windows.go` | M |
| `cmd/tailscaled/trayapi9x.go` | **A — new** |
| `cmd/tailscaled/trayapi9x_other.go` | **A — new** |
| `cmd/tailscaled/tun9x.go` | **A — new** |
| `cmd/tailscaled/tun9x_other.go` | **A — new** |
| `feature/taildrop/ext.go` | M |
| `feature/taildrop/fileops_fs.go` | M (g98#59: os.Root layer removed for 9x) |
| `feature/taildrop/fileops_fs_other.go` | **A — new (g98#59)** |
| `feature/taildrop/fileops_fs_windows.go` | **A — new (g98#59)** |
| `feature/taildrop/peerapi.go` | M |
| `feature/taildrop/recv9x.go` | **A — new** |
| `feature/taildrop/recv9x_other.go` | **A — new** |
| `feature/taildrop/taildrop.go` | M |
| `go.mod` | M |
| `hostinfo/hostinfo_windows.go` | M |
| `internal/quit98/quit98.go` | **A — new (MIT)** |
| `internal/uplog/uplog.go` | **A — new** |
| `internal/uplog/uplog_test.go` | **A — new** |
| `internal/win32/win32.go` | **A — new (MIT)** |
| `ipn/ipnauth/ipnauth_windows.go` | M |
| `ipn/ipnlocal/local.go` | M |
| `ipn/ipnlocal/profiles.go` | M |
| `ipn/ipnlocal/profiles_startkey_other.go` | **A — new** |
| `ipn/ipnlocal/profiles_startkey_windows.go` | **A — new** |
| `ipn/ipnlocal/profiles_win9x.go` | **A — new** |
| `ipn/ipnlocal/profiles_win9x_other.go` | **A — new** |
| `net/netmon/interfaces_windows.go` | M |
| `net/netmon/netmon_win9x.go` | **A — new** |
| `net/netmon/netmon_windows.go` | M |
| `net/netmon/polling.go` | M |
| `net/netns/netns_windows.go` | M |
| `net/ts98tun/dev_windows.go` | **A — new (MIT)** |
| `net/ts98tun/frame.go` | **A — new (MIT)** |
| `net/ts98tun/frame_test.go` | **A — new (MIT)** |
| `net/tshttpproxy/tshttpproxy_windows.go` | M |
| `safesocket/pipe_windows.go` | M |
| `util/syspolicy/syspolicy_windows.go` | M |
| `util/winutil/winenv/winenv_windows.go` | M |
| `wgengine/magicsock/magicsock.go` | M (g98#138) |

**The tailscaled-on-9x group** (`cmd/tailscaled`, `ipn/ipnauth`, `safesocket`,
`go.mod`) is the second layer, g98#45: it makes `cmd/tailscaled` itself boot and
serve LocalAPI on 9x, where the tsnet-based `ts98` client did not exercise these
paths. Four parts: (1) `go.mod` replaces pointing at `../wireguard-go-98` and
`../x-sys-98` — the same patches the `ts98` client build carried but the fork
itself lacked; (2) `tailscaled_windows.go`: no SCM query on 9x (there is no
service control manager); (3) `safesocket/pipe_windows.go`: on 9x, listen/connect
fall back to loopback TCP `127.0.0.1:41200` instead of named pipes, because NT
pipe security (SDDL DACLs, owner SIDs, impersonation) has no 9x counterpart;
(4) `ipnauth_windows.go` accepts those token-less connections, so LocalAPI
identity degrades to "one anonymous local user" — exactly the isolation 9x
offers. **Security note, deliberate:** against NT this drops defense-in-depth
against other LOCAL processes (on 9x none exists to enforce). Revisit under any
Win9x-specific security hardening — tracked in the workspace rules to-do.

**The tray endpoint and the session-end listener** (g98#51): `trayapi9x.go` serves the tsnet-era tsapi JSON schema on `127.0.0.1:41112` — `GET /status` plus `POST /up` / `/down` / `/shutdown` — so the GUI (`ts98` repo) reads the live daemon without speaking the ipn/gRPC LocalAPI on 41200. `/down` and `/up` are `EditPrefs` WantRunning flips (the daemon stays up; human ruling: Disconnect is the node going offline, Exit is the process going away); `/shutdown` answers then exits after a 500 ms grace. The exit-node selection answer is latched against prefs flapping (`ts98ExitSelStable`, g98#106 follow-up). `quit9x.go` starts `internal/quit98` (moved here from the `ts98` repo, MIT, same pattern as `net/ts98tun`) so the daemon answers `WM_QUERYENDSESSION` — before it, every restart of a running daemon produced the "not responding / you must quit" dialog chain (KB 130717: 9x console apps get no CTRL_SHUTDOWN_EVENT).

**The CLI session-end listener** (g98#53): `cmd/tailscale/quit9x.go` starts `internal/quit98` for the CLI under the same policy as the daemon — every shipped EXE that can be alive with a console must answer `WM_QUERYENDSESSION`. The CLI is short-lived interactively but NOT when a setup script fires `up` fire-and-forget and the human reboots while the login is pending; on Windows ME that reboot hung on exactly such a process.

**The self-update guard** (`clientupdate/clientupdate.go` one call + two new build-tagged files, g98#48): clientupdate is linked into `cmd/tailscaled` and its `CanAutoUpdate` hook reported true on 9x, so persisted prefs carried `AutoUpdate.Apply=true` and the node surfaced upstream update prompts it must never act on. `selfUpdateSupportedOnOS` makes the windows update function unavailable on 9x, switching off tailnet-default adoption, pref validation, and the update attempt at their single gate. NT unchanged.

**The profile-startup-key guard** (`ipn/ipnlocal/profiles.go` one call + four new build-tagged files, g98#47): `readAutoStartKey` read `ServerModeStartKey` on every Windows build, but that key is only written while `ForceDaemon` (unattended mode) is set — which our CLI never sets. After the first auth, every restart found no start key, orphaned the healthy saved profile, and minted a fresh empty one: `NeedsLogin`, and each `up` created a new node. On 9x the startup key is now `CurrentProfileStateKey` (`_current-profile`), which the code already maintains via `setProfileAsUserDefault`; NT keeps upstream behavior.

**The syspolicy guard** (`util/syspolicy/syspolicy_windows.go`, g98#46) is part of the same effort: the store registration starts with `user.Current()`, and 9x's advapi32 account APIs are `#120` stubs, so on 9x the registration is skipped and syspolicy is simply off. Without it the deferred init error surfaces inside `NewLocalBackend` and tailscaled dies at startup (measured both ways on `the Win98 guest`).

**Test files are not carried** (g98#132): `feature/taildrop/fileops_fs_test.go` was reverted to the upstream v1.106.7 text. The local adaptation was test-only (nothing we build compiles `_test.go`; the CI workflows are deleted on purpose) and it was the sole conflict of the v1.106.7 re-pin. Cost: `go test` on `feature/taildrop` does not compile on this branch; accepted.

**The Taildrop file layer** (g98#59, g98#61): the upstream `fileops_fs.go` is built on `os.Root` (Go 1.24 directory confinement, `FILE_FLAG_BACKUP_SEMANTICS`-era Windows semantics, Vista-only directory enumeration). The layer is replaced for 9x: `joinDir`-based paths, ANSI kernel32 in `fileops_fs_windows.go` (the W forms are `#120` stubs on 9x), platform stubs in `fileops_fs_other.go`, and rejection of `?`/non-ASCII file names with a clean 400. FAT carries no symlinks, so dropping the root-confines-symlinks machinery loses nothing.

**The endpoint-advertisement filter** (`wgengine/magicsock/magicsock.go`, g98#138): `determineEndpoints`' `addAddr` now drops any address that `IsUnspecified()`. Win98 was observed advertising `0.0.0.0:<listen-port>` as an endpoint; peers then fire disco pings at it about once a second forever, all failing. One-line choke point, all callers.

**Why they change:** several Win32 exports resolve on 98 but are `#120
ERROR_CALL_NOT_IMPLEMENTED` stubs, so a call can succeed at link time and fail at
run time. The layer routes those subsystems around the unavailable APIs.

## Rebasing onto a new release

Git remote configuration is not stored in the repository, so add upstream once per
clone. Make pushing to Tailscale impossible at the transport layer, and fetch tags
only -- re-pins need the tag and its history, never contributor branches (the
1,428 fetched upstream head refs were pruned, g98#132 housekeeping;
`.git` went 108 MB -> 63 MB):

```
git remote add upstream https://github.com/tailscale/tailscale
git config remote.upstream.pushurl no-push://invalid
git config remote.upstream.fetch '+refs/tags/*:refs/remotes/upstream/tags/*'
```

Then fetch the new tag and replay our stack onto it:

```
git fetch upstream --tags v1.108.0
git rebase --onto v1.108.0 v1.106.7 pin-v1.106.7
git branch -m pin-v1.106.7 pin-v1.108.0
```

`rerere.enabled` is on for this repo: conflict resolutions we record are
auto-replayed on the next re-pin, so repeated conflicts across pins cost
nothing the second time. A rebase can always be `git rebase --abort`ed with
zero damage — when in doubt, abort, inspect, retry.

Resolve conflicts against this file's delta list, then verify two things before
finishing:

1. **Final tree sanity** — the rebased tip must differ from the pre-rebase tip by
   only the upstream delta itself (here that was `VERSION.txt`):
   `git diff <old-tip> HEAD` should show nothing unexpected.
2. **No merges** — `git log --merges v1.108.0..pin-v1.108.0` must be empty.

Do not merge upstream into this branch. Rebase only, so the delta stays linear
and reviewable. A merge bakes conflict resolutions into the merge commit; the
next linear rebase cannot see them and you resolve the same conflicts twice
(this happened for the v1.106.6 pin).

`.github/workflows/` was **deleted on purpose**: this is a private
repo and the 29 inherited upstream CI workflows were burning billable Actions
minutes — 8 of them on daily schedules. Do not restore them on a rebase; if an
upstream rebase reintroduces the directory, delete it again.

Every file you convert from a modification into a build-tag-gated *new* file is
one fewer future conflict. That is the highest-leverage work available here.