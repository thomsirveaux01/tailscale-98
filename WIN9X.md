# WIN9X.md — provenance of the Win9x layer

## The pin

| | |
|---|---|
| upstream | `https://github.com/tailscale/tailscale` |
| pinned release | **v1.106.4** (tag commit `495fc46`) |
| live branch | **`pin-v1.106.4`** |
| delta from the tag | **34 files, +700 / −27 plus the g98#51/#53 files below, in 9 commits** |

Note: raw `git diff --stat v1.106.4..pin-v1.106.4` also counts the deliberate
`.github/` deletion (see below) and these two documentation files.
To see the code delta alone:

```
git diff --stat v1.106.4..pin-v1.106.4 -- . ':(exclude)README-98.md' ':(exclude)WIN9X.md'
```

This repository carries **Tailscale's full upstream history** (11,829 commits at
the pin), so rebasing works offline and the delta stays auditable against the tag.

The pin is deliberate and standing: **no main, no nightlies** (human 2026-12-08).

## Branches

| branch | what it is |
|---|---|
| `pin-v1.106.4` | **the only branch we maintain.** Full upstream history + our 2-commit layer. This is what `ts98` builds against and the repository default. |

Upstream's own branches are not mirrored here. Add `upstream` (below) when you
need another release.

### History note

The previous working copy of this fork was a **shallow clone with 3 commits** —
the boundary sat on the `v1.106.4` tag, so no upstream history was present. That
made it unpushable and made rebasing impossible. This repository was rebuilt from
a full clone and the layer re-applied as a patch; the delta is byte-identical
(9 files, +294/−19, verified against the tag).

## The delta — 34 files

Seventeen are **modifications to upstream files**; seventeen are new.

**Licence note:** `net/ts98tun/` (three files) is our own MIT-licensed code that
moved here from the `ts98` repo so `cmd/tailscaled` can consume it behind
`--tun=ts98`. The files carry their MIT headers; the fork's BSD-3 licence is
unchanged. New directory = no rebase-conflict surface. Every modification is a
future rebase conflict point, so this list is the thing to keep small.

| file | kind |
|---|---|
| `atomicfile/atomicfile_windows.go` | M |
| `cmd/tailscaled/tailscaled_windows.go` | M |
| `go.mod` | M |
| `hostinfo/hostinfo_windows.go` | M |
| `ipn/ipnauth/ipnauth_windows.go` | M |
| `net/netmon/interfaces_windows.go` | M |
| `net/netmon/netmon_win9x.go` | **A — new** |
| `clientupdate/clientupdate.go` | M |
| `ipn/ipnlocal/profiles_startkey_windows.go` | **A — new** |
| `ipn/ipnlocal/profiles_startkey_other.go` | **A — new** |
| `clientupdate/canupdate9x_windows.go` | **A — new** |
| `clientupdate/canupdate9x_other.go` | **A — new** |
| `cmd/tailscaled/tailscaled.go` | M |
| `cmd/tailscaled/tun9x.go` | **A — new** |
| `cmd/tailscaled/tun9x_other.go` | **A — new** |
| `cmd/tailscaled/trayapi9x.go` | **A — new** |
| `cmd/tailscaled/trayapi9x_other.go` | **A — new** |
| `cmd/tailscaled/quit9x.go` | **A — new** |
| `cmd/tailscaled/quit9x_other.go` | **A — new** |
| `cmd/tailscale/tailscale.go` | M |
| `cmd/tailscale/quit9x.go` | **A — new** |
| `cmd/tailscale/quit9x_other.go` | **A — new** |
| `internal/quit98/quit98.go` | **A — new (MIT)** |
| `internal/win32/win32.go` | **A — new (MIT)** |
| `net/ts98tun/frame.go` | **A — new (MIT)** |
| `net/ts98tun/dev_windows.go` | **A — new (MIT)** |
| `net/ts98tun/frame_test.go` | **A — new (MIT)** |
| `feature/taildrop/fileops_fs.go` | M (g98#59: os.Root layer removed for 9x) |
| `feature/taildrop/fileops_fs_windows.go` | **A — new (g98#59)** |
| `feature/taildrop/fileops_fs_other.go` | **A — new (g98#59)** |
| `net/netmon/netmon_windows.go` | M |
| `net/netmon/polling.go` | M |
| `net/netns/netns_windows.go` | M |
| `net/tshttpproxy/tshttpproxy_windows.go` | M |
| `safesocket/pipe_windows.go` | M |
| `util/syspolicy/syspolicy_windows.go` | M |
| `util/winutil/winenv/winenv_windows.go` | M |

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

**The tray endpoint and the session-end listener** (g98#51): `trayapi9x.go` serves the tsnet-era tsapi JSON schema on `127.0.0.1:41112` — `GET /status` plus `POST /up` / `/down` / `/shutdown` — so the C tray agent (`ts98` repo, `tray/ts98tray.c`) reads the live daemon without speaking the ipn/gRPC LocalAPI on 41200. `/down` and `/up` are `EditPrefs` WantRunning flips (the daemon stays up; human ruling: Disconnect is the node going offline, Exit is the process going away); `/shutdown` answers then exits after a 500 ms grace. `quit9x.go` starts `internal/quit98` (moved here from the `ts98` repo, MIT, same pattern as `net/ts98tun`) so the daemon answers `WM_QUERYENDSESSION` — before it, every restart of a running daemon produced the "not responding / you must quit" dialog chain (KB 130717: 9x console apps get no CTRL_SHUTDOWN_EVENT). Verified on `ts98-dev` 2026-12-14: tray spawns the daemon hidden, icon flips live, `/down`→offline→`/up`→online with the daemon alive throughout, and a restart with the daemon running completes with no dialogs.

**The CLI session-end listener** (g98#53): `cmd/tailscale/quit9x.go` starts `internal/quit98` for the CLI under the same policy as the daemon — every shipped EXE that can be alive with a console must answer `WM_QUERYENDSESSION`. The CLI is short-lived interactively but NOT when T98SETUP fires `up` fire-and-forget and the human reboots while the login is pending; on Windows ME that reboot hung on exactly such a process (human 2026-12-14).

**The self-update guard** (`clientupdate/clientupdate.go` one call + two new build-tagged files, g98#48): clientupdate is linked into `cmd/tailscaled` and its `CanAutoUpdate` hook reported true on 9x, so persisted prefs carried `AutoUpdate.Apply=true` and the node surfaced upstream update prompts it must never act on (the pin is standing: v1.106.4, no nightlies). `selfUpdateSupportedOnOS` makes the windows update function unavailable on 9x, switching off tailnet-default adoption, pref validation, and the update attempt at their single gate. NT unchanged.

**The profile-startup-key guard** (`ipn/ipnlocal/profiles.go` one call + two new
build-tagged files, g98#47): `readAutoStartKey` read `ServerModeStartKey` on every
Windows build, but that key is only written while `ForceDaemon` (unattended mode) is
set — which our CLI never sets. After the first auth, every restart found no start
key, orphaned the healthy saved profile (the state file demonstrably held a complete
`WantRunning` profile), and minted a fresh empty one: `NeedsLogin`, and each `up`
created a new node. On 9x the startup key is now `CurrentProfileStateKey`
(`_current-profile`), which the code already maintains via
`setProfileAsUserDefault`; NT keeps upstream behavior.

The **syspolicy guard** (`util/syspolicy/syspolicy_windows.go`, g98#46) is part of
the same effort: the store registration starts with `user.Current()`, and 9x's
advapi32 account APIs are `#120` stubs, so on 9x the registration is skipped and
syspolicy is simply off. Without it the deferred init error surfaces inside
`NewLocalBackend` and tailscaled dies at startup (measured both ways on
`ts98-dev`: `TS_DISABLE_FEATURE=syspolicy` boots, no guard dies).

**Why they change:** several Win32 exports resolve on 98 but are `#120
ERROR_CALL_NOT_IMPLEMENTED` stubs, so a call can succeed at link time and fail at
run time. The layer routes those subsystems around the unavailable APIs.

## Rebasing onto a new release

Git remote configuration is not stored in the repository, so add upstream once per
clone. Make pushing to Tailscale impossible at the transport layer:

```
git remote add upstream https://github.com/tailscale/tailscale
git config remote.upstream.pushurl no-push://invalid
```

Then fetch a new tag and replay our four commits onto it:

```
git fetch upstream --tags v1.108.0
git rebase --onto v1.108.0 v1.106.4 pin-v1.106.4
```

Resolve conflicts in the thirteen files above, then verify the code delta is still
14 files with the exclude form shown above.

Do not merge upstream into this branch. Rebase only, so the delta stays four
commits deep and reviewable.

`.github/workflows/` was **deleted on purpose** (2026-12-13): this is a private
repo and the 29 inherited upstream CI workflows were burning billable Actions
minutes — 8 of them on daily schedules. Do not restore them on a rebase; if an
upstream rebase reintroduces the directory, delete it again.

Every file you convert from a modification into a build-tag-gated *new* file is
one fewer future conflict. That is the highest-leverage work available here.