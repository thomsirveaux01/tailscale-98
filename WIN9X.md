# WIN9X.md — provenance of the Win9x layer

## The pin

| | |
|---|---|
| upstream | `https://github.com/tailscale/tailscale` |
| pinned release | **v1.106.4** (tag commit `495fc46`) |
| live branch | **`pin-v1.106.4`** |
| delta from the tag | **9 files, +294 / −19** of code, in 2 commits |

Note: `git diff --stat v1.106.4..pin-v1.106.4` reports **11 files, +399**. That is
the 9-file code layer above **plus these two documentation files** (105 lines).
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

## The delta — 9 files

Eight are **modifications to upstream files**; one is new. Every modification is a
future rebase conflict point, so this list is the thing to keep small.

| file | kind |
|---|---|
| `atomicfile/atomicfile_windows.go` | M |
| `hostinfo/hostinfo_windows.go` | M |
| `net/netmon/interfaces_windows.go` | M |
| `net/netmon/netmon_win9x.go` | **A — new** |
| `net/netmon/netmon_windows.go` | M |
| `net/netmon/polling.go` | M |
| `net/netns/netns_windows.go` | M |
| `net/tshttpproxy/tshttpproxy_windows.go` | M |
| `util/winutil/winenv/winenv_windows.go` | M |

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

Then fetch a new tag and replay our two commits onto it:

```
git fetch upstream --tags v1.108.0
git rebase --onto v1.108.0 v1.106.4 pin-v1.106.4
```

Resolve conflicts in the eight files above, then verify the code delta is still
9 files with the exclude form shown above.

Do not merge upstream into this branch. Rebase only, so the delta stays two
commits deep and reviewable.

`.github/workflows/` was **deleted on purpose** (2026-12-13): this is a private
repo and the 29 inherited upstream CI workflows were burning billable Actions
minutes — 8 of them on daily schedules. Do not restore them on a rebase; if an
upstream rebase reintroduces the directory, delete it again.

Every file you convert from a modification into a build-tag-gated *new* file is
one fewer future conflict. That is the highest-leverage work available here.