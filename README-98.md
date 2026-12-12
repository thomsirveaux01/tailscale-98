# ts-98 — private Win9x fork of `tailscale.com`

This repository is a **fork of [tailscale/tailscale](https://github.com/tailscale/tailscale)**,
pinned at release **v1.106.4**.

**Not affiliated with, endorsed by, or supported by Tailscale Inc.** "Tailscale"
is a registered trademark of Tailscale Inc., referenced here only to identify the
upstream project this fork tracks. WireGuard is a registered trademark of Jason
A. Donenfeld.

## Licence

All upstream code keeps its **BSD 3-Clause** licence and copyright — `LICENSE` is
Tailscale's, unmodified. Our Win9x changes are derivative works of that code and
are therefore **also BSD 3-Clause**. No decision has been made to relicense them.
**Do not relicense this tree**, and do not copy patches from it into `ts98`
(MIT) — that would misrepresent provenance. See `WIN9X.md` for what we changed.

## Why this is a separate repository

`ts98` is our own application code under MIT. This tree is third-party BSD-3 code
we have patched. Keeping them apart is what makes the licence boundary and the
upstream pin both auditable at a glance.

`ts98/go.mod` consumes this fork with `replace tailscale.com => ../ts`, so **this
repo and `ts98` must be cloned side by side.**