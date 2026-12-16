// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package taildrop

// recv9x_other.go — non-Windows stubs (g98#84): the local receive switch and
// folder are a 9x feature; everywhere else upstream behavior is untouched.

// RecvAllowed9x is always true off-Windows: the switch never gates a
// non-9x node.
func RecvAllowed9x() bool { return true }

// SetRecvAllowed9x is a no-op off-Windows.
func SetRecvAllowed9x(bool) bool { return true }

// RecvDir9x is empty off-Windows: no direct file root is imposed.
func RecvDir9x() string { return "" }

// SetRecvDir9x is a no-op off-Windows.
func SetRecvDir9x(string) bool { return false }
