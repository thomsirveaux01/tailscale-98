// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package clientupdate

// selfUpdateSupportedOnOS — non-Windows counterpart of canupdate9x_windows.go.
// The 9x question does not exist off Windows.
func selfUpdateSupportedOnOS() bool { return true }