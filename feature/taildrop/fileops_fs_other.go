// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Win9x fork (g98#59): non-Windows platform hooks for fsFileOps — upstream
// behaviour, minus the os.Root layer.

//go:build !windows

package taildrop

import "os"

// listRegularFiles returns the base names of the regular files in dir.
func listRegularFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// renameFile moves oldPath to newPath.
func renameFile(oldPath, newPath string) error {
	return os.Rename(oldPath, newPath)
}