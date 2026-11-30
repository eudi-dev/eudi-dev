// Copyright 2026 Dominik Schlosser
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package urlhandler

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The symlinks of Homebrew and of Nix profiles survive upgrades that replace the
// versioned binary. Other symlinks may point into temporary build directories, so
// use their resolved targets.
func stableBinaryPath(executable string) string {
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return executable
	}
	if !versionedPath(resolved) {
		return resolved
	}
	if resolved != executable {
		return executable
	}
	// Linux resolves the executable through /proc/self/exe, so the link that
	// was run only shows in the command name.
	if invoked, err := exec.LookPath(os.Args[0]); err == nil {
		if abs, err := filepath.Abs(invoked); err == nil {
			if target, err := filepath.EvalSymlinks(abs); err == nil && target == resolved {
				return abs
			}
		}
	}
	return resolved
}

// versionedPath reports a binary path that a package manager replaces on
// upgrade.
func versionedPath(path string) bool {
	slashed := filepath.ToSlash(path)
	return strings.Contains(slashed, "/Cellar/") || strings.HasPrefix(slashed, "/nix/store/")
}

// The script version lets the wallet detect an outdated installed handler.
var handlerScriptVersion = "dev"

func SetScriptVersion(v string) {
	if v = strings.TrimSpace(v); v != "" {
		handlerScriptVersion = v
	}
}
