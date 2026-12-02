// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import "strings"

// RegionScopeHasWildcard reports whether a reported region scope lists "*".
func RegionScopeHasWildcard(s string) bool {
	for _, p := range strings.Split(s, ",") {
		if strings.TrimSpace(p) == "*" {
			return true
		}
	}
	return false
}

// SplitRegionScope splits a reported region scope ("sco,ioi,wls") into its names, trimmed, in order, without
// blanks or repeats. "*" and "" mean no scope set and give an empty list.
func SplitRegionScope(s string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" || p == "*" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}
