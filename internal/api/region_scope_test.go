// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"reflect"
	"testing"
)

func TestRegionScopeHasWildcard(t *testing.T) {
	for in, want := range map[string]bool{"": false, "*": true, "sco,ioi": false, "sco, *": true, "sco,*x": false} {
		if got := RegionScopeHasWildcard(in); got != want {
			t.Errorf("RegionScopeHasWildcard(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestSplitRegionScope(t *testing.T) {
	cases := map[string][]string{
		"":                         {},
		"*":                        {},
		"sco":                      {"sco"},
		"sco,ioi,wls":              {"sco", "ioi", "wls"},
		" sco , ioi ,,wls ":        {"sco", "ioi", "wls"},
		"sco,gla,edi,cen,gla,edi":  {"sco", "gla", "edi", "cen"},
		"sco-admin,eng-ne-admin,*": {"sco-admin", "eng-ne-admin"},
	}
	for in, want := range cases {
		if got := SplitRegionScope(in); !reflect.DeepEqual(got, want) {
			t.Errorf("SplitRegionScope(%q) = %q, want %q", in, got, want)
		}
	}
}
