// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"reflect"
	"testing"
)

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
