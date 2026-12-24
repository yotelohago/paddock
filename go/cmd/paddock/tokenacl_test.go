package main

import (
	"strings"
	"testing"
)

func TestCheckTokenFileACL(t *testing.T) {
	const p = `C:\deploy\token.txt`
	sys := tokenFileACE{Allow: true, Mask: 0x1f01ff, Trusted: true, Who: `NT AUTHORITY\SYSTEM`}
	admins := tokenFileACE{Allow: true, Mask: 0x120089, Trusted: true, Who: `BUILTIN\Administrators`}
	for _, tc := range []struct {
		name         string
		ownerTrusted bool
		null         bool
		aces         []tokenFileACE
		err          string
	}{
		{"system and admins", true, false, []tokenFileACE{sys, admins}, ""},
		{"inherit-only users entry", true, false, []tokenFileACE{sys, {Allow: true, InheritOnly: true, Mask: 0x1, Who: `BUILTIN\Users`}}, ""},
		{"users may only traverse", true, false, []tokenFileACE{sys, {Allow: true, Mask: 0x100020, Who: `BUILTIN\Users`}}, ""},
		{"deny everyone", true, false, []tokenFileACE{{Deny: true, Mask: 0x1, Who: "Everyone"}, sys}, ""},
		{"users read", true, false, []tokenFileACE{sys, {Allow: true, Mask: 0x120089, Who: `BUILTIN\Users`}}, `BUILTIN\Users can read`},
		{"generic read", true, false, []tokenFileACE{{Allow: true, Mask: 0x80000000, Who: "Everyone"}}, "Everyone can read"},
		{"write dac", true, false, []tokenFileACE{{Allow: true, Mask: 0x40000, Who: `MINI-01\guest`}}, `MINI-01\guest can read`},
		{"unknown entry type", true, false, []tokenFileACE{sys, {Mask: 0x1, Who: "x"}}, "doesn't know"},
		{"null dacl", true, true, nil, "everyone can read"},
		{"untrusted owner", false, false, []tokenFileACE{sys}, "must be owned by"},
	} {
		err := checkTokenFileACL(p, tc.ownerTrusted, `MINI-01\guest`, tc.null, tc.aces)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err != nil && !strings.Contains(err.Error(), "icacls") && !strings.Contains(err.Error(), "owned by") {
			t.Errorf("%s: no hint: %v", tc.name, err)
		}
	}
}
