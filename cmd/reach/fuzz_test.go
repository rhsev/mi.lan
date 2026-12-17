package main

import (
	"strings"
	"testing"
)

// FuzzIPGuard checks the address guard in front of ping and arp. milan hands
// reach the rest of the request path as its argument. What passes the guard
// is four groups of one to three ASCII digits with dots between them, so it
// can be neither an option nor a host name.
func FuzzIPGuard(f *testing.F) {
	for _, s := range []string{
		"192.168.1.5", "999.1.1.1", "1.2.3", "1.2.3.4.5", "", "-c", "-c 1.2.3.4", "1.2.3.4\n", "\n1.2.3.4",
		"1.2.3.4 -f", "1.2.3.4;id", "example.com", "1.2.3.٤", "::1", "0x7f.0.0.1", " 1.2.3.4", "1.2.3.4\x00",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		groups := strings.Split(s, ".")
		want := len(groups) == 4
		for _, g := range groups {
			if len(g) < 1 || len(g) > 3 || strings.Trim(g, "0123456789") != "" {
				want = false
			}
		}
		if got := ipRe.MatchString(s); got != want {
			t.Fatalf("guard(%q) = %v, want %v", s, got, want)
		}
	})
}
