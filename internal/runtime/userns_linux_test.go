//go:build linux

package runtime

import "testing"

func TestIsPathWithin(t *testing.T) {
	cases := []struct {
		target string
		base   string
		want   bool
	}{
		{"/run/user/1001/bus", "/run/user/1001", true},
		{"/run/user/1001/gdm/Xauthority", "/run/user/1001", true},
		{"/run/user/1001", "/run/user/1001", true},
		{"/run/user/10010/bus", "/run/user/1001", false},
		{"/tmp/.X11-unix/X0", "/run/user/1001", false},
		{"/run/user/1001/bus", "", false},
		{"", "/run/user/1001", false},
	}
	for _, tc := range cases {
		if got := isPathWithin(tc.target, tc.base); got != tc.want {
			t.Errorf("isPathWithin(%q, %q) = %v, want %v", tc.target, tc.base, got, tc.want)
		}
	}
}
