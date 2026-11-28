package version

import "testing"

func TestIsNewer(t *testing.T) {
	cases := []struct {
		current string
		latest  string
		want    bool
	}{
		{"v0.4.1", "v0.4.2", true},
		{"v0.4.1", "v0.5.0", true},
		{"v0.4.1", "v1.0.0", true},
		{"v0.4.2", "v0.4.2", false},
		{"v0.4.2", "v0.4.1", false},
		{"v0.4.2-rc.1", "v0.4.2", true},
		{"v0.4.2", "v0.4.2-rc.1", false},
		{"v0.4.2-rc.1", "v0.4.2-rc.2", true},
		{"dev", "v0.4.2", false},
		{"", "v0.4.2", false},
		{"v0.4.1+dirty", "v0.4.2", false},
		{"v0.4.1-0.20261128120000-abcdef123456", "v0.4.2", false},
		{"v0.4.1", "not-a-version", false},
	}
	for _, tc := range cases {
		if got := IsNewer(tc.current, tc.latest); got != tc.want {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
		}
	}
}
