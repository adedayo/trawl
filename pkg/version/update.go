package version

import (
	"strconv"
	"strings"
)

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "dev" || s == "(devel)" {
		return semver{}, false
	}
	s = strings.TrimPrefix(s, "v")
	// Strip build metadata (+dirty, +build, etc.) per SemVer 2.0.0.
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	pre := ""
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		pre = s[dash+1:]
		s = s[:dash]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: pre}, true
}

// IsNewer reports whether latest is strictly newer than current according to
// SemVer 2.0.0 ordering. Unstamped development builds ("dev", "", or Go
// pseudo-versions containing "-0.") return false so local development builds
// never nag the developer with release banners.
func IsNewer(current, latest string) bool {
	if strings.Contains(current, "-0.") || strings.Contains(current, "+dirty") {
		return false
	}
	cur, okCur := parseSemver(current)
	lat, okLat := parseSemver(latest)
	if !okCur || !okLat {
		return false
	}
	if lat.major != cur.major {
		return lat.major > cur.major
	}
	if lat.minor != cur.minor {
		return lat.minor > cur.minor
	}
	if lat.patch != cur.patch {
		return lat.patch > cur.patch
	}
	// A stable release (empty prerelease) is newer than a prerelease of the
	// same numeric triple; two prereleases compare lexicographically.
	if cur.pre == lat.pre {
		return false
	}
	if cur.pre != "" && lat.pre == "" {
		return true
	}
	if cur.pre == "" && lat.pre != "" {
		return false
	}
	return lat.pre > cur.pre
}
