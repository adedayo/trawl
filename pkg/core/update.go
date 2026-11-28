package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/adedayo/trawl/pkg/version"
)

// DefaultLatestReleaseURL is the public GitHub Releases endpoint consulted to
// check whether a newer release of Trawl has been published. Operators in
// air-gapped environments can disable this check with
// TRAWL_DISABLE_UPDATE_CHECK=1 or point it at an internal mirror with
// TRAWL_UPDATE_CHECK_URL.
const DefaultLatestReleaseURL = "https://api.github.com/repos/adedayo/trawl/releases/latest"

const updateCheckCacheTTL = 6 * time.Hour

// UpdateStatus describes whether a newer Trawl release is available.
type UpdateStatus struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
	ReleaseURL      string `json:"releaseUrl,omitempty"`
	CheckedAt       string `json:"checkedAt,omitempty"`
	Error           string `json:"error,omitempty"`
}

// CheckForUpdate checks whether a newer stable release of Trawl is published
// on GitHub Releases, caching the result in memory for six hours so opening
// views or refreshing tabs never exhausts GitHub's unauthenticated rate limit.
//
// Failures (offline, air-gapped, timeout, rate limit) never return an error to
// the caller; they return UpdateAvailable: false with the reason in Error so
// the UI remains calm and functional offline.
func (c *Core) CheckForUpdate(ctx context.Context) UpdateStatus {
	return c.checkForUpdate(ctx, version.Get().Version, resolveUpdateURL(), nil)
}

func resolveUpdateURL() string {
	if raw := strings.TrimSpace(os.Getenv("TRAWL_UPDATE_CHECK_URL")); raw != "" {
		return raw
	}
	return DefaultLatestReleaseURL
}

func updateCheckDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("TRAWL_DISABLE_UPDATE_CHECK")))
	return v == "1" || v == "true" || v == "yes"
}

func (c *Core) checkForUpdate(ctx context.Context, currentVersion, endpoint string, client *http.Client) UpdateStatus {
	if updateCheckDisabled() {
		return UpdateStatus{CurrentVersion: currentVersion}
	}

	now := time.Now().UTC()

	c.updateMu.Lock()
	if !c.updateCheckedAt.IsZero() &&
		now.Sub(c.updateCheckedAt) < updateCheckCacheTTL &&
		c.updateCached.CurrentVersion == currentVersion &&
		c.updateCacheURL == endpoint {
		cached := c.updateCached
		c.updateMu.Unlock()
		return cached
	}
	c.updateMu.Unlock()

	status := UpdateStatus{
		CurrentVersion: currentVersion,
		CheckedAt:      now.Format(time.RFC3339),
	}

	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "trawl/"+currentVersion)

	resp, err := client.Do(req)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		status.Error = fmt.Sprintf("release check returned HTTP %d", resp.StatusCode)
		return status
	}

	var payload struct {
		TagName    string `json:"tag_name"`
		HTMLURL    string `json:"html_url"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		status.Error = err.Error()
		return status
	}

	tag := strings.TrimSpace(payload.TagName)
	status.LatestVersion = tag
	if payload.HTMLURL != "" {
		status.ReleaseURL = payload.HTMLURL
	} else if tag != "" {
		status.ReleaseURL = "https://github.com/adedayo/trawl/releases/tag/" + tag
	}
	if !payload.Draft && !payload.Prerelease && version.IsNewer(currentVersion, tag) {
		status.UpdateAvailable = true
	}

	c.updateMu.Lock()
	c.updateCached = status
	c.updateCheckedAt = now
	c.updateCacheURL = endpoint
	c.updateMu.Unlock()

	return status
}
