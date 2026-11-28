package store

import (
	"context"
	"strings"
	"time"
)

// DefaultProfileID is the immutable identifier of the built-in default scan
// profile. Pre-027 databases migrate all existing estate data and scope
// authorisation into this profile without changing existing entity IDs.
const (
	DefaultProfileID        = "default"
	DefaultProfileName      = "Default"
	ActiveProfileSettingKey = "active_profile_id"
)

// ScanConfig governs how a scan profile executes scans against its authorised
// scope. Every field is explicit configuration — nothing here bypasses scope
// authorisation or deployment egress policy.
type ScanConfig struct {
	EnableSubdomainDiscovery bool `json:"enableSubdomainDiscovery"`
	EnableDomainAssessment   bool `json:"enableDomainAssessment"`
	EnableEmailPosture       bool `json:"enableEmailPosture"`
	EnableServiceProbe       bool `json:"enableServiceProbe"`
	EnableSecretScan         bool `json:"enableSecretScan"`

	// AssessmentProfile selects Vantage's assessment breadth ("", "standard",
	// or "deep"). Empty uses Vantage's standard profile.
	AssessmentProfile string `json:"assessmentProfile"`
	DiscoverExternal  bool   `json:"discoverExternal"`
	DiscoverActive    bool   `json:"discoverActive"`
	DiscoverBudget    int    `json:"discoverBudget"`
	ProbeAddresses    bool   `json:"probeAddresses"`

	// ServiceProbeProfile selects Vantage's ranked port profile
	// ("most-common" or "extended").
	ServiceProbeProfile string `json:"serviceProbeProfile"`

	// Related-domain discovery defaults for this profile.
	DiscoveryDepth   int `json:"discoveryDepth"`
	DiscoveryBudget  int `json:"discoveryBudget"`
	DiscoveryMaxSans int `json:"discoveryMaxSans"`
}

// DefaultScanConfig returns the scan configuration matching Trawl's standard
// behaviour prior to Change 027.
func DefaultScanConfig() ScanConfig {
	return ScanConfig{
		EnableSubdomainDiscovery: true,
		EnableDomainAssessment:   true,
		EnableEmailPosture:       true,
		EnableServiceProbe:       true,
		EnableSecretScan:         true,
		AssessmentProfile:        "",
		DiscoverExternal:         true,
		DiscoverActive:           false,
		DiscoverBudget:           0,
		ProbeAddresses:           false,
		ServiceProbeProfile:      "most-common",
		DiscoveryDepth:           1,
		DiscoveryBudget:          50,
		DiscoveryMaxSans:         25,
	}
}

// ScanProfile represents one isolated attack-surface estate together with its
// scope authorisation record and scan configuration.
type ScanProfile struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	ScopeJSON   string     `json:"-"`
	ScanConfig  ScanConfig `json:"scanConfig"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
}

// ProfileSummary holds lightweight per-profile estate counts for profile
// switchers and management views.
type ProfileSummary struct {
	ProfileID        string     `json:"profileId"`
	AssetCount       int        `json:"assetCount"`
	OpenFindingCount int        `json:"openFindingCount"`
	LastScanAt       *time.Time `json:"lastScanAt,omitempty"`
}

// ProfileStore manages named scan profiles.
type ProfileStore interface {
	ListProfiles(ctx context.Context) ([]ScanProfile, error)
	GetProfile(ctx context.Context, id string) (*ScanProfile, error)
	SaveProfile(ctx context.Context, profile *ScanProfile) error
	DeleteProfile(ctx context.Context, id string) error
	ProfileSummaries(ctx context.Context) (map[string]ProfileSummary, error)
}

type profileCtxKey struct{}
type allProfilesCtxKey struct{}

// WithProfile attaches a scan profile ID to ctx. An empty ID normalises to
// DefaultProfileID so callers never accidentally run unpartitioned queries.
func WithProfile(ctx context.Context, profileID string) context.Context {
	id := strings.TrimSpace(profileID)
	if id == "" {
		id = DefaultProfileID
	}
	return context.WithValue(ctx, profileCtxKey{}, id)
}

// ProfileFrom extracts the scan profile ID from ctx, defaulting to
// DefaultProfileID when none was attached.
func ProfileFrom(ctx context.Context) string {
	if ctx == nil {
		return DefaultProfileID
	}
	if id, ok := ctx.Value(profileCtxKey{}).(string); ok && strings.TrimSpace(id) != "" {
		return id
	}
	return DefaultProfileID
}

// WithAllProfiles marks ctx for cross-profile global operations such as
// evaluating a newly ingested global vulnerability feed snapshot against
// findings across every profile. Normal estate reads and writes never set this.
func WithAllProfiles(ctx context.Context) context.Context {
	return context.WithValue(ctx, allProfilesCtxKey{}, true)
}

// AllProfiles reports whether ctx requests cross-profile global visibility.
func AllProfiles(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(allProfilesCtxKey{}).(bool)
	return v
}

// ScopedAssetID returns a collision-free asset ID for the given profile.
// DefaultProfileID keeps rawID untouched so pre-027 records and deep links
// remain unchanged. Non-default profiles prefix rawID unless already scoped.
func ScopedAssetID(profileID, rawID string) string {
	p := strings.TrimSpace(profileID)
	if p == "" || p == DefaultProfileID {
		return rawID
	}
	prefix := "prof:" + p + ":"
	if strings.HasPrefix(rawID, prefix) {
		return rawID
	}
	return prefix + rawID
}

// ScopedSecretFindingID returns a collision-free secret finding ID for the
// given profile. DefaultProfileID keeps rawID untouched for backward
// compatibility; non-default profiles namespace it so two profiles scanning
// the same repository never collide on secret_findings.id.
func ScopedSecretFindingID(profileID, rawID string) string {
	p := strings.TrimSpace(profileID)
	if p == "" || p == DefaultProfileID {
		return rawID
	}
	prefix := "prof:" + p + ":"
	if strings.HasPrefix(rawID, prefix) {
		return rawID
	}
	return prefix + rawID
}
