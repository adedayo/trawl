package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	vaudit "github.com/adedayo/vantage/pkg/audit"
	vprobe "github.com/adedayo/vantage/pkg/probe"
	"github.com/google/uuid"

	"github.com/adedayo/trawl/pkg/event"
	"github.com/adedayo/trawl/pkg/store"
)

// DefaultProfileID is the built-in default scan profile identifier.
const DefaultProfileID = store.DefaultProfileID

// WithProfile attaches profileID to ctx so core operations execute against
// that scan profile.
func WithProfile(ctx context.Context, profileID string) context.Context {
	return store.WithProfile(ctx, profileID)
}

// ProfileFrom extracts the target scan profile ID from ctx.
func ProfileFrom(ctx context.Context) string {
	return store.ProfileFrom(ctx)
}

// WithAllProfiles marks ctx for cross-profile worker job claiming.
func WithAllProfiles(ctx context.Context) context.Context {
	return store.WithAllProfiles(ctx)
}

// ErrProfileNotFound is returned when an operation references a scan profile ID
// that does not exist. Transports map this to HTTP 404 rather than silently
// falling back to the default profile.
var ErrProfileNotFound = errors.New("trawl: scan profile not found")

// ProfileView is the read model of one scan profile, combining its identity,
// independent scope authorisation, scan configuration, and lightweight estate
// summary counts.
type ProfileView struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Description      string           `json:"description"`
	Scope            Scope            `json:"scope"`
	ScanConfig       store.ScanConfig `json:"scanConfig"`
	AssetCount       int              `json:"assetCount"`
	OpenFindingCount int              `json:"openFindingCount"`
	LastScanAt       string           `json:"lastScanAt,omitempty"`
	CreatedAt        string           `json:"createdAt"`
	UpdatedAt        string           `json:"updatedAt"`
}

// CreateProfileRequest defines the operator input when creating a new scan
// profile. Authorisation is deliberately excluded: every new profile starts
// unsigned (isAuthorized: false) and must be explicitly signed before any scan
// can run against it.
type CreateProfileRequest struct {
	Name               string            `json:"name"`
	Description        string            `json:"description"`
	ScanConfig         *store.ScanConfig `json:"scanConfig,omitempty"`
	SeedDomainsList    []string          `json:"seedDomainsList,omitempty"`
	SeedCidrsList      []string          `json:"seedCidrsList,omitempty"`
	SeedReposList      []string          `json:"seedReposList,omitempty"`
	ConsentedEndpoints []string          `json:"consentedEndpoints,omitempty"`
}

// UpdateProfileRequest updates a scan profile's metadata and/or scan
// configuration. Scope authorisation continues through SaveScope so signing
// remains explicit.
type UpdateProfileRequest struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	ScanConfig  *store.ScanConfig `json:"scanConfig,omitempty"`
}

// ValidateScanConfig rejects unknown Vantage assessment profiles, unknown
// service probe profiles, or out-of-range numeric bounds before persistence.
func ValidateScanConfig(cfg store.ScanConfig) error {
	if p := strings.TrimSpace(cfg.AssessmentProfile); p != "" {
		if _, err := vaudit.ParseProfile(p); err != nil {
			return fmt.Errorf("invalid assessment profile %q: %w", p, err)
		}
	}
	switch sp := strings.TrimSpace(cfg.ServiceProbeProfile); sp {
	case "", string(vprobe.DiscoveryMostCommon), string(vprobe.DiscoveryExtended):
	default:
		return fmt.Errorf("invalid service probe profile %q (want %q or %q)",
			sp, vprobe.DiscoveryMostCommon, vprobe.DiscoveryExtended)
	}
	if cfg.DiscoverBudget < 0 || cfg.DiscoverBudget > 5000 {
		return fmt.Errorf("discoverBudget must be between 0 and 5000")
	}
	if cfg.DiscoveryDepth < 0 || cfg.DiscoveryDepth > 5 {
		return fmt.Errorf("discoveryDepth must be between 0 and 5")
	}
	if cfg.DiscoveryBudget < 0 || cfg.DiscoveryBudget > 500 {
		return fmt.Errorf("discoveryBudget must be between 0 and 500")
	}
	if cfg.DiscoveryMaxSans < 0 || cfg.DiscoveryMaxSans > 200 {
		return fmt.Errorf("discoveryMaxSans must be between 0 and 200")
	}
	return nil
}

func normaliseScanConfig(cfg store.ScanConfig) store.ScanConfig {
	cfg.AssessmentProfile = strings.TrimSpace(cfg.AssessmentProfile)
	cfg.ServiceProbeProfile = strings.TrimSpace(cfg.ServiceProbeProfile)
	if cfg.ServiceProbeProfile == "" {
		cfg.ServiceProbeProfile = string(vprobe.DiscoveryMostCommon)
	}
	return cfg
}

func decodeProfileScope(raw string) Scope {
	if strings.TrimSpace(raw) == "" {
		return Scope{}
	}
	var s Scope
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return Scope{}
	}
	if s.SeedDomainsList == nil {
		s.SeedDomainsList = []string{}
	}
	if s.SeedCidrsList == nil {
		s.SeedCidrsList = []string{}
	}
	if s.SeedReposList == nil {
		s.SeedReposList = []string{}
	}
	if s.ConsentedEndpoints == nil {
		s.ConsentedEndpoints = []string{}
	}
	return s
}

func profileToView(p store.ScanProfile, sum store.ProfileSummary) ProfileView {
	v := ProfileView{
		ID:               p.ID,
		Name:             p.Name,
		Description:      p.Description,
		Scope:            decodeProfileScope(p.ScopeJSON),
		ScanConfig:       normaliseScanConfig(p.ScanConfig),
		AssetCount:       sum.AssetCount,
		OpenFindingCount: sum.OpenFindingCount,
		CreatedAt:        p.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:        p.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if sum.LastScanAt != nil && !sum.LastScanAt.IsZero() {
		v.LastScanAt = sum.LastScanAt.UTC().Format(time.RFC3339)
	}
	return v
}

// Profiles returns every scan profile with its scope, configuration, and
// lightweight summary counts.
func (c *Core) Profiles(ctx context.Context) ([]ProfileView, error) {
	list, err := c.store.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	sums, err := c.store.ProfileSummaries(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ProfileView, 0, len(list))
	for _, p := range list {
		out = append(out, profileToView(p, sums[p.ID]))
	}
	return out, nil
}

// Profile returns a single scan profile by ID, or ErrProfileNotFound.
func (c *Core) Profile(ctx context.Context, id string) (ProfileView, error) {
	p, err := c.store.GetProfile(ctx, id)
	if err != nil {
		return ProfileView{}, err
	}
	if p == nil {
		return ProfileView{}, fmt.Errorf("%w: %q", ErrProfileNotFound, id)
	}
	sums, err := c.store.ProfileSummaries(ctx)
	if err != nil {
		return ProfileView{}, err
	}
	return profileToView(*p, sums[p.ID]), nil
}

// ProfileExists reports whether id names a persisted scan profile.
func (c *Core) ProfileExists(ctx context.Context, id string) (bool, error) {
	p, err := c.store.GetProfile(ctx, id)
	if err != nil {
		return false, err
	}
	return p != nil, nil
}

// CreateProfile persists a new unsigned scan profile.
func (c *Core) CreateProfile(ctx context.Context, req CreateProfileRequest) (ProfileView, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return ProfileView{}, fmt.Errorf("profile name is required")
	}
	cfg := store.DefaultScanConfig()
	if req.ScanConfig != nil {
		cfg = *req.ScanConfig
	}
	if err := ValidateScanConfig(cfg); err != nil {
		return ProfileView{}, err
	}
	cfg = normaliseScanConfig(cfg)

	scope := Scope{
		SeedDomainsList:    cleanList(req.SeedDomainsList),
		SeedCidrsList:      cleanList(req.SeedCidrsList),
		SeedReposList:      cleanList(req.SeedReposList),
		ConsentedEndpoints: cleanList(req.ConsentedEndpoints),
		// Always unsigned on creation; fail-closed by design.
		IsAuthorized: false,
	}
	scopeBytes, err := json.Marshal(scope)
	if err != nil {
		return ProfileView{}, fmt.Errorf("core: encoding initial profile scope: %w", err)
	}

	p := &store.ScanProfile{
		ID:          "prof-" + uuid.NewString(),
		Name:        name,
		Description: strings.TrimSpace(req.Description),
		ScopeJSON:   string(scopeBytes),
		ScanConfig:  cfg,
	}
	if err := c.store.SaveProfile(ctx, p); err != nil {
		return ProfileView{}, err
	}

	view := profileToView(*p, store.ProfileSummary{ProfileID: p.ID})
	c.bus.Publish(ctx, event.Event{
		Type:      event.EventProfileUpdated,
		ProfileID: p.ID,
		Payload:   map[string]any{"action": "created", "profileId": p.ID},
	})
	return view, nil
}

// UpdateProfile updates an existing profile's name, description, and/or scan
// configuration without altering its scope authorisation.
func (c *Core) UpdateProfile(ctx context.Context, id string, req UpdateProfileRequest) (ProfileView, error) {
	existing, err := c.store.GetProfile(ctx, id)
	if err != nil {
		return ProfileView{}, err
	}
	if existing == nil {
		return ProfileView{}, fmt.Errorf("%w: %q", ErrProfileNotFound, id)
	}
	if name := strings.TrimSpace(req.Name); name != "" {
		existing.Name = name
	}
	existing.Description = strings.TrimSpace(req.Description)
	if req.ScanConfig != nil {
		if err := ValidateScanConfig(*req.ScanConfig); err != nil {
			return ProfileView{}, err
		}
		existing.ScanConfig = normaliseScanConfig(*req.ScanConfig)
	}
	if err := c.store.SaveProfile(ctx, existing); err != nil {
		return ProfileView{}, err
	}
	c.bus.Publish(ctx, event.Event{
		Type:      event.EventProfileUpdated,
		ProfileID: existing.ID,
		Payload:   map[string]any{"action": "updated", "profileId": existing.ID},
	})
	return c.Profile(ctx, existing.ID)
}

// DuplicateProfile clones an existing profile's targets, consented endpoints,
// and scan configuration into a new profile that explicitly starts unsigned
// (isAuthorized: false) with no signer metadata, proposals, or dismissals.
func (c *Core) DuplicateProfile(ctx context.Context, id string, newName string) (ProfileView, error) {
	src, err := c.store.GetProfile(ctx, id)
	if err != nil {
		return ProfileView{}, err
	}
	if src == nil {
		return ProfileView{}, fmt.Errorf("%w: %q", ErrProfileNotFound, id)
	}
	name := strings.TrimSpace(newName)
	if name == "" {
		name = src.Name + " (Copy)"
	}
	srcScope := decodeProfileScope(src.ScopeJSON)
	cfg := src.ScanConfig
	return c.CreateProfile(ctx, CreateProfileRequest{
		Name:               name,
		Description:        src.Description,
		ScanConfig:         &cfg,
		SeedDomainsList:    srcScope.SeedDomainsList,
		SeedCidrsList:      srcScope.SeedCidrsList,
		SeedReposList:      srcScope.SeedReposList,
		ConsentedEndpoints: srcScope.ConsentedEndpoints,
	})
}

// DeleteProfile deletes a profile and all discovered data belonging to it.
// If it was the persisted active profile, active_profile_id falls back to the
// first remaining profile.
func (c *Core) DeleteProfile(ctx context.Context, id string) error {
	if err := c.store.DeleteProfile(ctx, id); err != nil {
		return err
	}
	active, _ := c.store.GetSetting(ctx, store.ActiveProfileSettingKey)
	if strings.TrimSpace(active) == strings.TrimSpace(id) {
		if remaining, err := c.store.ListProfiles(ctx); err == nil && len(remaining) > 0 {
			_ = c.store.SaveSetting(ctx, store.ActiveProfileSettingKey, remaining[0].ID)
		}
	}
	c.bus.Publish(ctx, event.Event{
		Type:      event.EventProfileUpdated,
		ProfileID: id,
		Payload:   map[string]any{"action": "deleted", "profileId": id},
	})
	return nil
}

// ActiveProfileID returns the persisted active profile ID, falling back to
// DefaultProfileID (or the first existing profile) if none is stored or the
// stored ID no longer exists.
func (c *Core) ActiveProfileID(ctx context.Context) (string, error) {
	saved, err := c.store.GetSetting(ctx, store.ActiveProfileSettingKey)
	if err == nil && strings.TrimSpace(saved) != "" {
		if p, pErr := c.store.GetProfile(ctx, saved); pErr == nil && p != nil {
			return p.ID, nil
		}
	}
	if def, err := c.store.GetProfile(ctx, store.DefaultProfileID); err == nil && def != nil {
		return def.ID, nil
	}
	all, err := c.store.ListProfiles(ctx)
	if err != nil {
		return store.DefaultProfileID, err
	}
	if len(all) > 0 {
		return all[0].ID, nil
	}
	return store.DefaultProfileID, nil
}

// SetActiveProfileID validates that id exists and persists it as the active
// profile for single-user desktop and initial browser loads.
func (c *Core) SetActiveProfileID(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	p, err := c.store.GetProfile(ctx, id)
	if err != nil {
		return err
	}
	if p == nil {
		return fmt.Errorf("%w: %q", ErrProfileNotFound, id)
	}
	if err := c.store.SaveSetting(ctx, store.ActiveProfileSettingKey, p.ID); err != nil {
		return err
	}
	c.bus.Publish(ctx, event.Event{
		Type:      event.EventProfileUpdated,
		ProfileID: p.ID,
		Payload:   map[string]any{"action": "active", "profileId": p.ID},
	})
	return nil
}

// profileScanConfig reads the ScanConfig for the context profile, falling back
// to DefaultScanConfig when no profile row is present.
func (c *Core) profileScanConfig(ctx context.Context) store.ScanConfig {
	p, err := c.store.GetProfile(ctx, store.ProfileFrom(ctx))
	if err != nil || p == nil {
		return store.DefaultScanConfig()
	}
	return normaliseScanConfig(p.ScanConfig)
}

func cleanList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}
