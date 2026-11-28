package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/adedayo/trawl/pkg/feed"
	"github.com/adedayo/trawl/pkg/store"
)

func TestProfiles_FailClosedUnsignedCreationAndDuplication(t *testing.T) {
	ctx := context.Background()
	c := newTestCore(t)

	// Authorise the default profile.
	if err := c.SaveScope(ctx, Scope{
		SeedDomainsList:    []string{"prod.example"},
		ConsentedEndpoints: []string{"crt.sh"},
		IsAuthorized:       true,
		SignerName:         "Jane Doe",
		SignerTitle:        "CISO",
		AuthorizationDate:  "2026-10-01",
	}); err != nil {
		t.Fatalf("SaveScope default: %v", err)
	}

	// Create a second profile with targets: must start unsigned and refuse scans.
	created, err := c.CreateProfile(ctx, CreateProfileRequest{
		Name:            "Staging",
		Description:     "Pre-production estate",
		SeedDomainsList: []string{"staging.example"},
	})
	if err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	if created.Scope.IsAuthorized {
		t.Fatal("newly created profile must start unsigned (isAuthorized: false)")
	}
	stagingCtx := store.WithProfile(ctx, created.ID)
	if c.Scope(stagingCtx).Authorised() {
		t.Fatal("unsigned new profile was treated as authorised")
	}
	view, err := c.AssessDomain(stagingCtx, "staging.example")
	if err != nil {
		t.Fatalf("AssessDomain on unsigned profile errored: %v", err)
	}
	if view.Outcome != "refused" {
		t.Fatalf("AssessDomain outcome on unsigned profile = %q; want refused", view.Outcome)
	}

	// Duplicate the authorised default profile: targets & config copy, authorisation MUST clear.
	customCfg := store.DefaultScanConfig()
	customCfg.EnableServiceProbe = false
	customCfg.ServiceProbeProfile = "extended"
	if _, err := c.UpdateProfile(ctx, store.DefaultProfileID, UpdateProfileRequest{
		Name:        "Default",
		Description: "Production estate",
		ScanConfig:  &customCfg,
	}); err != nil {
		t.Fatalf("UpdateProfile default: %v", err)
	}

	dup, err := c.DuplicateProfile(ctx, store.DefaultProfileID, "Prod Copy")
	if err != nil {
		t.Fatalf("DuplicateProfile: %v", err)
	}
	if dup.Scope.IsAuthorized || dup.Scope.SignerName != "" {
		t.Fatalf("duplicated profile inherited authorisation: %+v", dup.Scope)
	}
	if len(dup.Scope.SeedDomainsList) != 1 || dup.Scope.SeedDomainsList[0] != "prod.example" {
		t.Fatalf("duplicated profile did not copy seed domains: %+v", dup.Scope.SeedDomainsList)
	}
	if dup.ScanConfig.EnableServiceProbe != false || dup.ScanConfig.ServiceProbeProfile != "extended" {
		t.Fatalf("duplicated profile did not copy scan config: %+v", dup.ScanConfig)
	}
}

func TestProfiles_ScanConfigValidationAndCapabilityToggles(t *testing.T) {
	ctx := context.Background()
	c := newTestCore(t)

	badAssessment := store.DefaultScanConfig()
	badAssessment.AssessmentProfile = "not-a-real-profile"
	if _, err := c.CreateProfile(ctx, CreateProfileRequest{
		Name:       "BadAssessment",
		ScanConfig: &badAssessment,
	}); err == nil {
		t.Fatal("expected invalid AssessmentProfile to be rejected")
	}

	badProbe := store.DefaultScanConfig()
	badProbe.ServiceProbeProfile = "port-1-65535"
	if _, err := c.CreateProfile(ctx, CreateProfileRequest{
		Name:       "BadProbe",
		ScanConfig: &badProbe,
	}); err == nil {
		t.Fatal("expected invalid ServiceProbeProfile to be rejected")
	}

	// A profile with every scan capability disabled runs RunScan as a no-op
	// without touching network/email/assessment/secret paths.
	allOff := store.ScanConfig{
		EnableSubdomainDiscovery: false,
		EnableDomainAssessment:   false,
		EnableEmailPosture:       false,
		EnableServiceProbe:       false,
		EnableSecretScan:         false,
		ServiceProbeProfile:      "most-common",
	}
	p, err := c.CreateProfile(ctx, CreateProfileRequest{
		Name:       "Dry Profile",
		ScanConfig: &allOff,
	})
	if err != nil {
		t.Fatalf("CreateProfile allOff: %v", err)
	}
	pCtx := store.WithProfile(ctx, p.ID)
	if err := c.RunScan(pCtx, ScanRequest{Domain: "example.invalid", RepoURL: "https://example.invalid/repo.git"}); err != nil {
		t.Fatalf("RunScan with all capabilities disabled returned error: %v", err)
	}
}

func TestProfiles_ActiveProfileFallbackAndGlobalFeedEvaluation(t *testing.T) {
	ctx := context.Background()
	c := newTestCore(t)

	p2, err := c.CreateProfile(ctx, CreateProfileRequest{Name: "Second"})
	if err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}

	if err := c.SetActiveProfileID(ctx, "does-not-exist"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("SetActiveProfileID unknown = %v; want ErrProfileNotFound", err)
	}
	if err := c.SetActiveProfileID(ctx, p2.ID); err != nil {
		t.Fatalf("SetActiveProfileID: %v", err)
	}
	active, err := c.ActiveProfileID(ctx)
	if err != nil || active != p2.ID {
		t.Fatalf("ActiveProfileID = %q, %v; want %q", active, err, p2.ID)
	}

	// Seed a CVE finding inside the non-default profile and apply a global KEV
	// snapshot from the default context: global feed evaluation must still
	// elevate the finding in profile p2!
	ctx2 := store.WithProfile(ctx, p2.ID)
	asset2 := store.Asset{ID: "app.second.test", Type: store.AssetTypeDomain, Value: "app.second.test", Status: store.AssetStatusActive, DiscoverySource: "seed", Confidence: 1}
	if err := c.Store().SaveAsset(ctx2, &asset2); err != nil {
		t.Fatalf("SaveAsset: %v", err)
	}
	f2 := store.Finding{
		ID: store.ScanFindingID(asset2.ID, "cve-check", "https://app.second.test"), AssetID: asset2.ID,
		Title: "CVE test", Severity: store.SeverityMedium, Priority: "medium", CVE: "CVE-2026-9999", Category: "cve",
	}
	if err := c.Store().SaveFinding(ctx2, &f2); err != nil {
		t.Fatalf("SaveFinding: %v", err)
	}
	kevTrue := true
	snap := &feed.Snapshot{
		ID:            "kev-snap-1",
		Feed:          feed.KEV,
		SourceURL:     "https://example.test/kev.json",
		RetrievedAt:   time.Now().UTC(),
		ContentDigest: "sha256:test",
		RecordCount:   1,
		Records: map[string]feed.Record{
			"CVE-2026-9999": {CVE: "CVE-2026-9999", KEVListed: &kevTrue},
		},
	}
	if _, err := c.ApplyFeedSnapshot(ctx, snap, 0.3); err != nil {
		t.Fatalf("ApplyFeedSnapshot: %v", err)
	}
	gotFindings, err := c.Findings(ctx2, "")
	if err != nil || len(gotFindings) != 1 {
		t.Fatalf("Findings in p2 = %+v, %v", gotFindings, err)
	}
	if !gotFindings[0].KEVListed || gotFindings[0].Priority != string(store.SeverityCritical) {
		t.Fatalf("global KEV snapshot did not re-evaluate finding in non-default profile: %+v", gotFindings[0])
	}

	// Deleting the active profile falls back active_profile_id to remaining profile.
	if err := c.DeleteProfile(ctx, p2.ID); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}
	fallback, err := c.ActiveProfileID(ctx)
	if err != nil || fallback != store.DefaultProfileID {
		t.Fatalf("ActiveProfileID after deleting active = %q, %v; want %q", fallback, err, store.DefaultProfileID)
	}
}
