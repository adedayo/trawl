package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/adedayo/trawl/pkg/store"
	"github.com/adedayo/trawl/pkg/store/sqlite"
)

func TestScanProfiles_CrossProfileIsolationSameDomainAndRepo(t *testing.T) {
	s, err := sqlite.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer s.Close()

	baseCtx := context.Background()
	alpha := &store.ScanProfile{
		ID:          "prof-alpha",
		Name:        "Alpha Estate",
		Description: "First attack surface",
		ScopeJSON:   `{"seedDomainsList":["example.test"],"isAuthorized":true}`,
		ScanConfig:  store.DefaultScanConfig(),
	}
	beta := &store.ScanProfile{
		ID:          "prof-beta",
		Name:        "Beta Estate",
		Description: "Second attack surface",
		ScopeJSON:   `{"seedDomainsList":["example.test"],"isAuthorized":true}`,
		ScanConfig:  store.DefaultScanConfig(),
	}
	if err := s.SaveProfile(baseCtx, alpha); err != nil {
		t.Fatalf("SaveProfile alpha: %v", err)
	}
	if err := s.SaveProfile(baseCtx, beta); err != nil {
		t.Fatalf("SaveProfile beta: %v", err)
	}

	ctxA := store.WithProfile(baseCtx, alpha.ID)
	ctxB := store.WithProfile(baseCtx, beta.ID)

	// Save identical domain and repo in both profiles.
	domA := store.Asset{ID: "example.test", Type: store.AssetTypeDomain, Value: "example.test", Status: store.AssetStatusActive, DiscoverySource: "seed", Confidence: 1}
	domB := store.Asset{ID: "example.test", Type: store.AssetTypeDomain, Value: "example.test", Status: store.AssetStatusActive, DiscoverySource: "seed", Confidence: 1}
	if err := s.SaveAsset(ctxA, &domA); err != nil {
		t.Fatalf("SaveAsset alpha: %v", err)
	}
	if err := s.SaveAsset(ctxB, &domB); err != nil {
		t.Fatalf("SaveAsset beta: %v", err)
	}
	if domA.ID == domB.ID {
		t.Fatalf("expected distinct scoped asset IDs across profiles, both got %q", domA.ID)
	}

	// Independent email postures for the same domain.
	if err := s.SaveEmailPosture(ctxA, &store.EmailPosture{
		Domain: "example.test", DMARCPolicy: "reject", Priority: store.SeverityInfo,
		SPF: store.EmailControl{State: store.CoverageOK},
	}); err != nil {
		t.Fatalf("SaveEmailPosture alpha: %v", err)
	}
	if err := s.SaveEmailPosture(ctxB, &store.EmailPosture{
		Domain: "example.test", DMARCPolicy: "none", Priority: store.SeverityHigh,
		SPF: store.EmailControl{State: store.CoverageNotFound},
	}); err != nil {
		t.Fatalf("SaveEmailPosture beta: %v", err)
	}

	// Independent findings and scan runs.
	fA := store.Finding{
		ID: store.ScanFindingID(domA.ID, "tmpl-1", "https://example.test"), AssetID: domA.ID,
		Title: "Alpha finding", Severity: store.SeverityHigh, Priority: "high", Category: "web",
	}
	fB := store.Finding{
		ID: store.ScanFindingID(domB.ID, "tmpl-1", "https://example.test"), AssetID: domB.ID,
		Title: "Beta finding", Severity: store.SeverityLow, Priority: "low", Category: "web",
	}
	if err := s.SaveFinding(ctxA, &fA); err != nil {
		t.Fatalf("SaveFinding alpha: %v", err)
	}
	if err := s.SaveFinding(ctxB, &fB); err != nil {
		t.Fatalf("SaveFinding beta: %v", err)
	}

	// Same repository secret in both profiles must not collide or cross-resolve.
	repoA := store.Asset{ID: "repo-a", Type: store.AssetTypeRepository, Value: "https://github.com/org/repo", Status: store.AssetStatusActive, DiscoverySource: "checkmate", Confidence: 1}
	repoB := store.Asset{ID: "repo-b", Type: store.AssetTypeRepository, Value: "https://github.com/org/repo", Status: store.AssetStatusActive, DiscoverySource: "checkmate", Confidence: 1}
	if err := s.SaveAsset(ctxA, &repoA); err != nil {
		t.Fatalf("SaveAsset repoA: %v", err)
	}
	if err := s.SaveAsset(ctxB, &repoB); err != nil {
		t.Fatalf("SaveAsset repoB: %v", err)
	}
	baseSecretID := store.SecretFindingID("https://github.com/org/repo", "rule-1", "cfg.env", "sha256:abc")
	sfA := store.SecretFinding{ID: baseSecretID, AssetID: repoA.ID, RepoURL: "https://github.com/org/repo", RuleID: "rule-1", SecretType: "key", RedactedRef: "sha256:abc", FilePath: "cfg.env", StartLine: 1}
	sfB := store.SecretFinding{ID: baseSecretID, AssetID: repoB.ID, RepoURL: "https://github.com/org/repo", RuleID: "rule-1", SecretType: "key", RedactedRef: "sha256:abc", FilePath: "cfg.env", StartLine: 1}
	if err := s.SaveSecretFinding(ctxA, &sfA); err != nil {
		t.Fatalf("SaveSecretFinding alpha: %v", err)
	}
	if err := s.SaveSecretFinding(ctxB, &sfB); err != nil {
		t.Fatalf("SaveSecretFinding beta: %v", err)
	}
	if sfA.ID == sfB.ID {
		t.Fatalf("expected distinct secret IDs across profiles, both got %q", sfA.ID)
	}
	// Resolving secrets in alpha must not resolve secrets in beta.
	if resolved, err := s.ResolveSecretFindings(ctxA, "https://github.com/org/repo", map[string]bool{}); err != nil || resolved != 1 {
		t.Fatalf("ResolveSecretFindings alpha = %d, %v; want 1, nil", resolved, err)
	}
	betaSecrets, err := s.GetSecretFindings(ctxB, "https://github.com/org/repo")
	if err != nil || len(betaSecrets) != 1 || betaSecrets[0].Status != store.FindingOpen {
		t.Fatalf("beta secrets after alpha resolution = %+v, %v; want 1 open", betaSecrets, err)
	}

	// Verify reads in alpha never leak beta.
	assetsA, err := s.GetAssets(ctxA, "")
	if err != nil || len(assetsA) != 2 {
		t.Fatalf("GetAssets alpha = %d, %v; want 2", len(assetsA), err)
	}
	if leaked, err := s.GetAssetByID(ctxA, domB.ID); err != nil || leaked != nil {
		t.Fatalf("GetAssetByID cross-profile = %+v, %v; want nil, nil", leaked, err)
	}
	findingsA, err := s.GetFindings(ctxA, "")
	if err != nil || len(findingsA) != 1 || findingsA[0].Title != "Alpha finding" {
		t.Fatalf("GetFindings alpha = %+v, %v", findingsA, err)
	}
	posturesA, err := s.GetEmailPostures(ctxA)
	if err != nil || len(posturesA) != 1 || posturesA[0].DMARCPolicy != "reject" {
		t.Fatalf("GetEmailPostures alpha = %+v, %v", posturesA, err)
	}
	posturesB, err := s.GetEmailPostures(ctxB)
	if err != nil || len(posturesB) != 1 || posturesB[0].DMARCPolicy != "none" {
		t.Fatalf("GetEmailPostures beta = %+v, %v", posturesB, err)
	}

	// Record a scan run in alpha only; beta must see 0 runs and summaries.
	now := time.Now().UTC()
	if err := s.RecordScanRun(ctxA, &store.ScanRun{
		ID: "run-alpha-1", Kind: store.RunAssessment, AssetID: domA.ID, Outcome: "completed",
		StartedAt: now, FinishedAt: now,
	}); err != nil {
		t.Fatalf("RecordScanRun alpha: %v", err)
	}
	runsB, err := s.GetScanRuns(ctxB, 0)
	if err != nil || len(runsB) != 0 {
		t.Fatalf("GetScanRuns beta = %+v, %v; want empty", runsB, err)
	}

	// Summaries reflect per-profile counts accurately.
	sums, err := s.ProfileSummaries(baseCtx)
	if err != nil {
		t.Fatalf("ProfileSummaries: %v", err)
	}
	if sums[alpha.ID].AssetCount != 2 || sums[alpha.ID].OpenFindingCount != 1 || sums[alpha.ID].LastScanAt == nil {
		t.Fatalf("unexpected alpha summary: %+v", sums[alpha.ID])
	}
	if sums[beta.ID].AssetCount != 2 || sums[beta.ID].OpenFindingCount != 2 || sums[beta.ID].LastScanAt != nil {
		t.Fatalf("unexpected beta summary: %+v", sums[beta.ID])
	}

	// Erasing alpha must leave beta intact and preserve alpha's profile row.
	if err := s.EraseDiscoveredData(ctxA); err != nil {
		t.Fatalf("EraseDiscoveredData alpha: %v", err)
	}
	if got, _ := s.GetAssets(ctxA, ""); len(got) != 0 {
		t.Fatalf("alpha assets after erase = %d; want 0", len(got))
	}
	if got, _ := s.GetAssets(ctxB, ""); len(got) != 2 {
		t.Fatalf("beta assets after alpha erase = %d; want 2", len(got))
	}
	if got, _ := s.GetEmailPostures(ctxB); len(got) != 1 {
		t.Fatalf("beta email postures after alpha erase = %d; want 1", len(got))
	}
	if p, err := s.GetProfile(baseCtx, alpha.ID); err != nil || p == nil {
		t.Fatalf("alpha profile disappeared after EraseDiscoveredData: %v", err)
	}
}

func TestScanProfiles_DeleteAndConstraints(t *testing.T) {
	s, err := sqlite.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer s.Close()

	ctx := context.Background()

	// Refuses deleting the last remaining profile.
	if err := s.DeleteProfile(ctx, store.DefaultProfileID); !errors.Is(err, sqlite.ErrLastProfile) {
		t.Fatalf("DeleteProfile last profile = %v; want ErrLastProfile", err)
	}

	// Duplicate names (case-insensitive) are rejected.
	if err := s.SaveProfile(ctx, &store.ScanProfile{
		ID: "prof-dup", Name: "default", ScanConfig: store.DefaultScanConfig(),
	}); !errors.Is(err, sqlite.ErrDuplicateProfileName) {
		t.Fatalf("SaveProfile duplicate name = %v; want ErrDuplicateProfileName", err)
	}

	// Create and then delete a second profile with data.
	p2 := &store.ScanProfile{ID: "prof-2", Name: "Staging", ScanConfig: store.DefaultScanConfig()}
	if err := s.SaveProfile(ctx, p2); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	ctx2 := store.WithProfile(ctx, p2.ID)
	a := store.Asset{ID: "stg.test", Type: store.AssetTypeDomain, Value: "stg.test", Status: store.AssetStatusActive, DiscoverySource: "seed", Confidence: 1}
	if err := s.SaveAsset(ctx2, &a); err != nil {
		t.Fatalf("SaveAsset: %v", err)
	}
	if err := s.DeleteProfile(ctx, p2.ID); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}
	if got, err := s.GetProfile(ctx, p2.ID); err != nil || got != nil {
		t.Fatalf("GetProfile after delete = %+v, %v; want nil", got, err)
	}
	if got, _ := s.GetAssets(ctx2, ""); len(got) != 0 {
		t.Fatalf("expected assets deleted with profile, got %d", len(got))
	}
}

func TestMigrationToV12PreservesLegacyScopeAndAllowsCrossProfileOverlap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(schemaAsShipped); err != nil {
		t.Fatal(err)
	}
	legacyScope := `{"seedDomainsList":["legacy.example"],"isAuthorized":true,"signerName":"Ada"}`
	if _, err := raw.Exec(`INSERT INTO settings (key, value, updated_at) VALUES ('scope_settings', ?, '2026-01-01T00:00:00Z')`, legacyScope); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO assets (id, type, value, status, discovery_source, confidence, first_seen, last_seen)
		VALUES ('legacy.example','domain','legacy.example','active','seed',1.0,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO email_postures (domain, spf_valid, dkim_found, dmarc_policy, priority, last_checked)
		VALUES ('legacy.example', 1, 1, 'reject', 'info', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	s, err := sqlite.NewSQLiteStore(path)
	if err != nil {
		t.Fatalf("NewSQLiteStore migrated: %v", err)
	}
	defer s.Close()

	ctx := context.Background()
	def, err := s.GetProfile(ctx, store.DefaultProfileID)
	if err != nil || def == nil {
		t.Fatalf("default profile missing after migration: %v", err)
	}
	if def.ScopeJSON != legacyScope {
		t.Fatalf("migrated ScopeJSON = %q; want %q", def.ScopeJSON, legacyScope)
	}

	// Pre-existing asset and email posture remain accessible in default.
	assets, err := s.GetAssets(ctx, "")
	if err != nil || len(assets) != 1 || assets[0].ID != "legacy.example" {
		t.Fatalf("migrated default assets = %+v, %v", assets, err)
	}
	postures, err := s.GetEmailPostures(ctx)
	if err != nil || len(postures) != 1 || postures[0].Domain != "legacy.example" {
		t.Fatalf("migrated default email postures = %+v, %v", postures, err)
	}

	// Rebuilt constraints allow a second profile to track the exact same domain.
	if err := s.SaveProfile(ctx, &store.ScanProfile{ID: "prof-second", Name: "Second", ScanConfig: store.DefaultScanConfig()}); err != nil {
		t.Fatalf("SaveProfile second: %v", err)
	}
	ctx2 := store.WithProfile(ctx, "prof-second")
	dup := store.Asset{ID: "legacy.example", Type: store.AssetTypeDomain, Value: "legacy.example", Status: store.AssetStatusActive, DiscoverySource: "seed", Confidence: 1}
	if err := s.SaveAsset(ctx2, &dup); err != nil {
		t.Fatalf("SaveAsset in second profile after v12 rebuild failed: %v", err)
	}
	if err := s.SaveEmailPosture(ctx2, &store.EmailPosture{Domain: "legacy.example", DMARCPolicy: "none", Priority: store.SeverityHigh}); err != nil {
		t.Fatalf("SaveEmailPosture in second profile after v12 rebuild failed: %v", err)
	}
}
