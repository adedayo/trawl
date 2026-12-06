package main

import (
	"context"
	"log"
	"sync"

	cmcrypto "github.com/adedayo/checkmate/pkg/plugin/crypto-inventory"
	"github.com/adedayo/trawl/pkg/contact"
	"github.com/adedayo/trawl/pkg/core"
	"github.com/adedayo/trawl/pkg/cryptoaudit"
	"github.com/adedayo/trawl/pkg/event"
	"github.com/adedayo/trawl/pkg/service"
	"github.com/adedayo/trawl/pkg/store"
	"github.com/adedayo/trawl/pkg/version"
	vprobe "github.com/adedayo/vantage/pkg/probe"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// App is the Wails transport.
//
// It holds no behaviour. Every method here forwards to pkg/core, which is the
// same application layer the container deployment serves over HTTP. Anything
// implemented in this file rather than in core would be a feature the desktop
// build has and the server build silently lacks.
type App struct {
	ctx             context.Context
	core            *core.Core
	profileMu       sync.RWMutex
	activeProfileID string
}

// NewApp creates a new App application struct.
func NewApp(s store.Store, eb event.Bus, registryJSON []byte) (*App, error) {
	c, err := core.New(s, eb, registryJSON)
	if err != nil {
		return nil, err
	}
	return &App{core: c, activeProfileID: core.DefaultProfileID}, nil
}

// ServiceStartup is called by Wails v3 when the desktop application starts.
// The context is saved for subsequent service calls and event bus bridging.
func (a *App) ServiceStartup(ctx context.Context, _ application.ServiceOptions) error {
	a.ctx = ctx

	if err := a.core.Start(ctx); err != nil {
		log.Printf("trawl: could not seed the signal registry: %v", err)
	}
	if activeID, err := a.core.ActiveProfileID(ctx); err == nil && activeID != "" {
		a.profileMu.Lock()
		a.activeProfileID = activeID
		a.profileMu.Unlock()
	}

	// Wire Event Bus to Wails v3 events
	bus := a.core.Bus()
	bus.Subscribe(event.EventAssetUpdated, a.emitToWails)
	bus.Subscribe(event.EventFindingNew, a.emitToWails)
	bus.Subscribe(event.EventScanProgress, a.emitToWails)
	bus.Subscribe(event.EventRegressionNew, a.emitToWails)
	bus.Subscribe(event.EventDataErased, a.emitToWails)
	bus.Subscribe(event.EventProfileUpdated, a.emitToWails)
	return nil
}

func (a *App) currentProfileID() string {
	a.profileMu.RLock()
	id := a.activeProfileID
	a.profileMu.RUnlock()
	if id == "" {
		return core.DefaultProfileID
	}
	return id
}

func (a *App) profileCtx() context.Context {
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return core.WithProfile(ctx, a.currentProfileID())
}

func (a *App) emitEvent(name string, payload any) {
	if wailsApp := application.Get(); wailsApp != nil {
		wailsApp.Event.Emit(name, payload)
	}
}

func (a *App) emitToWails(ctx context.Context, e event.Event) {
	payload := e.Payload
	if payload == nil && e.ProfileID != "" {
		payload = map[string]string{"profileId": e.ProfileID}
	}
	a.emitEvent(string(e.Type), payload)
}

// --- API Methods exposed to Angular ---

// GetVersion reports the build identity of the running application.
//
// This is bound rather than baked into the frontend bundle at build time
// because the two are versioned by the same tag but built by different
// toolchains, and a UI that reports a version the binary does not have is a
// support hazard rather than a convenience.
func (a *App) GetVersion() version.Info {
	return version.Get()
}

// CheckForUpdate checks whether a newer stable release of Trawl is available.
func (a *App) CheckForUpdate() core.UpdateStatus {
	return a.core.CheckForUpdate(a.profileCtx())
}

// --- Scan profiles (Change 027) ---

func (a *App) GetProfiles() ([]core.ProfileView, error) {
	return a.core.Profiles(a.ctx)
}

func (a *App) GetProfile(id string) (core.ProfileView, error) {
	return a.core.Profile(a.ctx, id)
}

func (a *App) CreateProfile(req core.CreateProfileRequest) (core.ProfileView, error) {
	return a.core.CreateProfile(a.ctx, req)
}

func (a *App) UpdateProfile(id string, req core.UpdateProfileRequest) (core.ProfileView, error) {
	return a.core.UpdateProfile(a.ctx, id, req)
}

func (a *App) DuplicateProfile(id string, newName string) (core.ProfileView, error) {
	return a.core.DuplicateProfile(a.ctx, id, newName)
}

func (a *App) DeleteProfile(id string) error {
	if err := a.core.DeleteProfile(a.ctx, id); err != nil {
		return err
	}
	if nextID, err := a.core.ActiveProfileID(a.ctx); err == nil && nextID != "" {
		a.profileMu.Lock()
		a.activeProfileID = nextID
		a.profileMu.Unlock()
	}
	return nil
}

func (a *App) GetActiveProfileID() (string, error) {
	id, err := a.core.ActiveProfileID(a.ctx)
	if err != nil {
		return "", err
	}
	a.profileMu.Lock()
	a.activeProfileID = id
	a.profileMu.Unlock()
	return id, nil
}

func (a *App) SetActiveProfileID(id string) error {
	if err := a.core.SetActiveProfileID(a.ctx, id); err != nil {
		return err
	}
	a.profileMu.Lock()
	a.activeProfileID = id
	a.profileMu.Unlock()
	return nil
}

func (a *App) GetAssets(status store.AssetStatus) ([]store.Asset, error) {
	return a.core.Assets(a.profileCtx(), status)
}

// RemoveAsset deletes an asset and everything recorded against it.
func (a *App) RemoveAsset(id string) error {
	return a.core.RemoveAsset(a.profileCtx(), id)
}

func (a *App) GetFindings(assetID string) ([]store.Finding, error) {
	return a.core.Findings(a.profileCtx(), assetID)
}

// GetFindingIndex lists findings across every source (Change 025).
func (a *App) GetFindingIndex(filter service.FindingFilter) ([]service.FindingSummary, error) {
	return a.core.FindingIndex(a.profileCtx(), filter)
}

// GetFindingDetail returns the drill-down for one finding.
func (a *App) GetFindingDetail(key string) (service.FindingDetail, error) {
	return a.core.FindingDetail(a.profileCtx(), key)
}

// GetFindingChanges reports what moved between two runs; empty ids mean the
// latest run and the run before it.
func (a *App) GetFindingChanges(from string, to string) (service.ChangeSet, error) {
	return a.core.FindingChanges(a.profileCtx(), from, to)
}

// GetScanRuns lists the run ledger, newest first.
func (a *App) GetScanRuns() ([]service.ScanRunView, error) {
	return a.core.ScanRuns(a.profileCtx())
}

// GetHistorySummary returns one point per recorded run from since (RFC 3339).
func (a *App) GetHistorySummary(since string) ([]service.HistoryPoint, error) {
	return a.core.HistorySummary(a.profileCtx(), since)
}

func (a *App) GetSecretFindings(repoURL string) ([]store.SecretFinding, error) {
	return a.core.SecretFindings(a.profileCtx(), repoURL)
}

func (a *App) GetEmailPostures() ([]store.EmailPosture, error) {
	return a.core.EmailPostures(a.profileCtx())
}

func (a *App) ScanEmailPosture(domain string) (store.EmailPosture, error) {
	return a.core.ScanEmailPosture(a.profileCtx(), domain)
}

// --- Measured-state assessment (vantage) ---

// GetDomainAssessments returns the stored assessment for every assessed domain.
func (a *App) GetDomainAssessments() ([]service.DomainAssessment, error) {
	return a.core.Assessments(a.profileCtx())
}

// GetDomainAssessment returns the stored assessment for one domain.
func (a *App) GetDomainAssessment(domain string) (service.DomainAssessment, error) {
	return a.core.Assessment(a.profileCtx(), domain)
}

// AssessDomain runs a scope-bounded assessment and returns the fresh view.
func (a *App) AssessDomain(domain string) (service.DomainAssessment, error) {
	return a.core.AssessDomain(a.profileCtx(), domain)
}

// AssessDomainWithOptions runs a scope-bounded assessment with explicit
// Vantage external discovery and/or opt-in dangling cloud-address identity
// probing (`dangle`).
func (a *App) AssessDomainWithOptions(domain string, opts service.AssessOptions) (service.DomainAssessment, error) {
	return a.core.AssessDomainWithOptions(a.profileCtx(), domain, opts)
}

// ProbeDiscoveredServices runs a bounded Vantage service discovery pass over
// tracked, authorised assets.
func (a *App) ProbeDiscoveredServices(profile string) error {
	if profile == "" {
		profile = string(vprobe.DiscoveryMostCommon)
	}
	return a.core.ProbeDiscoveredServices(a.profileCtx(), vprobe.DiscoveryProfile(profile))
}

func (a *App) GetRegressions() ([]store.Regression, error) {
	return a.core.Regressions(a.profileCtx())
}

func (a *App) GetCalibrationReport(experimentID string, confidence float64) ([]contact.CalibrationReportRow, error) {
	return a.core.CalibrationReport(a.ctx, experimentID, confidence)
}

func (a *App) GetCalibrationExperiments() ([]store.CalibrationExperiment, error) {
	return a.core.CalibrationExperiments(a.ctx)
}

func (a *App) CreateCalibrationExperiment(label string) (*store.CalibrationExperiment, error) {
	return a.core.CreateCalibrationExperiment(a.ctx, label)
}

func (a *App) GetFeedStatuses() ([]store.FeedStatus, error) {
	return a.core.FeedStatuses(a.ctx)
}

func (a *App) RefreshFeeds(epssThreshold float64) ([]store.FeedStatus, error) {
	return a.core.RefreshFeeds(a.profileCtx(), nil, epssThreshold)
}

// RefreshFeed refreshes one catalogue (cisa-kev, epss or nvd) without
// fetching the others.
func (a *App) RefreshFeed(feedName string, epssThreshold float64) ([]store.FeedStatus, error) {
	return a.core.RefreshNamedFeeds(a.profileCtx(), []string{feedName}, nil, epssThreshold)
}

func (a *App) GetAssetSoftware(assetID string) ([]store.AssetSoftware, error) {
	return a.core.AssetSoftware(a.profileCtx(), assetID)
}

func (a *App) GetSoftwareCoverage(assetID string) ([]store.SoftwareCoverage, error) {
	return a.core.SoftwareCoverage(a.profileCtx(), assetID)
}

func (a *App) RefreshCandidates(force bool) (*service.CandidateRefreshSummary, error) {
	return a.core.RefreshCandidates(a.profileCtx(), nil, force)
}

func (a *App) GetAssetContactPanel(assetID string, excludedFactors []string) (service.AssetContactPanel, error) {
	return a.core.AssetContactPanel(a.profileCtx(), assetID, excludedFactors)
}

func (a *App) GetWeaknessContactAggregations() ([]contact.InstanceAggregation, error) {
	return a.core.WeaknessContactAggregations(a.profileCtx())
}

func (a *App) GetCapabilities() core.AgentCapabilities {
	return a.core.Capabilities()
}

func (a *App) GetCryptoAuditReport(policyID string) (*cryptoaudit.ReadinessReport, error) {
	return a.core.CryptoAuditReport(a.profileCtx(), policyID)
}

func (a *App) GetCryptoObservations(assetID string) ([]store.CryptoObservation, error) {
	return a.core.CryptoObservations(a.profileCtx(), assetID)
}

func (a *App) GetCryptoPolicyPacks() []cryptoaudit.PolicyPack {
	return a.core.CryptoPolicyPacks()
}

func (a *App) SetCryptoPolicyPack(policyID string) (cryptoaudit.PolicyPack, error) {
	return a.core.SetCryptoPolicyPack(a.profileCtx(), policyID)
}

func (a *App) ImportCryptoCBOM(sourceName, repoURL, cbomJSON string) (*store.CBOMImport, error) {
	return a.core.ImportCryptoCBOM(a.profileCtx(), sourceName, repoURL, []byte(cbomJSON))
}

func (a *App) ScanPublicRepoCrypto(repoURL, policyID string) (*cmcrypto.ScanResult, error) {
	return a.core.ScanPublicRepoCrypto(a.profileCtx(), repoURL, policyID)
}

func (a *App) GetSetting(key string) (string, error) {
	return a.core.Setting(a.profileCtx(), key)
}

func (a *App) SaveSetting(key string, value string) error {
	return a.core.SaveSetting(a.profileCtx(), key, value)
}

// EraseDiscoveredData clears everything the engine discovered, preserving the
// operator's configuration and authorised scope.
//
// It returns the error rather than swallowing it. This is a destructive action
// the operator is told succeeded, and reporting success for a wipe that failed
// would leave them believing the estate was cleared while every finding
// remained.
func (a *App) EraseDiscoveredData() error {
	return a.core.EraseDiscoveredData(a.profileCtx())
}

func (a *App) DiscoverRelatedDomains(opts service.DiscoveryOptions) (service.DiscoveryResult, error) {
	return a.core.DiscoverRelatedDomains(a.profileCtx(), opts)
}

func (a *App) AuthoriseProposedDomains(domains []string) error {
	return a.core.AuthoriseProposedDomains(a.profileCtx(), domains)
}

func (a *App) DismissProposedDomains(domains []string) error {
	return a.core.DismissProposedDomains(a.profileCtx(), domains)
}

func (a *App) RestoreDismissedDomain(domain string) error {
	return a.core.RestoreDismissedDomain(a.profileCtx(), domain)
}

func (a *App) GetDismissedDomains() []string {
	return a.core.DismissedDomains(a.profileCtx())
}

// TriggerScan starts a scan in the background and returns immediately, so the
// desktop window stays responsive. Completion is announced on the event bus,
// carrying how the scan ended.
//
// The outcome travels with the event rather than being logged and dropped. A
// desktop user has no terminal to read, so an error swallowed into a log line
// leaves the UI unable to tell a scan that failed from one that succeeded —
// and it settles on the reassuring reading.
func (a *App) TriggerScan(domain string, repoURL string) error {
	profileID := a.currentProfileID()
	scanCtx := core.WithProfile(a.ctx, profileID)
	go func() {
		req := core.ScanRequest{Domain: domain, RepoURL: repoURL}
		err := a.core.RunScan(scanCtx, req)
		if err != nil {
			log.Printf("trawl: %v", err)
		}
		a.emitEvent("scan:complete", core.NewScanOutcomeForProfile(profileID, req, err))
	}()
	return nil
}

// CancelScan immediately stops any active scans running for the active profile
// and returns the number of in-flight target scans signalled to cancel.
func (a *App) CancelScan() int {
	return a.core.CancelScan(a.profileCtx())
}
