package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/adedayo/trawl/config/signals"
	"github.com/adedayo/trawl/pkg/core"
	"github.com/adedayo/trawl/pkg/event"
	"github.com/adedayo/trawl/pkg/service"
	"github.com/adedayo/trawl/pkg/store"
	"github.com/adedayo/trawl/pkg/store/sqlite"
	"github.com/adedayo/trawl/pkg/version"
	vprobe "github.com/adedayo/vantage/pkg/probe"
)

// maxBodyBytes bounds ingest payloads. Scan output is large but not unbounded.
const maxBodyBytes = 32 << 20 // 32 MiB

// server holds the dependencies shared by every HTTP handler.
//
// This process is the sole ingest target and job broker for the compose
// deployment: workers poll it for work and post results back to it. There is
// no separate backend database service — state lives in SQLite alongside it.
//
// It holds a *core.Core rather than a store because it is a transport. Every
// decision belongs to the application layer, which the desktop build serves
// over Wails IPC; a handler that decided anything here would be a feature the
// container has and the desktop lacks, or the reverse.
type server struct {
	core   *core.Core
	store  store.Store
	bus    event.Bus
	events *broadcaster
	token  string // optional bearer token; empty disables auth

	scanMode scanMode

	// inflight tracks background work so that shutdown can wait for it.
	// Without it, a SIGTERM during a scan abandons the run halfway through and
	// leaves a partial inventory that is indistinguishable from a complete one.
	inflight sync.WaitGroup
}

func runServer() {
	cfg := loadRuntimeConfig()
	cfg.announce()

	dbStore, err := store.Open(cfg.dbDSN)
	if err != nil {
		log.Fatalf("failed to open the store: %v", err)
	}
	defer dbStore.Close()

	bus := event.NewMemoryBus()
	app, err := core.New(dbStore, bus, signals.RegistryJSON())
	if err != nil {
		log.Fatalf("failed to initialize the application layer: %v", err)
	}
	if err := app.Start(context.Background()); err != nil {
		log.Printf("WARNING: could not seed the signal registry: %v", err)
	}

	srv := &server{
		core:     app,
		store:    dbStore,
		bus:      bus,
		events:   newBroadcaster(bus),
		token:    cfg.token,
		scanMode: cfg.scanMode,
	}

	mux := http.NewServeMux()
	srv.routes(mux)

	httpServer := &http.Server{
		Addr:              cfg.addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// An autoscaled platform starts and stops this process routinely, so
	// shutdown is a normal event rather than an exceptional one. Treating it
	// as exceptional is how a mid-write SQLite transaction becomes a corrupt
	// database on an ordinary scale-down.
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)

	feedCtx, stopFeeds := context.WithCancel(context.Background())
	defer stopFeeds()
	if cfg.feedRefreshInterval > 0 && !cfg.managed {
		srv.startFeedScheduler(feedCtx, cfg.feedRefreshInterval, cfg.epssThreshold)
	}

	go func() {
		<-shutdown
		log.Println("Shutdown signalled; draining connections and work in flight.")
		stopFeeds()

		ctx, cancel := context.WithTimeout(context.Background(), cfg.shutdownGrace)
		defer cancel()

		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("graceful shutdown did not complete: %v", err)
		}
		srv.waitForInflight(cfg.shutdownGrace)
	}()

	log.Printf("Trawl server listening on %s", cfg.addr)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server failed: %v", err)
	}
	log.Println("Trawl server stopped.")
}

// waitForInflight blocks until background work finishes or the grace period
// expires, reporting which of the two happened.
//
// The wait is bounded because the platform's own grace period is bounded:
// waiting past it does not save the work, it merely replaces an orderly stop
// with a kill.
func (s *server) waitForInflight(grace time.Duration) {
	done := make(chan struct{})
	go func() {
		s.inflight.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(grace):
		log.Println("WARNING: work was still in flight at shutdown and has been abandoned; " +
			"its results are incomplete and will not have been recorded.")
	}
}

func (s *server) startFeedScheduler(ctx context.Context, interval time.Duration, epssThreshold float64) {
	s.inflight.Add(1)
	go func() {
		defer s.inflight.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := s.core.RefreshFeeds(ctx, nil, epssThreshold); err != nil {
					log.Printf("scheduled feed refresh completed with errors: %v", err)
				}
			}
		}
	}()
}

func (s *server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", s.handleHealth)

	// Build identity. Served because a container operator has no other way to
	// ask: the desktop build reports its version over IPC, and a deployment
	// that cannot state which binary it is running cannot be reasoned about
	// when its results disagree with another instance's.
	mux.HandleFunc("GET /api/v1/version", s.handleGetVersion)
	mux.HandleFunc("GET /api/v1/capabilities", s.handleGetCapabilities)
	mux.HandleFunc("GET /api/v1/update", s.handleCheckForUpdate)

	// Scan profiles (Change 027). Literal /active routes are more specific than
	// {id} and win in net/http's ServeMux.
	mux.HandleFunc("GET /api/v1/profiles", s.handleGetProfiles)
	mux.HandleFunc("POST /api/v1/profiles", s.authed(s.handleCreateProfile))
	mux.HandleFunc("GET /api/v1/profiles/active", s.handleGetActiveProfileID)
	mux.HandleFunc("PUT /api/v1/profiles/active", s.authed(s.handleSetActiveProfileID))
	mux.HandleFunc("GET /api/v1/profiles/{id}", s.handleGetProfile)
	mux.HandleFunc("PUT /api/v1/profiles/{id}", s.authed(s.handleUpdateProfile))
	mux.HandleFunc("DELETE /api/v1/profiles/{id}", s.authed(s.handleDeleteProfile))
	mux.HandleFunc("POST /api/v1/profiles/{id}/duplicate", s.authed(s.handleDuplicateProfile))

	// Read API consumed by the dashboard. Every capability the desktop build
	// exposes over Wails IPC has an equivalent here; the two are kept in step
	// by both delegating to pkg/core.
	mux.HandleFunc("GET /api/v1/assets", s.scoped(s.handleGetAssets))
	mux.HandleFunc("DELETE /api/v1/assets/{id}", s.authed(s.scoped(s.handleRemoveAsset)))
	mux.HandleFunc("GET /api/v1/findings", s.scoped(s.handleGetFindings))
	// Change 025: the unified findings list, one finding's drill-down, and the
	// history views. The literal paths are more specific than {key} and win.
	mux.HandleFunc("GET /api/v1/findings/index", s.scoped(s.handleGetFindingIndex))
	mux.HandleFunc("GET /api/v1/findings/changes", s.scoped(s.handleGetFindingChanges))
	mux.HandleFunc("GET /api/v1/findings/{key}", s.scoped(s.handleGetFindingDetail))
	mux.HandleFunc("GET /api/v1/scans", s.scoped(s.handleGetScanRuns))
	mux.HandleFunc("GET /api/v1/history/summary", s.scoped(s.handleGetHistorySummary))
	mux.HandleFunc("GET /api/v1/secret-findings", s.scoped(s.handleGetSecretFindings))
	mux.HandleFunc("GET /api/v1/email-postures", s.scoped(s.handleGetEmailPostures))
	// Triggering an email-posture scan reaches a third party's DNS, so it is
	// authed — and it exists at all because the desktop build can run one. A
	// capability present on one transport and absent on the other is the
	// defect this capability was written to prevent.
	mux.HandleFunc("POST /api/v1/email-postures/{domain}", s.authed(s.scoped(s.handleScanEmailPosture)))
	mux.HandleFunc("GET /api/v1/regressions", s.scoped(s.handleGetRegressions))
	mux.HandleFunc("GET /api/v1/calibration/report", s.handleGetCalibrationReport)
	mux.HandleFunc("GET /api/v1/calibration/experiments", s.handleGetCalibrationExperiments)
	mux.HandleFunc("POST /api/v1/calibration/experiments", s.authed(s.handleCreateCalibrationExperiment))
	mux.HandleFunc("GET /api/v1/feeds", s.handleGetFeedStatuses)
	mux.HandleFunc("POST /api/v1/feeds/refresh", s.authed(s.scoped(s.handleRefreshFeeds)))
	mux.HandleFunc("POST /api/v1/feeds/snapshot", s.authed(s.scoped(s.handleIngestFeedSnapshot)))
	mux.HandleFunc("GET /api/v1/software", s.scoped(s.handleGetAssetSoftware))
	mux.HandleFunc("GET /api/v1/software/coverage", s.scoped(s.handleGetSoftwareCoverage))
	mux.HandleFunc("POST /api/v1/candidates/refresh", s.authed(s.scoped(s.handleRefreshCandidates)))
	mux.HandleFunc("GET /api/v1/contact/assets/{id}", s.scoped(s.handleGetAssetContactPanel))
	mux.HandleFunc("GET /api/v1/contact/weaknesses", s.scoped(s.handleGetWeaknessContactAggregations))
	mux.HandleFunc("GET /api/v1/crypto/report", s.scoped(s.handleGetCryptoAuditReport))
	mux.HandleFunc("GET /api/v1/crypto/observations", s.scoped(s.handleGetCryptoObservations))
	mux.HandleFunc("GET /api/v1/crypto/policies", s.handleGetCryptoPolicyPacks)
	mux.HandleFunc("PUT /api/v1/crypto/policy", s.authed(s.scoped(s.handleSetCryptoPolicyPack)))
	mux.HandleFunc("POST /api/v1/crypto/cbom/import", s.authed(s.scoped(s.handleImportCryptoCBOM)))
	mux.HandleFunc("POST /api/v1/crypto/repos/scan", s.authed(s.scoped(s.handleScanPublicRepoCrypto)))
	mux.HandleFunc("GET /api/v1/jobs", s.scoped(s.handleGetJobs))

	// Measured-state assessment.
	mux.HandleFunc("GET /api/v1/assessments", s.scoped(s.handleGetAssessments))
	mux.HandleFunc("GET /api/v1/assessments/{domain}", s.scoped(s.handleGetAssessment))
	mux.HandleFunc("POST /api/v1/assessments/{domain}", s.authed(s.scoped(s.handleAssessDomain)))
	mux.HandleFunc("POST /api/v1/service-probes", s.authed(s.scoped(s.handleProbeDiscoveredServices)))

	// Scope, settings and scan control. These mutate, so they are authed even
	// though the read API is not: an unauthenticated caller must not be able
	// to widen the authorisation and then scan against it.
	mux.HandleFunc("GET /api/v1/scope", s.scoped(s.handleGetScope))
	mux.HandleFunc("PUT /api/v1/scope", s.authed(s.scoped(s.handleSaveScope)))
	mux.HandleFunc("GET /api/v1/settings/{key}", s.scoped(s.handleGetSetting))
	mux.HandleFunc("PUT /api/v1/settings/{key}", s.authed(s.scoped(s.handleSaveSetting)))
	mux.HandleFunc("POST /api/v1/scans", s.authed(s.scoped(s.handleTriggerScan)))
	mux.HandleFunc("POST /api/v1/scans/cancel", s.authed(s.scoped(s.handleCancelScan)))
	mux.HandleFunc("DELETE /api/v1/discovered-data", s.authed(s.scoped(s.handleEraseDiscoveredData)))

	// Discovery and the authorisation decisions taken on its proposals. Every
	// one of these is authenticated: discovery reaches a third party, and the
	// authorise route widens the scope the scanner will act on.
	mux.HandleFunc("POST /api/v1/discovery/related", s.authed(s.scoped(s.handleDiscoverRelated)))
	mux.HandleFunc("POST /api/v1/discovery/authorise", s.authed(s.scoped(s.handleAuthoriseProposed)))
	mux.HandleFunc("POST /api/v1/discovery/dismiss", s.authed(s.scoped(s.handleDismissProposed)))
	mux.HandleFunc("POST /api/v1/discovery/restore", s.authed(s.scoped(s.handleRestoreDismissed)))
	mux.HandleFunc("GET /api/v1/discovery/dismissed", s.scoped(s.handleGetDismissed))

	// Job queue consumed by worker containers.
	mux.HandleFunc("POST /api/jobs", s.authed(s.scoped(s.handleEnqueueJob)))
	mux.HandleFunc("GET /api/jobs/pop", s.authed(s.handlePopJob))
	mux.HandleFunc("POST /api/jobs/complete", s.authed(s.handleCompleteJob))

	// Result ingest posted by worker containers.
	mux.HandleFunc("POST /api/ingest/discovery", s.authed(s.scoped(s.handleIngestDiscovery)))
	mux.HandleFunc("POST /api/ingest/scan", s.authed(s.scoped(s.handleIngestScan)))
	mux.HandleFunc("POST /api/ingest/secrets", s.authed(s.scoped(s.handleIngestSecrets)))
	mux.HandleFunc("POST /api/ingest/email-posture", s.authed(s.scoped(s.handleIngestEmailPosture)))

	mux.HandleFunc("GET /api/v1/events", s.handleEventStream)
	mux.HandleFunc("/ws", s.handleWebSocket)

	// The dashboard, in builds that embed it. Registered last so that no
	// static path can shadow an API route.
	s.mountDashboard(mux)
}

// authed wraps a handler with bearer-token checking. When no token is
// configured the wrapper is a pass-through, which keeps loopback-only
// deployments frictionless while still allowing the token to be required.
func (s *server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && r.Header.Get("Authorization") != "Bearer "+s.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// scoped resolves the target scan profile from X-Trawl-Profile or ?profile=.
// Omitting both selects DefaultProfileID for backward compatibility. Naming an
// unknown profile fails closed with HTTP 404 rather than falling back.
func (s *server) scoped(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimSpace(r.Header.Get("X-Trawl-Profile"))
		if raw == "" {
			raw = strings.TrimSpace(r.URL.Query().Get("profile"))
		}
		if raw == "" {
			next(w, r.WithContext(core.WithProfile(r.Context(), core.DefaultProfileID)))
			return
		}
		exists, err := s.core.ProfileExists(r.Context(), raw)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !exists {
			writeError(w, http.StatusNotFound, fmt.Errorf("%w: %q", core.ErrProfileNotFound, raw))
			return
		}
		next(w, r.WithContext(core.WithProfile(r.Context(), raw)))
	}
}

// ─── Scan profiles ───────────────────────────────────────────────────────────

func (s *server) handleGetProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.core.Profiles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, profiles)
}

func (s *server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	profile, err := s.core.Profile(r.Context(), r.PathValue("id"))
	if errors.Is(err, core.ErrProfileNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *server) handleCreateProfile(w http.ResponseWriter, r *http.Request) {
	var req core.CreateProfileRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	profile, err := s.core.CreateProfile(r.Context(), req)
	if errors.Is(err, sqlite.ErrDuplicateProfileName) {
		writeError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, profile)
}

func (s *server) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	var req core.UpdateProfileRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	profile, err := s.core.UpdateProfile(r.Context(), r.PathValue("id"), req)
	if errors.Is(err, core.ErrProfileNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if errors.Is(err, sqlite.ErrDuplicateProfileName) {
		writeError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *server) handleDuplicateProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	profile, err := s.core.DuplicateProfile(r.Context(), r.PathValue("id"), req.Name)
	if errors.Is(err, core.ErrProfileNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if errors.Is(err, sqlite.ErrDuplicateProfileName) {
		writeError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, profile)
}

func (s *server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	err := s.core.DeleteProfile(r.Context(), r.PathValue("id"))
	if errors.Is(err, sqlite.ErrProfileNotFound) || errors.Is(err, core.ErrProfileNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if errors.Is(err, sqlite.ErrLastProfile) {
		writeError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *server) handleGetActiveProfileID(w http.ResponseWriter, r *http.Request) {
	id, err := s.core.ActiveProfileID(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"profileId": id})
}

func (s *server) handleSetActiveProfileID(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProfileID string `json:"profileId"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	err := s.core.SetActiveProfileID(r.Context(), req.ProfileID)
	if errors.Is(err, core.ErrProfileNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"profileId": req.ProfileID})
}

// ─── Read API ────────────────────────────────────────────────────────────────

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleGetVersion reports the build identity of the running server.
//
// It reads from pkg/version, the same source the desktop binding reports, so
// the two deployments cannot disagree about what they are.
func (s *server) handleGetVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, version.Get())
}

func (s *server) handleCheckForUpdate(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.core.CheckForUpdate(r.Context()))
}

func (s *server) handleGetAssets(w http.ResponseWriter, r *http.Request) {
	assets, err := s.core.Assets(r.Context(), store.AssetStatus(r.URL.Query().Get("status")))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, assets)
}

// handleRemoveAsset deletes an asset and everything recorded against it.
func (s *server) handleRemoveAsset(w http.ResponseWriter, r *http.Request) {
	if err := s.core.RemoveAsset(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *server) handleGetFindings(w http.ResponseWriter, r *http.Request) {
	findings, err := s.core.Findings(r.Context(), r.URL.Query().Get("assetId"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

func (s *server) handleGetFindingIndex(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.core.FindingIndex(r.Context(), service.FindingFilter{
		Status:       q.Get("status"),
		Severity:     q.Get("severity"),
		Source:       q.Get("source"),
		AssetID:      q.Get("assetId"),
		ChangedSince: q.Get("changedSince"),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *server) handleGetFindingDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := s.core.FindingDetail(r.Context(), r.PathValue("key"))
	if errors.Is(err, service.ErrFindingNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *server) handleGetFindingChanges(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	changes, err := s.core.FindingChanges(r.Context(), q.Get("from"), q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, changes)
}

func (s *server) handleGetScanRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := s.core.ScanRuns(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (s *server) handleGetHistorySummary(w http.ResponseWriter, r *http.Request) {
	points, err := s.core.HistorySummary(r.Context(), r.URL.Query().Get("since"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, points)
}

func (s *server) handleGetSecretFindings(w http.ResponseWriter, r *http.Request) {
	findings, err := s.core.SecretFindings(r.Context(), r.URL.Query().Get("repoUrl"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

func (s *server) handleGetEmailPostures(w http.ResponseWriter, r *http.Request) {
	postures, err := s.core.EmailPostures(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, postures)
}

// handleScanEmailPosture assesses one domain's email authentication posture.
//
// It runs inline and returns the result, rather than detaching: the caller
// asked about one domain and can wait, and a detached run would have to report
// its outcome somewhere the caller is not looking.
func (s *server) handleScanEmailPosture(w http.ResponseWriter, r *http.Request) {
	posture, err := s.core.ScanEmailPosture(r.Context(), r.PathValue("domain"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, posture)
}

func (s *server) handleGetRegressions(w http.ResponseWriter, r *http.Request) {
	regressions, err := s.core.Regressions(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, regressions)
}

func (s *server) handleGetCalibrationReport(w http.ResponseWriter, r *http.Request) {
	experimentID := r.URL.Query().Get("experiment")
	confidence := 0.95
	if raw := r.URL.Query().Get("confidence"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		confidence = parsed
	}
	report, err := s.core.CalibrationReport(r.Context(), experimentID, confidence)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *server) handleGetCalibrationExperiments(w http.ResponseWriter, r *http.Request) {
	experiments, err := s.core.CalibrationExperiments(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, experiments)
}

func (s *server) handleCreateCalibrationExperiment(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Label string `json:"label"`
	}
	if err := decodeJSON(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	experiment, err := s.core.CreateCalibrationExperiment(r.Context(), input.Label)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, experiment)
}

func (s *server) handleGetFeedStatuses(w http.ResponseWriter, r *http.Request) {
	statuses, err := s.core.FeedStatuses(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, statuses)
}

func (s *server) handleRefreshFeeds(w http.ResponseWriter, r *http.Request) {
	var input struct {
		EPSSThreshold float64           `json:"epssThreshold"`
		Endpoints     map[string]string `json:"endpoints"`
		// Feeds limits the refresh to the named feeds; empty means all.
		Feeds []string `json:"feeds"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(r, &input); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	statuses, err := s.core.RefreshNamedFeeds(r.Context(), input.Feeds, input.Endpoints, input.EPSSThreshold)
	if errors.Is(err, core.ErrUnknownFeed) {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err != nil && statuses == nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	status := http.StatusOK
	if err != nil {
		status = http.StatusMultiStatus
	}
	writeJSON(w, status, map[string]any{
		"feeds": statuses,
		"error": errorText(err),
	})
}

func (s *server) handleGetAssetSoftware(w http.ResponseWriter, r *http.Request) {
	assetID := r.URL.Query().Get("assetId")
	items, err := s.core.AssetSoftware(r.Context(), assetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *server) handleGetSoftwareCoverage(w http.ResponseWriter, r *http.Request) {
	assetID := r.URL.Query().Get("assetId")
	cov, err := s.core.SoftwareCoverage(r.Context(), assetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, cov)
}

func (s *server) handleRefreshCandidates(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Force     bool              `json:"force"`
		Endpoints map[string]string `json:"endpoints"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(r, &input); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	if r.URL.Query().Get("force") == "true" {
		input.Force = true
	}
	summary, err := s.core.RefreshCandidates(r.Context(), input.Endpoints, input.Force)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *server) handleIngestFeedSnapshot(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Feed          string  `json:"feed"`
		SourceURL     string  `json:"sourceUrl"`
		Body          string  `json:"body"`
		EPSSThreshold float64 `json:"epssThreshold"`
	}
	if err := decodeJSON(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	snapshot, regressions, err := s.core.ApplyFeedSnapshotBody(r.Context(), input.Feed, input.SourceURL, []byte(input.Body), input.EPSSThreshold)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot":    snapshot,
		"regressions": regressions,
	})
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *server) handleGetAssetContactPanel(w http.ResponseWriter, r *http.Request) {
	var excluded []string
	if raw := r.URL.Query().Get("exclude"); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				excluded = append(excluded, trimmed)
			}
		}
	}
	panel, err := s.core.AssetContactPanel(r.Context(), r.PathValue("id"), excluded)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, panel)
}

func (s *server) handleGetWeaknessContactAggregations(w http.ResponseWriter, r *http.Request) {
	aggs, err := s.core.WeaknessContactAggregations(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, aggs)
}

func (s *server) handleGetJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.core.Jobs(r.Context(), store.JobStatus(r.URL.Query().Get("status")))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, jobs)
}

// ─── Assessment ──────────────────────────────────────────────────────────────

func (s *server) handleGetAssessments(w http.ResponseWriter, r *http.Request) {
	views, err := s.core.Assessments(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *server) handleGetAssessment(w http.ResponseWriter, r *http.Request) {
	view, err := s.core.Assessment(r.Context(), r.PathValue("domain"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// handleAssessDomain runs an assessment synchronously.
//
// It blocks rather than returning 202 with a job identifier because the
// assessment is bounded and short, and because a caller who receives the
// result can act on it. A refusal — an unauthorised scope — is a 200 carrying
// the refused outcome, not an error: the assessment was correctly declined,
// and that is a result the operator needs recorded.
func (s *server) handleAssessDomain(w http.ResponseWriter, r *http.Request) {
	var opts service.AssessOptions
	if r.ContentLength > 0 {
		if err := decodeJSON(r, &opts); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	view, err := s.core.AssessDomainWithOptions(r.Context(), r.PathValue("domain"), opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *server) handleProbeDiscoveredServices(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Profile string `json:"profile"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	profile := vprobe.DiscoveryProfile(request.Profile)
	if profile == "" {
		profile = vprobe.DiscoveryMostCommon
	}
	if err := s.core.ProbeDiscoveredServices(r.Context(), profile); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"profile": string(profile), "status": "completed"})
}

// ─── Scope, settings and scan control ────────────────────────────────────────

func (s *server) handleGetScope(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.core.ScopeRecord(r.Context()))
}

func (s *server) handleSaveScope(w http.ResponseWriter, r *http.Request) {
	var scope core.Scope
	if err := decodeJSON(r, &scope); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.core.SaveScope(r.Context(), scope); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, scope)
}

// handleEraseDiscoveredData clears everything the engine discovered, keeping
// the operator's configuration and authorised scope.//
// A failure is reported as one. The client will tell the operator their estate
// was erased on the strength of this response, so answering 200 for a wipe
// that did not happen would manufacture a false belief about their own data.
func (s *server) handleEraseDiscoveredData(w http.ResponseWriter, r *http.Request) {
	if err := s.core.EraseDiscoveredData(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "erased"})
}

// handleDiscoverRelated searches certificate transparency for domains related
// to the authorised ones and returns them as proposals.
//
// It assesses nothing and sends no packet to any discovered domain, so it is
// safe to run speculatively. The operator decides what is theirs afterwards.
func (s *server) handleDiscoverRelated(w http.ResponseWriter, r *http.Request) {
	var opts service.DiscoveryOptions
	// An empty body is a legitimate request for the defaults, so a decode
	// failure is only an error when something was actually sent.
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&opts); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}

	result, err := s.core.DiscoverRelatedDomains(r.Context(), opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// domainsRequest is the body shared by the bulk decision routes.
type domainsRequest struct {
	Domains []string `json:"domains"`
	Domain  string   `json:"domain"`
}

func (s *server) handleAuthoriseProposed(w http.ResponseWriter, r *http.Request) {
	var req domainsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.core.AuthoriseProposedDomains(r.Context(), req.Domains); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "authorised"})
}

func (s *server) handleDismissProposed(w http.ResponseWriter, r *http.Request) {
	var req domainsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.core.DismissProposedDomains(r.Context(), req.Domains); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "dismissed"})
}

func (s *server) handleRestoreDismissed(w http.ResponseWriter, r *http.Request) {
	var req domainsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.core.RestoreDismissedDomain(r.Context(), req.Domain); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restored"})
}

func (s *server) handleGetDismissed(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.core.DismissedDomains(r.Context()))
}

func (s *server) handleGetSetting(w http.ResponseWriter, r *http.Request) {
	value, err := s.core.Setting(r.Context(), r.PathValue("key"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key": r.PathValue("key"), "value": value})
}

func (s *server) handleSaveSetting(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value string `json:"value"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.core.SaveSetting(r.Context(), r.PathValue("key"), req.Value); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

// handleTriggerScan runs a scan, either inline or detached, according to what
// the runtime guarantees.
//
// On a long-lived container the scan is detached and the caller gets 202: the
// work outlives the connection, so tying it to the request context would abort
// discovery the moment a proxy timed the caller out.
//
// On an autoscaled platform the scan is run inline and the caller gets 200
// with the outcome. Detaching there would be a lie: the instance is throttled
// once the response is written, so the goroutine would stall and the operator
// would hold a 202 for a scan that never happened.
func (s *server) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	var req core.ScanRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Domain == "" && req.RepoURL == "" {
		writeError(w, http.StatusBadRequest, errors.New("one of 'domain' or 'repoUrl' is required"))
		return
	}

	profileID := core.ProfileFrom(r.Context())

	if s.scanMode == scanInline {
		// The request context governs, so a client that gives up stops the
		// work rather than leaving it running against somebody's DNS.
		err := s.core.RunScan(r.Context(), req)
		s.publishForProfile(profileID, event.EventScanProgress, core.NewScanOutcomeForProfile(profileID, req, err))

		if err != nil {
			if errors.Is(err, context.Canceled) {
				writeJSON(w, http.StatusOK, map[string]any{
					"status": core.ScanStatusCancelled,
					"error":  "scan stopped by operator",
				})
				return
			}
			// A partial scan is reported as such. The results that did
			// complete are already persisted, so this is not a failure to be
			// retried blindly — it is an outcome to be read.
			writeJSON(w, http.StatusOK, map[string]any{
				"status": core.ScanStatusPartial,
				"error":  err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": core.ScanStatusCompleted})
		return
	}

	s.inflight.Add(1)
	go func() {
		defer s.inflight.Done()
		bgCtx := core.WithProfile(context.Background(), profileID)
		err := s.core.RunScan(bgCtx, req)
		if err != nil {
			log.Printf("trawl: %v", err)
		}
		// The outcome travels with the event because this path has already
		// answered 202: the response cannot carry it, so the event is the
		// only place the caller can learn how the scan ended.
		s.publishForProfile(profileID, event.EventScanProgress, core.NewScanOutcomeForProfile(profileID, req, err))
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

// ─── Job queue ───────────────────────────────────────────────────────────────

func (s *server) handleEnqueueJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type    string   `json:"type"`
		Targets []string `json:"targets"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	job, err := s.store.EnqueueJob(r.Context(), req.Type, req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	s.publishForProfile(job.ProfileID, event.EventJobEnqueued, job)
	writeJSON(w, http.StatusCreated, job)
}

func (s *server) handlePopJob(w http.ResponseWriter, r *http.Request) {
	jobType := r.URL.Query().Get("type")
	if jobType == "" {
		writeError(w, http.StatusBadRequest, errors.New("query parameter 'type' is required"))
		return
	}

	ctx := r.Context()
	rawProfile := strings.TrimSpace(r.Header.Get("X-Trawl-Profile"))
	if rawProfile == "" {
		rawProfile = strings.TrimSpace(r.URL.Query().Get("profile"))
	}
	if rawProfile == "" {
		// A shared worker pool without a pinned profile claims the oldest
		// pending job across any profile and receives job.ProfileID on the
		// claimed payload so it can tag its subsequent ingest calls.
		ctx = core.WithAllProfiles(ctx)
	} else {
		exists, err := s.core.ProfileExists(ctx, rawProfile)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !exists {
			writeError(w, http.StatusNotFound, fmt.Errorf("%w: %q", core.ErrProfileNotFound, rawProfile))
			return
		}
		ctx = core.WithProfile(ctx, rawProfile)
	}

	job, err := s.store.PopJob(ctx, jobType)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if job == nil {
		// An empty queue is the normal steady state, not a failure. Return an
		// empty object with 200 so a polling worker using `curl -f` does not
		// treat a quiet queue as an error.
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}

	s.publishForProfile(job.ProfileID, event.EventJobStarted, job)
	writeJSON(w, http.StatusOK, job)
}

func (s *server) handleCompleteJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JobID  string `json:"jobId"`
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	status := store.JobStatus(req.Status)
	if status == "" {
		status = store.JobStatusCompleted
	}

	if err := s.store.CompleteJob(r.Context(), req.JobID, status, req.Error); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	s.publish(event.EventJobCompleted, map[string]string{"jobId": req.JobID, "status": string(status)})
	writeJSON(w, http.StatusOK, map[string]string{"status": string(status)})
}

// ─── Ingest ──────────────────────────────────────────────────────────────────

// ingestEnvelope is the common shape posted by every worker.
type ingestEnvelope struct {
	JobRunID string `json:"jobRunId"`
}

func (s *server) handleIngestDiscovery(w http.ResponseWriter, r *http.Request) {
	s.ingestRaw(w, r, "discovery")
}

func (s *server) handleIngestScan(w http.ResponseWriter, r *http.Request) {
	s.ingestRaw(w, r, "scan")
}

func (s *server) handleIngestSecrets(w http.ResponseWriter, r *http.Request) {
	s.ingestRaw(w, r, "secrets")
}

// ingestRaw records a worker payload verbatim against its job run, correlates
// it into typed assets and findings, and announces it on the bus.
//
// The verbatim write happens first and unconditionally. Correlation is
// interpretation, and interpretation can be wrong or can lag a tool's output
// format; the raw payload is the evidence it is derived from, and keeping it
// means a parser fixed later can be re-run against what actually arrived
// rather than against nothing.
//
// A correlation failure is therefore not an ingest failure. Returning an error
// to the worker would make it retry a payload that is already stored, and the
// worker cannot fix a parsing bug by trying again.
func (s *server) ingestRaw(w http.ResponseWriter, r *http.Request, kind string) {
	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err)
		return
	}

	var env ingestEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	key := "ingest:" + kind + ":" + env.JobRunID + ":" + time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.store.SaveSetting(r.Context(), key, string(body)); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	response := map[string]any{"status": "accepted", "jobRunId": env.JobRunID}

	summary, err := s.core.CorrelateIngest(r.Context(), core.IngestKind(kind), body)
	if err != nil {
		// Recorded, not correlated. Saying so is the point: a response of
		// "accepted" alone would let an operator believe the results are in
		// the inventory when they are only on disk.
		log.Printf("ingest %s (%s): stored but not correlated: %v", kind, env.JobRunID, err)
		response["correlated"] = false
		response["reason"] = err.Error()
	} else {
		response["correlated"] = true
		response["summary"] = summary
		if len(summary.Refused) > 0 {
			// A worker returning out-of-scope results is worth a line in the
			// log whether or not anyone is reading the response.
			log.Printf("ingest %s (%s): refused %d out-of-scope target(s): %v",
				kind, env.JobRunID, len(summary.Refused), summary.Refused)
		}
	}

	s.publish(event.EventIngestReceived, map[string]string{
		"kind":     kind,
		"jobRunId": env.JobRunID,
		"key":      key,
	})
	response["key"] = key
	writeJSON(w, http.StatusAccepted, response)
}

func (s *server) handleIngestEmailPosture(w http.ResponseWriter, r *http.Request) {
	var posture store.EmailPosture
	if err := decodeJSON(r, &posture); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if posture.Domain == "" {
		writeError(w, http.StatusBadRequest, errors.New("field 'domain' is required"))
		return
	}

	posture.LastChecked = time.Now().UTC()
	if err := s.store.SaveEmailPosture(r.Context(), &posture); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	s.publish(event.EventIngestReceived, map[string]string{"kind": "email-posture", "domain": posture.Domain})
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func (s *server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	cancelled := s.core.CancelScan(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    core.ScanStatusCancelled,
		"cancelled": cancelled,
	})
}

// ─── WebSocket ───────────────────────────────────────────────────────────────

// handleWebSocket redirects to the Server-Sent Events stream.
//
// The live channel is /api/v1/events. This route is retained so that an older
// dashboard build fails with a message naming its replacement rather than with
// a bare connection error that looks like the server being down.
func (s *server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "websocket has been replaced by Server-Sent Events at /api/v1/events", http.StatusGone)
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func (s *server) publish(eventType event.EventType, payload any) {
	s.publishForProfile("", eventType, payload)
}

func (s *server) publishForProfile(profileID string, eventType event.EventType, payload any) {
	if s.bus == nil {
		return
	}
	s.bus.Publish(context.Background(), event.Event{Type: eventType, ProfileID: profileID, Payload: payload})
}

func decodeJSON(r *http.Request, dest any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(dest)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("failed to write response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
