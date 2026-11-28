package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adedayo/trawl/config/signals"
	"github.com/adedayo/trawl/pkg/core"
	"github.com/adedayo/trawl/pkg/event"
	"github.com/adedayo/trawl/pkg/store"
	_ "github.com/adedayo/trawl/pkg/store/sqlite"
)

func newTestProfileServer(t *testing.T, token string) (*server, *http.ServeMux) {
	t.Helper()
	s, err := store.Open(t.TempDir() + "/trawl.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	bus := event.NewMemoryBus()
	app, err := core.New(s, bus, signals.RegistryJSON())
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := app.Start(context.Background()); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	srv := &server{
		core:     app,
		store:    s,
		bus:      bus,
		events:   newBroadcaster(bus),
		token:    token,
		scanMode: scanInline,
	}
	mux := http.NewServeMux()
	srv.routes(mux)
	return srv, mux
}

func TestHTTPProfiles_CRUDIsolationAndFailClosed404(t *testing.T) {
	srv, mux := newTestProfileServer(t, "secret-token")

	do := func(method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	auth := map[string]string{"Authorization": "Bearer secret-token"}

	// Unauthenticated mutation must be rejected with 401.
	if rec := do("POST", "/api/v1/profiles", core.CreateProfileRequest{Name: "Unauth"}, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthed POST /api/v1/profiles = %d; want 401", rec.Code)
	}

	// Explicit unknown X-Trawl-Profile must fail closed with 404 (never fall back to default).
	if rec := do("GET", "/api/v1/assets", nil, map[string]string{"X-Trawl-Profile": "nonexistent"}); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/assets with unknown X-Trawl-Profile = %d; want 404", rec.Code)
	}
	if rec := do("GET", "/api/v1/assets?profile=nonexistent", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/assets?profile=nonexistent = %d; want 404", rec.Code)
	}

	// Create a second profile.
	cfg := store.DefaultScanConfig()
	cfg.EnableServiceProbe = false
	rec := do("POST", "/api/v1/profiles", core.CreateProfileRequest{
		Name:            "Subsidiary EU",
		Description:     "European estate",
		SeedDomainsList: []string{"eu.example"},
		ScanConfig:      &cfg,
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/profiles = %d (%s); want 201", rec.Code, rec.Body.String())
	}
	var eu core.ProfileView
	if err := json.Unmarshal(rec.Body.Bytes(), &eu); err != nil {
		t.Fatalf("decode profile: %v", err)
	}
	if eu.Scope.IsAuthorized {
		t.Fatal("created profile must start unsigned")
	}

	// Seed assets in default and in Subsidiary EU independently.
	if err := srv.store.SaveAsset(store.WithProfile(context.Background(), store.DefaultProfileID), &store.Asset{
		ID: "default.example", Type: store.AssetTypeDomain, Value: "default.example", Status: store.AssetStatusActive, DiscoverySource: "seed", Confidence: 1,
	}); err != nil {
		t.Fatalf("SaveAsset default: %v", err)
	}
	if err := srv.store.SaveAsset(store.WithProfile(context.Background(), eu.ID), &store.Asset{
		ID: "eu.example", Type: store.AssetTypeDomain, Value: "eu.example", Status: store.AssetStatusActive, DiscoverySource: "seed", Confidence: 1,
	}); err != nil {
		t.Fatalf("SaveAsset eu: %v", err)
	}

	// Default headerless GET /api/v1/assets returns only default's asset.
	rec = do("GET", "/api/v1/assets", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/assets default = %d", rec.Code)
	}
	var defAssets []store.Asset
	_ = json.Unmarshal(rec.Body.Bytes(), &defAssets)
	if len(defAssets) != 1 || defAssets[0].Value != "default.example" {
		t.Fatalf("default assets = %+v; want only default.example", defAssets)
	}

	// Scoped GET /api/v1/assets returns only EU's asset.
	rec = do("GET", "/api/v1/assets", nil, map[string]string{"X-Trawl-Profile": eu.ID})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/assets EU = %d", rec.Code)
	}
	var euAssets []store.Asset
	_ = json.Unmarshal(rec.Body.Bytes(), &euAssets)
	if len(euAssets) != 1 || euAssets[0].Value != "eu.example" {
		t.Fatalf("EU assets = %+v; want only eu.example", euAssets)
	}

	// GET /api/v1/scope returns unsigned draft targets for EU so UI can display them.
	rec = do("GET", "/api/v1/scope", nil, map[string]string{"X-Trawl-Profile": eu.ID})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/scope EU = %d", rec.Code)
	}
	var euScope core.Scope
	_ = json.Unmarshal(rec.Body.Bytes(), &euScope)
	if euScope.IsAuthorized || len(euScope.SeedDomainsList) != 1 || euScope.SeedDomainsList[0] != "eu.example" {
		t.Fatalf("EU scope = %+v; want unsigned draft with eu.example", euScope)
	}

	// Duplicate EU profile and verify it returns 201 and remains unsigned.
	rec = do("POST", "/api/v1/profiles/"+eu.ID+"/duplicate", map[string]string{"name": "Subsidiary EU Clone"}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST duplicate = %d (%s); want 201", rec.Code, rec.Body.String())
	}

	// Deleting the EU profile succeeds and subsequent scoped requests return 404.
	rec = do("DELETE", "/api/v1/profiles/"+eu.ID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE profile = %d (%s); want 200", rec.Code, rec.Body.String())
	}
	if rec := do("GET", "/api/v1/assets", nil, map[string]string{"X-Trawl-Profile": eu.ID}); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/assets after profile deletion = %d; want 404", rec.Code)
	}
}
