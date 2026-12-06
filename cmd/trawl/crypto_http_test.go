package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/adedayo/trawl/config/signals"
	"github.com/adedayo/trawl/pkg/core"
	"github.com/adedayo/trawl/pkg/cryptoaudit"
	"github.com/adedayo/trawl/pkg/event"
	"github.com/adedayo/trawl/pkg/store/sqlite"
)

func TestCryptoHTTPHandlersEndToEnd(t *testing.T) {
	st, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "trawl-http.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	bus := event.NewMemoryBus()
	appCore, err := core.New(st, bus, signals.RegistryJSON())
	if err != nil {
		t.Fatalf("new core: %v", err)
	}
	srv := &server{core: appCore, store: st, bus: bus, events: newBroadcaster(bus)}
	mux := http.NewServeMux()
	srv.routes(mux)

	// 1. GET /api/v1/crypto/policies
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/policies", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policies status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// 2. POST /api/v1/crypto/cbom/import
	cbom := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"version": 1,
		"metadata": {"timestamp": "2026-12-05T00:00:00Z", "tools": [{"name": "checkmate"}]},
		"components": [{
			"type": "cryptographic-asset",
			"name": "RSA-2048",
			"cryptoProperties": {"assetType": "algorithm"},
			"evidence": {"occurrences": [{"location": "cmd/sign.go", "line": 42}]},
			"properties": [
				{"name": "pqc:quantum_status", "value": "quantum_vulnerable_sig"},
				{"name": "pqc:threat_category", "value": "signature_migration"},
				{"name": "pqc:source_layer", "value": "codebase"}
			]
		}]
	}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/crypto/cbom/import?sourceName=private-ci", bytes.NewBufferString(cbom)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import cbom status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// 3. PUT /api/v1/crypto/policy
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/crypto/policy", bytes.NewBufferString(`{"policyId":"cnsa-2.0"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT policy status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// 4. GET /api/v1/crypto/report
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/report", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET report status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var rep cryptoaudit.ReadinessReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if rep.PolicyPack.ID != "cnsa-2.0" {
		t.Fatalf("policyPack.ID = %q, want cnsa-2.0", rep.PolicyPack.ID)
	}
	if len(rep.Evaluations) != 1 || rep.Evaluations[0].Observation.Algorithm != "RSA-2048" {
		t.Fatalf("unexpected evaluations: %+v", rep.Evaluations)
	}
}
