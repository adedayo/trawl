package cryptoaudit_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	cmsdk "github.com/adedayo/checkmate/pkg/sdk"
	"github.com/adedayo/trawl/pkg/cryptoaudit"
	"github.com/adedayo/trawl/pkg/store"
	"github.com/adedayo/trawl/pkg/store/sqlite"
	vobs "github.com/adedayo/vantage/pkg/observation"
)

func newTestStore(t *testing.T) store.Store {
	t.Helper()
	st, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "trawl.db"))
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestEndToEndVantageCheckMateCorrelationAndRegression(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	asset := &store.Asset{
		ID:              "asset-api",
		Type:            store.AssetTypeSubdomain,
		Value:           "api.example.test",
		Status:          store.AssetStatusActive,
		DiscoverySource: "vantage",
		FirstSeen:       now,
		LastSeen:        now,
	}
	if err := st.SaveAsset(ctx, asset); err != nil {
		t.Fatalf("save asset: %v", err)
	}

	// Record software inventory (Change 026): nginx 1.24 + openssl 3.0.12
	if err := st.SaveAssetSoftware(ctx, &store.AssetSoftware{
		AssetID:      asset.ID,
		ObservedName: "openssl",
		Vendor:       "openssl",
		Product:      "openssl",
		Version:      "3.0.12",
		Source:       "http_banner",
		RawString:    "nginx/1.24.0 OpenSSL/3.0.12",
	}); err != nil {
		t.Fatalf("save software: %v", err)
	}

	// Step 1: First scan observes hybrid PQC (X25519MLKEM768) -> establishes baseline.
	pqcTrue := true
	evPQC, _ := json.Marshal(vobs.ServiceEvidence{
		TLSVersion:         "TLS 1.3",
		CipherSuite:        "TLS_AES_128_GCM_SHA256",
		TLSNegotiatedGroup: "X25519MLKEM768",
		TLSPQCSupported:    &pqcTrue,
	})
	_, regs1, err := cryptoaudit.IngestTransportObservations(ctx, st, []store.ServiceObservation{{
		AssetID: asset.ID, Host: "api.example.test", Port: 443,
		Protocol: "https", Layer: "tls", State: "responding",
		Coverage: store.CoverageOK, Evidence: string(evPQC), ObservedAt: now,
	}}, "nist-ir-8547")
	if err != nil {
		t.Fatalf("ingest pqc baseline: %v", err)
	}
	if len(regs1) != 0 {
		t.Fatalf("initial PQC baseline must not raise regressions, got %d", len(regs1))
	}

	// Step 2: Second scan observes downgrade to classical X25519 -> must raise Regression!
	pqcFalse := false
	evClassical, _ := json.Marshal(vobs.ServiceEvidence{
		TLSVersion:             "TLS 1.3",
		CipherSuite:            "TLS_AES_128_GCM_SHA256",
		TLSNegotiatedGroup:     "X25519",
		TLSPQCSupported:        &pqcFalse,
		LeafPublicKeyAlgorithm: "RSA",
		LeafPublicKeyBits:      2048,
	})
	_, regs2, err := cryptoaudit.IngestTransportObservations(ctx, st, []store.ServiceObservation{{
		AssetID: asset.ID, Host: "api.example.test", Port: 443,
		Protocol: "https", Layer: "tls", State: "responding",
		Coverage: store.CoverageOK, Evidence: string(evClassical), ObservedAt: now.Add(time.Hour),
	}}, "nist-ir-8547")
	if err != nil {
		t.Fatalf("ingest classical downgrade: %v", err)
	}
	if len(regs2) != 1 || regs2[0].AttributeType != "tls_pqc_kex:443" {
		t.Fatalf("expected tls_pqc_kex:443 regression on downgrade, got %+v", regs2)
	}

	// Step 3: Run CheckMate CryptoScanner on a simulated private repo, export CycloneDX 1.6 CBOM, import into Trawl!
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "nginx.conf"),
		[]byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"), 0644); err != nil {
		t.Fatalf("write nginx.conf: %v", err)
	}
	cmScanner := cmsdk.NewCryptoScanner(cmsdk.CryptoOptions{PolicyProfile: "nist-ir-8547", ToolVersion: "test"})
	cmRes, err := cmScanner.ScanPath(ctx, repoDir)
	if err != nil {
		t.Fatalf("checkmate crypto scan: %v", err)
	}
	cbomBytes, err := cmScanner.MarshalCBOM(cmRes)
	if err != nil {
		t.Fatalf("marshal cbom: %v", err)
	}

	imp, importedObs, err := cryptoaudit.ImportCBOM(ctx, st, "private-edge-config", "https://github.com/org/edge-private", cbomBytes)
	if err != nil {
		t.Fatalf("import cbom: %v", err)
	}
	if imp.ComponentCount == 0 || len(importedObs) == 0 {
		t.Fatalf("expected imported CBOM observations, got imp=%+v", imp)
	}

	// Step 4: Build ReadinessReport under NIST IR 8547 and verify cross-layer correlation & coverage!
	repNIST, err := cryptoaudit.BuildReadinessReport(ctx, st, "nist-ir-8547")
	if err != nil {
		t.Fatalf("build nist readiness report: %v", err)
	}
	if repNIST.PolicyPack.Digest == "" {
		t.Fatal("expected content-addressed policy pack digest")
	}
	if len(repNIST.Correlations) == 0 {
		t.Fatal("expected correlated remediation linking wire, software, and codebase")
	}
	corr := repNIST.Correlations[0]
	if corr.SoftwareEvidence == "" {
		t.Fatalf("expected OpenSSL software evidence in correlation, got %+v", corr)
	}
	if corr.CodebaseEvidence == "" {
		t.Fatalf("expected nginx.conf codebase evidence in correlation, got %+v", corr)
	}

	// Verify four-state coverage: transport=ok, codebase=ok, dns=not_checked!
	covByLayer := map[string]store.CoverageState{}
	for _, c := range repNIST.Coverage {
		covByLayer[c.Layer] = c.State
	}
	if covByLayer["transport"] != store.CoverageOK || covByLayer["codebase"] != store.CoverageOK || covByLayer["dns"] != store.CoverageNotChecked {
		t.Fatalf("unexpected four-state coverage: %+v", covByLayer)
	}

	// Step 5: Pure re-evaluation under CNSA 2.0 flags AES-128 without rescanning!
	repCNSA, err := cryptoaudit.BuildReadinessReport(ctx, st, "cnsa-2.0")
	if err != nil {
		t.Fatalf("build cnsa readiness report: %v", err)
	}
	if repCNSA.CountsByStatus["symmetric_quantum_weak"] == 0 {
		t.Fatalf("expected AES-128 to be flagged symmetric_quantum_weak under CNSA 2.0, got %+v", repCNSA.CountsByStatus)
	}
}

func TestScanPublicRepoCryptoRefusesCredentials(t *testing.T) {
	st := newTestStore(t)
	for _, bad := range []string{
		"https://user:secret@github.com/org/private.git",
		"git@github.com:org/private.git",
		"ssh://git@github.com/org/private.git",
	} {
		if _, err := cryptoaudit.ScanPublicRepoCrypto(context.Background(), st, bad, "nist-ir-8547"); err != cryptoaudit.ErrAuthenticatedRepo {
			t.Fatalf("expected ErrAuthenticatedRepo for %q, got %v", bad, err)
		}
	}
}
