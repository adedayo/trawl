package core

import (
	"context"
	"fmt"

	cmcrypto "github.com/adedayo/checkmate/pkg/plugin/crypto-inventory"
	"github.com/adedayo/trawl/pkg/cryptoaudit"
	"github.com/adedayo/trawl/pkg/store"
)

// CryptoAuditReport computes Trawl's deterministic, four-state-coverage PQC
// readiness report across transport, DNS, and codebase observations under the
// requested (or profile-configured) policy pack.
func (c *Core) CryptoAuditReport(ctx context.Context, policyID string) (*cryptoaudit.ReadinessReport, error) {
	return cryptoaudit.BuildReadinessReport(ctx, c.store, policyID)
}

// CryptoObservations returns persisted PQC cryptographic observations for the
// active profile (or one asset when assetID is non-empty).
func (c *Core) CryptoObservations(ctx context.Context, assetID string) ([]store.CryptoObservation, error) {
	return c.store.GetCryptoObservations(ctx, assetID)
}

// AgentCapabilities describes Trawl's machine-readable capabilities for AI
// coding agents and automation harnesses across both HTTP and Wails transports.
type AgentCapabilities struct {
	SchemaVersion string                   `json:"schemaVersion"`
	Tool          string                   `json:"tool"`
	PolicyPacks   []cryptoaudit.PolicyPack `json:"cryptoPolicyPacks"`
	CBOMFormat    string                   `json:"cbomFormat"`
	Endpoints     map[string]string        `json:"endpoints"`
	Guardrails    []string                 `json:"guardrails"`
}

// Capabilities returns Trawl's self-describing capability manifest.
func (c *Core) Capabilities() AgentCapabilities {
	return AgentCapabilities{
		SchemaVersion: "1.0",
		Tool:          "trawl",
		PolicyPacks:   cryptoaudit.ListPolicyPacks(),
		CBOMFormat:    "CycloneDX 1.6 JSON",
		Endpoints: map[string]string{
			"capabilities":       "GET /api/v1/capabilities",
			"cryptoReport":       "GET /api/v1/crypto/report?policy=<id>",
			"cryptoObservations": "GET /api/v1/crypto/observations",
			"cryptoPolicies":     "GET /api/v1/crypto/policies",
			"setCryptoPolicy":    "PUT /api/v1/crypto/policy",
			"importCryptoCBOM":   "POST /api/v1/crypto/cbom/import",
			"scanPublicRepo":     "POST /api/v1/crypto/repos/scan",
		},
		Guardrails: []string{
			"Non-destructive external probing only; scope enforcement is fail-closed.",
			"Public repository scans refuse credential-bearing URLs; import private codebase inventories as CycloneDX 1.6 CBOM JSON.",
			"Four-state coverage (ok, not_found, not_checked, check_failed) travels with every readiness summary.",
			"Deterministic policy-pack evaluation only; no opaque composite risk scores.",
		},
	}
}

// CryptoPolicyPacks returns the shipped versioned, content-addressed PQC
// policy packs.
func (c *Core) CryptoPolicyPacks() []cryptoaudit.PolicyPack {
	return cryptoaudit.ListPolicyPacks()
}

// SetCryptoPolicyPack validates and persists the active PQC policy pack for
// the current profile without raising false estate regressions.
func (c *Core) SetCryptoPolicyPack(ctx context.Context, policyID string) (cryptoaudit.PolicyPack, error) {
	pack, err := cryptoaudit.GetPolicyPack(policyID)
	if err != nil {
		return cryptoaudit.PolicyPack{}, err
	}
	if err := c.store.SaveSetting(ctx, cryptoaudit.PolicyPackSettingKey, pack.ID); err != nil {
		return cryptoaudit.PolicyPack{}, err
	}
	return pack, nil
}

// ImportCryptoCBOM ingests a CycloneDX 1.6 CBOM JSON payload (for example from
// CheckMate running on a private repository in CI) into the active profile.
func (c *Core) ImportCryptoCBOM(ctx context.Context, sourceName, repoURL string, cbomJSON []byte) (*store.CBOMImport, error) {
	imp, _, err := cryptoaudit.ImportCBOM(ctx, c.store, sourceName, repoURL, cbomJSON)
	if err != nil {
		return nil, err
	}
	return imp, nil
}

// ScanPublicRepoCrypto scans an unauthenticated public repository using
// CheckMate's embedded CryptoScanner and stores its codebase crypto inventory.
// Credential-bearing URLs are refused to preserve Trawl's external guardrail.
func (c *Core) ScanPublicRepoCrypto(ctx context.Context, repoURL, policyID string) (*cmcrypto.ScanResult, error) {
	if repoURL == "" {
		return nil, fmt.Errorf("repository URL is required")
	}
	if policyID == "" {
		if saved, err := c.store.GetSetting(ctx, cryptoaudit.PolicyPackSettingKey); err == nil {
			policyID = saved
		}
	}
	return cryptoaudit.ScanPublicRepoCrypto(ctx, c.store, repoURL, policyID)
}
