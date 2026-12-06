package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"
)

// CryptoSourceLayer identifies which tool/vantage produced a cryptographic
// observation.
type CryptoSourceLayer string

const (
	CryptoSourceTransport        CryptoSourceLayer = "transport"
	CryptoSourceDNS              CryptoSourceLayer = "dns"
	CryptoSourceCodebasePublic   CryptoSourceLayer = "codebase_public"
	CryptoSourceCodebaseImported CryptoSourceLayer = "codebase_imported"
)

// CryptoObservation records one observed cryptographic primitive, protocol,
// certificate, or dependency across transport, DNS, or codebase layers.
type CryptoObservation struct {
	ID             string            `json:"id"`
	ProfileID      string            `json:"profileId,omitempty"`
	AssetID        string            `json:"assetId,omitempty"`
	Target         string            `json:"target"`
	SourceLayer    CryptoSourceLayer `json:"sourceLayer"`
	Protocol       string            `json:"protocol"`
	Role           string            `json:"role"`
	Algorithm      string            `json:"algorithm"`
	KeyBits        int               `json:"keyBits,omitempty"`
	Curve          string            `json:"curve,omitempty"`
	FilePath       string            `json:"filePath,omitempty"`
	Line           int               `json:"line,omitempty"`
	QuantumStatus  string            `json:"quantumStatus"`
	ThreatCategory string            `json:"threatCategory"`
	PolicyProfile  string            `json:"policyProfile"`
	AgilitySignal  string            `json:"agilitySignal,omitempty"`
	Coverage       CoverageState     `json:"coverage"`
	Evidence       string            `json:"evidence,omitempty"`
	Status         FindingStatus     `json:"status"`
	FirstSeen      time.Time         `json:"firstSeen"`
	LastSeen       time.Time         `json:"lastSeen"`
}

// CBOMImport records provenance for a CycloneDX 1.6 CBOM bundle imported into
// a profile (for example from CheckMate scanning a private repository in CI).
type CBOMImport struct {
	ID             string    `json:"id"`
	ProfileID      string    `json:"profileId,omitempty"`
	SourceName     string    `json:"sourceName"`
	RepoURL        string    `json:"repoUrl,omitempty"`
	ToolName       string    `json:"toolName"`
	SpecVersion    string    `json:"specVersion"`
	PolicyProfile  string    `json:"policyProfile"`
	ComponentCount int       `json:"componentCount"`
	Digest         string    `json:"digest"`
	ImportedAt     time.Time `json:"importedAt"`
}

// CryptoObservationID produces a deterministic observation identifier so
// repeated scans update LastSeen in place without duplicating inventory rows.
func CryptoObservationID(profileID string, layer CryptoSourceLayer, target, protocol, role, algorithm, filePath string, line int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%d",
		profileID, layer, target, protocol, role, algorithm, filePath, line)))
	return fmt.Sprintf("cobs_%x", sum[:12])
}

// CryptoStore persists cryptographic observations and imported CBOM bundles.
type CryptoStore interface {
	SaveCryptoObservation(ctx context.Context, obs *CryptoObservation) error
	GetCryptoObservations(ctx context.Context, assetID string) ([]CryptoObservation, error)
	SaveCBOMImport(ctx context.Context, imp *CBOMImport) error
	GetCBOMImports(ctx context.Context) ([]CBOMImport, error)
}
