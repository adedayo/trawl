package cryptoaudit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	cmcrypto "github.com/adedayo/checkmate/pkg/plugin/crypto-inventory"
	cmsdk "github.com/adedayo/checkmate/pkg/sdk"
	"github.com/adedayo/trawl/pkg/store"
	"github.com/google/uuid"
)

// authenticatedRepoURL matches repository URLs carrying or implying
// credentials, preserving Trawl's external/unauthenticated scope guardrail.
var authenticatedRepoURL = regexp.MustCompile(`(ssh://|git@|//[^/@]*@|\.git.*@|token=|access_token=)`)

// ErrAuthenticatedRepo is returned when a public repo scan receives a URL that
// implies authentication. Private repositories must be imported via CycloneDX
// CBOM instead.
var ErrAuthenticatedRepo = fmt.Errorf("repo URL appears to require authentication; import a CycloneDX CBOM from CheckMate CI instead")

// ScanPublicRepoCrypto clones an unauthenticated public repository (or scans a
// local directory when target is a local path) using CheckMate's embedded
// CryptoScanner and persists codebase crypto observations.
func ScanPublicRepoCrypto(ctx context.Context, st store.Store, repoURL, policyID string) (*cmcrypto.ScanResult, error) {
	if authenticatedRepoURL.MatchString(repoURL) {
		return nil, ErrAuthenticatedRepo
	}
	pack, err := GetPolicyPack(policyID)
	if err != nil {
		return nil, err
	}

	assetID := uuid.New().String()
	now := time.Now().UTC()
	repoAsset := store.Asset{
		ID:              assetID,
		Type:            store.AssetTypeRepository,
		Value:           repoURL,
		Status:          store.AssetStatusActive,
		DiscoverySource: "checkmate-crypto",
		FirstSeen:       now,
		LastSeen:        now,
	}
	_ = st.SaveAsset(ctx, &repoAsset)

	scanPath := repoURL
	if strings.HasPrefix(strings.ToLower(repoURL), "http://") || strings.HasPrefix(strings.ToLower(repoURL), "https://") {
		tmpDir, err := os.MkdirTemp("", "trawl-crypto-repo-*")
		if err != nil {
			return nil, fmt.Errorf("create temp clone dir: %w", err)
		}
		defer os.RemoveAll(tmpDir)
		cmd := exec.CommandContext(ctx, "git", "clone", "--depth", "1", repoURL, tmpDir)
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("clone repository %s: %w", repoURL, err)
		}
		scanPath = tmpDir
	}

	scanner := cmsdk.NewCryptoScanner(cmsdk.CryptoOptions{
		PolicyProfile:    pack.ID,
		ExcludeTestFiles: true,
	})
	res, err := scanner.ScanPath(ctx, scanPath)
	if err != nil {
		return nil, err
	}

	for _, a := range res.Assets {
		co := &store.CryptoObservation{
			AssetID:        assetID,
			Target:         repoURL,
			SourceLayer:    store.CryptoSourceCodebasePublic,
			Protocol:       a.Language,
			Role:           a.Role,
			Algorithm:      a.Name,
			KeyBits:        a.KeyBits,
			Curve:          a.Curve,
			FilePath:       a.FilePath,
			Line:           a.Line,
			QuantumStatus:  string(a.QuantumStatus),
			ThreatCategory: string(a.ThreatCategory),
			PolicyProfile:  pack.ID,
			AgilitySignal:  a.AgilitySignal,
			Coverage:       store.CoverageOK,
			Evidence:       a.Detail,
			Status:         store.FindingOpen,
			LastSeen:       now,
		}
		if err := st.SaveCryptoObservation(ctx, co); err != nil {
			return res, err
		}
	}
	return res, nil
}

// ImportCBOM parses a CycloneDX 1.6 CBOM JSON document (produced by CheckMate
// on private repositories or Vantage on internal networks), records a content-
// addressed CBOMImport receipt, and persists all cryptographic-asset components
// into Trawl's active profile.
func ImportCBOM(ctx context.Context, st store.Store, sourceName, repoURL string, data []byte) (*store.CBOMImport, []store.CryptoObservation, error) {
	if len(data) == 0 {
		return nil, nil, fmt.Errorf("CBOM payload is empty")
	}
	var doc cmcrypto.CBOMDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("invalid CycloneDX CBOM JSON: %w", err)
	}
	if !strings.EqualFold(doc.BOMFormat, "CycloneDX") {
		return nil, nil, fmt.Errorf("unsupported bomFormat %q (expected CycloneDX)", doc.BOMFormat)
	}
	if strings.TrimSpace(doc.SpecVersion) == "" {
		return nil, nil, fmt.Errorf("CycloneDX CBOM is missing specVersion")
	}

	sum := sha256.Sum256(data)
	digest := fmt.Sprintf("sha256:%x", sum)

	toolName := "unknown"
	if len(doc.Metadata.Tools) > 0 && doc.Metadata.Tools[0].Name != "" {
		toolName = doc.Metadata.Tools[0].Name
	}
	target := strings.TrimSpace(repoURL)
	if target == "" && doc.Metadata.Component != nil {
		target = strings.TrimSpace(doc.Metadata.Component.Name)
	}
	if target == "" {
		target = strings.TrimSpace(sourceName)
	}
	if target == "" {
		target = "imported-cbom"
	}
	if strings.TrimSpace(sourceName) == "" {
		sourceName = target
	}

	now := time.Now().UTC()
	policyProfile := "nist-ir-8547"
	var saved []store.CryptoObservation

	for _, comp := range doc.Components {
		if comp.Type != "" && comp.Type != "cryptographic-asset" {
			continue
		}
		props := map[string]string{}
		for _, p := range comp.Properties {
			props[p.Name] = p.Value
		}
		if pp := props["pqc:policy_profile"]; pp != "" {
			policyProfile = pp
		}

		layer := store.CryptoSourceCodebaseImported
		if props["pqc:source_layer"] == "transport" {
			layer = store.CryptoSourceTransport
		} else if props["pqc:source_layer"] == "dns" {
			layer = store.CryptoSourceDNS
		}

		filePath := ""
		line := 0
		if comp.Evidence != nil && len(comp.Evidence.Occurrences) > 0 {
			filePath = comp.Evidence.Occurrences[0].Location
			line = comp.Evidence.Occurrences[0].Line
		}

		keyBits := 0
		curve := ""
		if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
			keyBits = comp.CryptoProperties.AlgorithmProperties.ClassicalSecBit
			curve = comp.CryptoProperties.AlgorithmProperties.Curve
		}

		qStatus := props["pqc:quantum_status"]
		if qStatus == "" {
			qStatus = string(cmcrypto.StatusUnknown)
		}
		threat := props["pqc:threat_category"]
		if threat == "" {
			threat = string(cmcrypto.ThreatCryptoAgility)
		}
		role := props["pqc:role"]
		if role == "" && comp.CryptoProperties != nil {
			role = comp.CryptoProperties.AssetType
		}
		proto := props["pqc:protocol"]
		if proto == "" {
			proto = props["pqc:language"]
		}

		co := &store.CryptoObservation{
			Target:         target,
			SourceLayer:    layer,
			Protocol:       proto,
			Role:           role,
			Algorithm:      comp.Name,
			KeyBits:        keyBits,
			Curve:          curve,
			FilePath:       filePath,
			Line:           line,
			QuantumStatus:  qStatus,
			ThreatCategory: threat,
			PolicyProfile:  policyProfile,
			AgilitySignal:  props["pqc:agility_signal"],
			Coverage:       store.CoverageOK,
			Evidence:       props["pqc:detail"],
			Status:         store.FindingOpen,
			LastSeen:       now,
		}
		if err := st.SaveCryptoObservation(ctx, co); err != nil {
			return nil, saved, err
		}
		saved = append(saved, *co)
	}

	imp := &store.CBOMImport{
		ID:             fmt.Sprintf("cbom_%x", sum[:8]),
		SourceName:     sourceName,
		RepoURL:        repoURL,
		ToolName:       toolName,
		SpecVersion:    doc.SpecVersion,
		PolicyProfile:  policyProfile,
		ComponentCount: len(saved),
		Digest:         digest,
		ImportedAt:     now,
	}
	if err := st.SaveCBOMImport(ctx, imp); err != nil {
		return nil, saved, err
	}
	return imp, saved, nil
}
