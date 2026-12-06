package cryptoaudit

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/adedayo/trawl/pkg/store"
)

// LayerCoverage reports four-state coverage for one cryptographic audit
// dimension so unprobed ports or unimported private repositories never read as
// PQC-ready.
type LayerCoverage struct {
	Layer       string              `json:"layer"`
	State       store.CoverageState `json:"state"`
	Assessed    int                 `json:"assessed"`
	Failed      int                 `json:"failed"`
	Explanation string              `json:"explanation"`
}

// CorrelatedRemediation links an external wire observation with underlying
// server software inventory (Change 026) and/or codebase CBOM findings so
// operators get an exact root-cause fix rather than isolated alerts.
type CorrelatedRemediation struct {
	AssetID          string                `json:"assetId,omitempty"`
	Target           string                `json:"target"`
	Priority         store.FindingSeverity `json:"priority"`
	ThreatCategory   string                `json:"threatCategory"`
	WireSignal       string                `json:"wireSignal"`
	SoftwareEvidence string                `json:"softwareEvidence,omitempty"`
	CodebaseEvidence string                `json:"codebaseEvidence,omitempty"`
	Action           string                `json:"action"`
}

// ReadinessReport is Trawl's deterministic, coverage-labelled PQC readiness
// posture across transport, DNS, and codebase layers.
type ReadinessReport struct {
	PolicyPack     PolicyPack               `json:"policyPack"`
	Coverage       []LayerCoverage          `json:"coverage"`
	CountsByStatus map[string]int           `json:"countsByStatus"`
	CountsByThreat map[string]int           `json:"countsByThreat"`
	CountsByLayer  map[string]int           `json:"countsByLayer"`
	Evaluations    []ReevaluatedObservation `json:"evaluations"`
	Correlations   []CorrelatedRemediation  `json:"correlations"`
	CBOMImports    []store.CBOMImport       `json:"cbomImports"`
}

// BuildReadinessReport evaluates all stored CryptoObservations under policyID,
// correlates them with AssetSoftware inventory (Change 026) and codebase CBOM
// assets, and computes explicit four-state layer coverage.
func BuildReadinessReport(ctx context.Context, st store.Store, policyID string) (*ReadinessReport, error) {
	if policyID == "" {
		if saved, err := st.GetSetting(ctx, PolicyPackSettingKey); err == nil && strings.TrimSpace(saved) != "" {
			policyID = saved
		}
	}
	pack, err := GetPolicyPack(policyID)
	if err != nil {
		return nil, err
	}

	observations, err := st.GetCryptoObservations(ctx, "")
	if err != nil {
		return nil, err
	}
	softwareList, err := st.GetAssetSoftware(ctx, "")
	if err != nil {
		return nil, err
	}
	imports, err := st.GetCBOMImports(ctx)
	if err != nil {
		return nil, err
	}

	swByAsset := map[string][]store.AssetSoftware{}
	for _, sw := range softwareList {
		if sw.Status == store.SoftwareCurrent {
			swByAsset[sw.AssetID] = append(swByAsset[sw.AssetID], sw)
		}
	}

	countsByStatus := map[string]int{}
	countsByThreat := map[string]int{}
	countsByLayer := map[string]int{}

	layerAssessed := map[string]int{}
	layerFailed := map[string]int{}

	var (
		evals         []ReevaluatedObservation
		codebaseItems []ReevaluatedObservation
		transportHNDL []ReevaluatedObservation
	)

	for _, obs := range observations {
		bucket := coverageBucket(obs.SourceLayer)
		if obs.Coverage == store.CoverageCheckFailed {
			layerFailed[bucket]++
			continue
		}
		layerAssessed[bucket]++

		ev := EvaluateObservation(obs, pack)
		evals = append(evals, ev)

		countsByStatus[ev.QuantumStatus]++
		countsByThreat[ev.ThreatCategory]++
		countsByLayer[string(obs.SourceLayer)]++

		if obs.SourceLayer == store.CryptoSourceCodebasePublic || obs.SourceLayer == store.CryptoSourceCodebaseImported {
			codebaseItems = append(codebaseItems, ev)
		}
		if obs.SourceLayer == store.CryptoSourceTransport &&
			(ev.ThreatCategory == "hndl_kex" || ev.ThreatCategory == "classical_broken" || ev.ThreatCategory == "crypto_agility") {
			transportHNDL = append(transportHNDL, ev)
		}
	}

	// Build deterministic cross-layer correlations (HNDL & broken wire crypto first).
	var correlations []CorrelatedRemediation
	for _, item := range transportHNDL {
		obs := item.Observation
		swHint, upgradeAction := correlateSoftwareForPQC(swByAsset[obs.AssetID], obs.Protocol)
		codeHint := correlateCodebaseForTarget(codebaseItems, obs)

		action := upgradeAction
		if action == "" {
			if obs.Protocol == "ssh" {
				action = "Upgrade OpenSSH to 9.9+ and enable mlkem768x25519-sha256 in sshd_config."
			} else if strings.Contains(obs.AgilitySignal, "tls12") {
				action = "Enable TLS 1.3 and hybrid ML-KEM key exchange (X25519MLKEM768) on the TLS terminator."
			} else {
				action = "Enable TLS 1.3 hybrid ML-KEM key exchange (X25519MLKEM768 or SecP384r1MLKEM1024 for CNSA 2.0)."
			}
		}

		correlations = append(correlations, CorrelatedRemediation{
			AssetID:          obs.AssetID,
			Target:           obs.Target,
			Priority:         item.Severity,
			ThreatCategory:   item.ThreatCategory,
			WireSignal:       fmt.Sprintf("%s %s (%s)", obs.Protocol, obs.Algorithm, item.QuantumStatus),
			SoftwareEvidence: swHint,
			CodebaseEvidence: codeHint,
			Action:           action,
		})
	}

	sort.Slice(correlations, func(i, j int) bool {
		if ri, rj := correlations[i].Priority.Rank(), correlations[j].Priority.Rank(); ri != rj {
			return ri > rj
		}
		return correlations[i].Target < correlations[j].Target
	})

	sort.Slice(evals, func(i, j int) bool {
		if ri, rj := evals[i].Severity.Rank(), evals[j].Severity.Rank(); ri != rj {
			return ri > rj
		}
		return evals[i].Observation.ID < evals[j].Observation.ID
	})

	coverage := []LayerCoverage{
		buildLayerCoverage("transport", layerAssessed["transport"], layerFailed["transport"],
			"External TLS, STARTTLS, and SSH key-exchange probing via Vantage."),
		buildLayerCoverage("dns", layerAssessed["dns"], layerFailed["dns"],
			"DNSSEC and DKIM asymmetric key inventory via Vantage."),
		buildLayerCoverage("codebase", layerAssessed["codebase"], layerFailed["codebase"],
			"Public repo scans via CheckMate SDK and private CycloneDX 1.6 CBOM imports."),
	}

	return &ReadinessReport{
		PolicyPack:     pack,
		Coverage:       coverage,
		CountsByStatus: countsByStatus,
		CountsByThreat: countsByThreat,
		CountsByLayer:  countsByLayer,
		Evaluations:    evals,
		Correlations:   correlations,
		CBOMImports:    imports,
	}, nil
}

func coverageBucket(layer store.CryptoSourceLayer) string {
	switch layer {
	case store.CryptoSourceTransport:
		return "transport"
	case store.CryptoSourceDNS:
		return "dns"
	default:
		return "codebase"
	}
}

func buildLayerCoverage(layer string, assessed, failed int, desc string) LayerCoverage {
	state := store.CoverageNotChecked
	switch {
	case assessed > 0:
		state = store.CoverageOK
	case failed > 0:
		state = store.CoverageCheckFailed
	}
	return LayerCoverage{
		Layer:       layer,
		State:       state,
		Assessed:    assessed,
		Failed:      failed,
		Explanation: desc,
	}
}

func correlateSoftwareForPQC(software []store.AssetSoftware, protocol string) (evidence string, action string) {
	for _, sw := range software {
		name := strings.ToLower(sw.Product)
		if name == "" {
			name = strings.ToLower(sw.ObservedName)
		}
		ver := strings.TrimSpace(sw.Version)
		switch {
		case strings.Contains(name, "openssl") && versionBelow(ver, 3, 5):
			return fmt.Sprintf("openssl %s (pre-3.5 lacks native ML-KEM)", ver),
				"Upgrade OpenSSL to 3.5+ and enable X25519MLKEM768 group support."
		case strings.Contains(name, "nginx") && versionBelow(ver, 1, 27):
			return fmt.Sprintf("nginx %s (pair with OpenSSL 3.5+ for ML-KEM)", ver),
				"Upgrade nginx and link against OpenSSL 3.5+, then add X25519MLKEM768 to ssl_ecdh_curve."
		case strings.Contains(name, "openssh") && protocol == "ssh" && versionBelow(ver, 9, 9):
			return fmt.Sprintf("openssh %s (pre-9.9 lacks mlkem768x25519-sha256)", ver),
				"Upgrade OpenSSH to 9.9+ and enable mlkem768x25519-sha256 in KexAlgorithms."
		}
	}
	return "", ""
}

func correlateCodebaseForTarget(codebase []ReevaluatedObservation, wire store.CryptoObservation) string {
	for _, cb := range codebase {
		c := cb.Observation
		if strings.Contains(c.AgilitySignal, "hardcoded_classical_curves") || strings.Contains(c.AgilitySignal, "tls12") {
			return fmt.Sprintf("%s:%d configures %s (%s)", c.FilePath, c.Line, c.Algorithm, c.AgilitySignal)
		}
		if c.Algorithm != "" && strings.EqualFold(c.Algorithm, wire.Algorithm) {
			return fmt.Sprintf("%s:%d references %s", c.FilePath, c.Line, c.Algorithm)
		}
	}
	return ""
}

func versionBelow(ver string, wantMaj, wantMin int) bool {
	if ver == "" {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i, r := range minStr {
		if r < '0' || r > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return false
	}
	if maj != wantMaj {
		return maj < wantMaj
	}
	return min < wantMin
}
