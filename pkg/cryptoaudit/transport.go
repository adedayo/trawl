package cryptoaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/adedayo/trawl/pkg/store"
	vobs "github.com/adedayo/vantage/pkg/observation"
	vpqc "github.com/adedayo/vantage/pkg/pqc"
)

// IngestTransportObservations translates Vantage ServiceObservations stored in
// Trawl into profile-scoped CryptoObservations and records PQC posture
// snapshots so any downgrade from hybrid ML-KEM back to classical KEX raises a
// confirmed Regression.
func IngestTransportObservations(ctx context.Context, st store.Store, observations []store.ServiceObservation, policyID string) ([]store.CryptoObservation, []store.Regression, error) {
	pack, err := GetPolicyPack(policyID)
	if err != nil {
		return nil, nil, err
	}
	policy := vpqc.PolicyProfile(pack.ID)

	var (
		saved       []store.CryptoObservation
		regressions []store.Regression
	)

	for _, so := range observations {
		var ev vobs.ServiceEvidence
		if so.Evidence != "" {
			if err := json.Unmarshal([]byte(so.Evidence), &ev); err != nil {
				continue
			}
		}

		// Preserve four-state coverage when a probe failed or did not respond.
		if so.State != string(vobs.ServiceResponding) {
			if so.Coverage == store.CoverageCheckFailed {
				covObs := &store.CryptoObservation{
					AssetID:        so.AssetID,
					Target:         fmt.Sprintf("%s:%d", so.Host, so.Port),
					SourceLayer:    store.CryptoSourceTransport,
					Protocol:       so.Protocol,
					Role:           "probe",
					Algorithm:      "unassessed",
					QuantumStatus:  string(vpqc.StatusUnknown),
					ThreatCategory: string(vpqc.ThreatCryptoAgility),
					PolicyProfile:  pack.ID,
					Coverage:       store.CoverageCheckFailed,
					Evidence:       ev.Error,
					Status:         store.FindingOpen,
					LastSeen:       so.ObservedAt,
				}
				if err := st.SaveCryptoObservation(ctx, covObs); err != nil {
					return saved, regressions, err
				}
				saved = append(saved, *covObs)
			}
			continue
		}

		vantageObs := vobs.ServiceObservation{
			Host:       so.Host,
			Port:       so.Port,
			Transport:  so.Transport,
			Protocol:   so.Protocol,
			Service:    so.Service,
			Layer:      vobs.ServiceLayer(so.Layer),
			State:      vobs.ServiceState(so.State),
			Evidence:   ev,
			ObservedAt: so.ObservedAt,
		}

		prims := vpqc.ExtractServicePrimitives(vantageObs, policy)
		for _, p := range prims {
			co := &store.CryptoObservation{
				AssetID:        so.AssetID,
				Target:         p.Target,
				SourceLayer:    store.CryptoSourceTransport,
				Protocol:       p.Protocol,
				Role:           p.Role,
				Algorithm:      p.Algorithm,
				KeyBits:        p.KeyBits,
				Curve:          p.Curve,
				QuantumStatus:  p.QuantumStatus,
				ThreatCategory: p.ThreatCategory,
				PolicyProfile:  pack.ID,
				AgilitySignal:  p.AgilitySignal,
				Coverage:       store.CoverageOK,
				Evidence:       p.Detail,
				Status:         store.FindingOpen,
				LastSeen:       so.ObservedAt,
			}
			if err := st.SaveCryptoObservation(ctx, co); err != nil {
				return saved, regressions, err
			}
			saved = append(saved, *co)
		}

		// Record PQC posture attributes for longitudinal regression detection.
		if so.AssetID != "" {
			if ev.TLSNegotiatedGroup != "" {
				attr := fmt.Sprintf("tls_pqc_kex:%d", so.Port)
				postureVal := tlsKEXPostureValue(ev.TLSNegotiatedGroup, ev.TLSPQCSupported)
				if reg, err := recordPQCRegressionIfDowngraded(ctx, st, so.AssetID, attr, postureVal); err == nil && reg != nil {
					regressions = append(regressions, *reg)
				}
			}
			if ev.SSHPQCSupported != nil {
				attr := fmt.Sprintf("ssh_pqc_kex:%d", so.Port)
				val := "classical"
				if *ev.SSHPQCSupported {
					val = "pqc_hybrid"
				}
				if reg, err := recordPQCRegressionIfDowngraded(ctx, st, so.AssetID, attr, val); err == nil && reg != nil {
					regressions = append(regressions, *reg)
				}
			}
		}
	}

	return saved, regressions, nil
}

// IngestDNSCryptoPrimitives persists DNSSEC and DKIM cryptographic inventory
// items produced by Vantage into crypto_observations.
func IngestDNSCryptoPrimitives(ctx context.Context, st store.Store, assetID string, primitives []vobs.CryptoPrimitive, policyID string, observedAt time.Time) ([]store.CryptoObservation, error) {
	pack, err := GetPolicyPack(policyID)
	if err != nil {
		return nil, err
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	var saved []store.CryptoObservation
	for _, p := range primitives {
		co := &store.CryptoObservation{
			AssetID:        assetID,
			Target:         p.Target,
			SourceLayer:    store.CryptoSourceDNS,
			Protocol:       p.Protocol,
			Role:           p.Role,
			Algorithm:      p.Algorithm,
			KeyBits:        p.KeyBits,
			Curve:          p.Curve,
			QuantumStatus:  p.QuantumStatus,
			ThreatCategory: p.ThreatCategory,
			PolicyProfile:  pack.ID,
			AgilitySignal:  p.AgilitySignal,
			Coverage:       store.CoverageOK,
			Evidence:       p.Detail,
			Status:         store.FindingOpen,
			LastSeen:       observedAt,
		}
		if err := st.SaveCryptoObservation(ctx, co); err != nil {
			return saved, err
		}
		saved = append(saved, *co)
	}
	return saved, nil
}

func tlsKEXPostureValue(group string, pqcSupported *bool) string {
	lower := strings.ToLower(group)
	if (pqcSupported != nil && *pqcSupported) || strings.Contains(lower, "mlkem") || strings.Contains(lower, "kyber") {
		return "pqc_hybrid:" + group
	}
	return "classical:" + group
}

// recordPQCRegressionIfDowngraded records a posture observation when moving
// away from PQC hybrid to classical (a genuine security degradation), and
// records a baseline when upgrading from classical to PQC hybrid so an
// improvement never fires a false regression alert.
func recordPQCRegressionIfDowngraded(ctx context.Context, st store.Store, assetID, attr, val string) (*store.Regression, error) {
	if strings.HasPrefix(val, "pqc_hybrid") {
		return nil, st.RecordPostureBaseline(ctx, assetID, attr, val)
	}
	return st.RecordPostureObservation(ctx, assetID, attr, val)
}
