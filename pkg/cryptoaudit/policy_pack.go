// Package cryptoaudit implements Trawl's unified Post-Quantum Cryptography
// (PQC) readiness engine: versioned content-addressed policy packs, Vantage
// transport/DNS crypto ingestion with regression tracking, CheckMate public
// codebase scanning and private CycloneDX 1.6 CBOM import, cross-layer
// correlation against software inventory, and four-state coverage reporting.
package cryptoaudit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/adedayo/trawl/pkg/store"
	vpqc "github.com/adedayo/vantage/pkg/pqc"
)

// PolicyPackSettingKey stores the active PQC policy pack ID per profile.
const PolicyPackSettingKey = "crypto_policy_pack"

// PolicyPack is a versioned, content-addressed PQC evaluation policy matching
// Trawl's Change 008 model-pack principle: rules and deadlines are explicit
// data rather than hardcoded constants.
type PolicyPack struct {
	ID                       string   `json:"id"`
	Name                     string   `json:"name"`
	Version                  string   `json:"version"`
	Source                   string   `json:"source"`
	RequireAES256            bool     `json:"requireAes256"`
	RequireSHA384            bool     `json:"requireSha384"`
	RequireMLKEM1024         bool     `json:"requireMlkem1024"`
	MaxCertLifetimeDays      int      `json:"maxCertLifetimeDays"`
	DeprecationMilestoneYear int      `json:"deprecationMilestoneYear"`
	DisallowMilestoneYear    int      `json:"disallowMilestoneYear"`
	References               []string `json:"references"`
	Digest                   string   `json:"digest"`
}

func withDigest(p PolicyPack) PolicyPack {
	p.Digest = ""
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.Digest = fmt.Sprintf("sha256:%x", sum)
	return p
}

var builtinPolicyPacks = []PolicyPack{
	withDigest(PolicyPack{
		ID:                       string(vpqc.PolicyNISTIR8547),
		Name:                     "NIST IR 8547 (Commercial PQC Transition)",
		Version:                  "2026.1",
		Source:                   "NIST IR 8547 Transition to Post-Quantum Cryptography Standards",
		RequireAES256:            false,
		RequireSHA384:            false,
		RequireMLKEM1024:         false,
		MaxCertLifetimeDays:      90,
		DeprecationMilestoneYear: 2030,
		DisallowMilestoneYear:    2035,
		References: []string{
			"https://csrc.nist.gov/pubs/ir/8547/ipd",
			"https://csrc.nist.gov/pubs/fips/203/final",
			"https://csrc.nist.gov/pubs/fips/204/final",
		},
	}),
	withDigest(PolicyPack{
		ID:                       string(vpqc.PolicyCNSA20),
		Name:                     "NSA CNSA 2.0 (High-Assurance 256-bit / ML-KEM-1024)",
		Version:                  "2026.1",
		Source:                   "NSA Commercial National Security Algorithm Suite 2.0",
		RequireAES256:            true,
		RequireSHA384:            true,
		RequireMLKEM1024:         true,
		MaxCertLifetimeDays:      90,
		DeprecationMilestoneYear: 2030,
		DisallowMilestoneYear:    2033,
		References: []string{
			"https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF",
		},
	}),
	withDigest(PolicyPack{
		ID:                       string(vpqc.PolicyNCSCUK),
		Name:                     "UK NCSC PQC Migration Timelines",
		Version:                  "2026.1",
		Source:                   "NCSC Timelines for Migration to Post-Quantum Cryptography",
		RequireAES256:            false,
		RequireSHA384:            false,
		RequireMLKEM1024:         false,
		MaxCertLifetimeDays:      90,
		DeprecationMilestoneYear: 2031,
		DisallowMilestoneYear:    2035,
		References: []string{
			"https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
		},
	}),
}

// ListPolicyPacks returns all shipped content-addressed PQC policy packs.
func ListPolicyPacks() []PolicyPack {
	out := make([]PolicyPack, len(builtinPolicyPacks))
	copy(out, builtinPolicyPacks)
	return out
}

// GetPolicyPack resolves a policy pack by ID (defaulting empty to nist-ir-8547).
func GetPolicyPack(id string) (PolicyPack, error) {
	norm, err := vpqc.ParsePolicyProfile(id)
	if err != nil {
		return PolicyPack{}, err
	}
	for _, p := range builtinPolicyPacks {
		if p.ID == string(norm) {
			return p, nil
		}
	}
	return PolicyPack{}, fmt.Errorf("unknown crypto policy pack %q", id)
}

// ReevaluatedObservation holds a pure policy-pack re-evaluation of a stored
// CryptoObservation without mutating the underlying observed fact.
type ReevaluatedObservation struct {
	Observation    store.CryptoObservation `json:"observation"`
	QuantumStatus  string                  `json:"quantumStatus"`
	ThreatCategory string                  `json:"threatCategory"`
	Severity       store.FindingSeverity   `json:"severity"`
	PolicyPackID   string                  `json:"policyPackId"`
	PolicyDigest   string                  `json:"policyDigest"`
}

// EvaluateObservation is a pure function that evaluates one stored
// CryptoObservation under pack. Changing the policy pack re-evaluates existing
// evidence deterministically without touching the network.
func EvaluateObservation(obs store.CryptoObservation, pack PolicyPack) ReevaluatedObservation {
	status := obs.QuantumStatus
	threat := obs.ThreatCategory
	upper := strings.ToUpper(obs.Algorithm)

	if pack.RequireAES256 && (strings.Contains(upper, "AES_128") || strings.Contains(upper, "AES-128") || strings.Contains(upper, "AES128") || strings.Contains(upper, "CHACHA20")) {
		status = string(vpqc.StatusSymmetricQuantumWeak)
		threat = string(vpqc.ThreatSymmetricGrover)
	}
	if pack.RequireSHA384 && (strings.Contains(upper, "SHA-256") || strings.Contains(upper, "SHA256")) && obs.Role == "hash" {
		status = string(vpqc.StatusSymmetricQuantumWeak)
		threat = string(vpqc.ThreatSymmetricGrover)
	}
	if pack.RequireMLKEM1024 && strings.Contains(upper, "MLKEM768") {
		status = string(vpqc.StatusPQCHybrid)
		threat = string(vpqc.ThreatHNDLKEX)
	}

	sev := store.SeverityInfo
	switch status {
	case string(vpqc.StatusClassicallyBroken):
		sev = store.SeverityHigh
	case string(vpqc.StatusQuantumVulnerableKEX):
		if obs.SourceLayer == store.CryptoSourceTransport {
			sev = store.SeverityHigh
		} else {
			sev = store.SeverityMedium
		}
	case string(vpqc.StatusQuantumVulnerableSig):
		if obs.SourceLayer == store.CryptoSourceTransport || obs.SourceLayer == store.CryptoSourceDNS {
			sev = store.SeverityInfo
		} else {
			sev = store.SeverityMedium
		}
	case string(vpqc.StatusSymmetricQuantumWeak):
		sev = store.SeverityLow
	case string(vpqc.StatusPQCHybrid):
		if threat == string(vpqc.ThreatHNDLKEX) {
			sev = store.SeverityLow
		}
	}
	if obs.AgilitySignal != "" && sev.Rank() < store.SeverityMedium.Rank() &&
		(strings.Contains(obs.AgilitySignal, "tls12") || strings.Contains(obs.AgilitySignal, "hardcoded")) {
		sev = store.SeverityMedium
	}

	return ReevaluatedObservation{
		Observation:    obs,
		QuantumStatus:  status,
		ThreatCategory: threat,
		Severity:       sev,
		PolicyPackID:   pack.ID,
		PolicyDigest:   pack.Digest,
	}
}
