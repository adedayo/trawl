package sqlite

import (
	"context"
	"fmt"
	"time"

	"github.com/adedayo/trawl/pkg/store"
)

// SaveCryptoObservation upserts a profile-scoped cryptographic observation,
// preserving FirstSeen across rescans.
func (s *SQLiteStore) SaveCryptoObservation(ctx context.Context, obs *store.CryptoObservation) error {
	profileID := obs.ProfileID
	if profileID == "" {
		profileID = store.ProfileFrom(ctx)
	}
	now := s.now()
	if obs.FirstSeen.IsZero() {
		obs.FirstSeen = now
	}
	if obs.LastSeen.IsZero() {
		obs.LastSeen = now
	}
	if obs.Status == "" {
		obs.Status = store.FindingOpen
	}
	if obs.Coverage == "" {
		obs.Coverage = store.CoverageOK
	}
	if obs.ID == "" {
		obs.ID = store.CryptoObservationID(profileID, obs.SourceLayer, obs.Target, obs.Protocol, obs.Role, obs.Algorithm, obs.FilePath, obs.Line)
	}
	obs.ProfileID = profileID

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO crypto_observations (
			id, profile_id, asset_id, target, source_layer, protocol, role,
			algorithm, key_bits, curve, file_path, line, quantum_status,
			threat_category, policy_profile, agility_signal, coverage,
			evidence, status, first_seen, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			asset_id = excluded.asset_id,
			key_bits = excluded.key_bits,
			curve = excluded.curve,
			quantum_status = excluded.quantum_status,
			threat_category = excluded.threat_category,
			policy_profile = excluded.policy_profile,
			agility_signal = excluded.agility_signal,
			coverage = excluded.coverage,
			evidence = excluded.evidence,
			status = excluded.status,
			last_seen = excluded.last_seen
	`,
		obs.ID, profileID, obs.AssetID, obs.Target, string(obs.SourceLayer),
		obs.Protocol, obs.Role, obs.Algorithm, obs.KeyBits, obs.Curve,
		obs.FilePath, obs.Line, obs.QuantumStatus, obs.ThreatCategory,
		obs.PolicyProfile, obs.AgilitySignal, string(obs.Coverage),
		obs.Evidence, string(obs.Status), formatTS(obs.FirstSeen), formatTS(obs.LastSeen),
	)
	if err != nil {
		return fmt.Errorf("failed to save crypto observation: %w", err)
	}
	return nil
}

// GetCryptoObservations lists cryptographic observations for the active profile
// (optionally filtered to one assetID).
func (s *SQLiteStore) GetCryptoObservations(ctx context.Context, assetID string) ([]store.CryptoObservation, error) {
	query := `
		SELECT id, profile_id, asset_id, target, source_layer, protocol, role,
		       algorithm, key_bits, curve, file_path, line, quantum_status,
		       threat_category, policy_profile, agility_signal, coverage,
		       evidence, status, first_seen, last_seen
		FROM crypto_observations`
	var args []any
	var conds []string
	if !store.AllProfiles(ctx) {
		conds = append(conds, "profile_id = ?")
		args = append(args, store.ProfileFrom(ctx))
	}
	if assetID != "" {
		conds = append(conds, "asset_id = ?")
		args = append(args, assetID)
	}
	if len(conds) > 0 {
		query += " WHERE " + conds[0]
		for _, c := range conds[1:] {
			query += " AND " + c
		}
	}
	query += " ORDER BY last_seen DESC, id ASC"

	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query crypto observations: %w", err)
	}
	defer rows.Close()

	out := []store.CryptoObservation{}
	for rows.Next() {
		var o store.CryptoObservation
		var layer, cov, status, firstSeen, lastSeen string
		if err := rows.Scan(
			&o.ID, &o.ProfileID, &o.AssetID, &o.Target, &layer, &o.Protocol, &o.Role,
			&o.Algorithm, &o.KeyBits, &o.Curve, &o.FilePath, &o.Line, &o.QuantumStatus,
			&o.ThreatCategory, &o.PolicyProfile, &o.AgilitySignal, &cov,
			&o.Evidence, &status, &firstSeen, &lastSeen,
		); err != nil {
			return nil, fmt.Errorf("failed to scan crypto observation: %w", err)
		}
		o.SourceLayer = store.CryptoSourceLayer(layer)
		o.Coverage = store.CoverageState(cov)
		o.Status = store.FindingStatus(status)
		o.FirstSeen, _ = time.Parse(time.RFC3339, firstSeen)
		o.LastSeen, _ = time.Parse(time.RFC3339, lastSeen)
		out = append(out, o)
	}
	return out, rows.Err()
}

// SaveCBOMImport records an imported CycloneDX CBOM receipt.
func (s *SQLiteStore) SaveCBOMImport(ctx context.Context, imp *store.CBOMImport) error {
	profileID := imp.ProfileID
	if profileID == "" {
		profileID = store.ProfileFrom(ctx)
	}
	if imp.ImportedAt.IsZero() {
		imp.ImportedAt = s.now()
	}
	imp.ProfileID = profileID

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO cbom_imports (
			id, profile_id, source_name, repo_url, tool_name,
			spec_version, policy_profile, component_count, digest, imported_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			source_name = excluded.source_name,
			repo_url = excluded.repo_url,
			tool_name = excluded.tool_name,
			spec_version = excluded.spec_version,
			policy_profile = excluded.policy_profile,
			component_count = excluded.component_count,
			digest = excluded.digest,
			imported_at = excluded.imported_at
	`,
		imp.ID, profileID, imp.SourceName, imp.RepoURL, imp.ToolName,
		imp.SpecVersion, imp.PolicyProfile, imp.ComponentCount, imp.Digest, formatTS(imp.ImportedAt),
	)
	if err != nil {
		return fmt.Errorf("failed to save cbom import: %w", err)
	}
	return nil
}

// GetCBOMImports lists imported CBOM receipts for the active profile.
func (s *SQLiteStore) GetCBOMImports(ctx context.Context) ([]store.CBOMImport, error) {
	query := `
		SELECT id, profile_id, source_name, repo_url, tool_name,
		       spec_version, policy_profile, component_count, digest, imported_at
		FROM cbom_imports`
	var args []any
	if !store.AllProfiles(ctx) {
		query += " WHERE profile_id = ?"
		args = append(args, store.ProfileFrom(ctx))
	}
	query += " ORDER BY imported_at DESC, id ASC"

	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query cbom imports: %w", err)
	}
	defer rows.Close()

	out := []store.CBOMImport{}
	for rows.Next() {
		var imp store.CBOMImport
		var importedAt string
		if err := rows.Scan(
			&imp.ID, &imp.ProfileID, &imp.SourceName, &imp.RepoURL, &imp.ToolName,
			&imp.SpecVersion, &imp.PolicyProfile, &imp.ComponentCount, &imp.Digest, &importedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan cbom import: %w", err)
		}
		imp.ImportedAt, _ = time.Parse(time.RFC3339, importedAt)
		out = append(out, imp)
	}
	return out, rows.Err()
}
