package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/adedayo/trawl/pkg/store"
)

// ErrLastProfile is returned when an operator attempts to delete the only
// remaining scan profile in the store.
var ErrLastProfile = errors.New("cannot delete the last remaining scan profile")

// ErrProfileNotFound is returned when an operation targets a scan profile ID
// that does not exist.
var ErrProfileNotFound = errors.New("scan profile not found")

// ErrDuplicateProfileName is returned when a profile name conflicts
// case-insensitively with an existing profile.
var ErrDuplicateProfileName = errors.New("a scan profile with this name already exists")

func (s *SQLiteStore) ListProfiles(ctx context.Context) ([]store.ScanProfile, error) {
	rows, err := s.reader().QueryContext(ctx, `
		SELECT id, name, description, scope_json, scan_config_json, created_at, updated_at
		FROM scan_profiles
		ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END, LOWER(name) ASC, created_at ASC`,
		store.DefaultProfileID)
	if err != nil {
		return nil, fmt.Errorf("failed to list scan profiles: %w", err)
	}
	defer rows.Close()

	out := []store.ScanProfile{}
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetProfile(ctx context.Context, id string) (*store.ScanProfile, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, nil
	}
	row := s.reader().QueryRowContext(ctx, `
		SELECT id, name, description, scope_json, scan_config_json, created_at, updated_at
		FROM scan_profiles
		WHERE id = ?`, id)
	p, err := scanProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read scan profile %q: %w", id, err)
	}
	return &p, nil
}

func (s *SQLiteStore) SaveProfile(ctx context.Context, profile *store.ScanProfile) error {
	if profile == nil {
		return fmt.Errorf("scan profile is nil")
	}
	profile.ID = strings.TrimSpace(profile.ID)
	profile.Name = strings.TrimSpace(profile.Name)
	profile.Description = strings.TrimSpace(profile.Description)
	if profile.ID == "" {
		return fmt.Errorf("scan profile id is required")
	}
	if profile.Name == "" {
		return fmt.Errorf("scan profile name is required")
	}
	if strings.TrimSpace(profile.ScopeJSON) == "" {
		profile.ScopeJSON = "{}"
	}

	now := s.now()
	if profile.CreatedAt.IsZero() {
		profile.CreatedAt = now
	}
	profile.UpdatedAt = now

	cfgJSON, err := json.Marshal(profile.ScanConfig)
	if err != nil {
		return fmt.Errorf("failed to encode scan profile config: %w", err)
	}

	// Check for case-insensitive name collision against a different ID before
	// writing so we return a clean typed error rather than a raw SQLite string.
	var conflictID string
	err = s.db.QueryRowContext(ctx, `SELECT id FROM scan_profiles WHERE LOWER(name) = LOWER(?) AND id != ?`,
		profile.Name, profile.ID).Scan(&conflictID)
	if err == nil {
		return fmt.Errorf("%w: %q", ErrDuplicateProfileName, profile.Name)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("failed to check scan profile name uniqueness: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO scan_profiles (id, name, description, scope_json, scan_config_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			description = excluded.description,
			scope_json = excluded.scope_json,
			scan_config_json = excluded.scan_config_json,
			updated_at = excluded.updated_at`,
		profile.ID, profile.Name, profile.Description, profile.ScopeJSON,
		string(cfgJSON), formatTS(profile.CreatedAt), formatTS(profile.UpdatedAt))
	if err != nil {
		return fmt.Errorf("failed to save scan profile %q: %w", profile.ID, err)
	}
	return nil
}

// DeleteProfile atomically removes a scan profile and all discovered estate
// data belonging to it. Refuses to delete the last remaining profile so the
// engine is never left without a valid estate context.
func (s *SQLiteStore) DeleteProfile(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrProfileNotFound
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin profile delete: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_profiles WHERE id = ?`, id).Scan(&exists); err != nil {
		return fmt.Errorf("failed to check profile existence: %w", err)
	}
	if exists == 0 {
		return fmt.Errorf("%w: %q", ErrProfileNotFound, id)
	}

	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_profiles`).Scan(&total); err != nil {
		return fmt.Errorf("failed to count profiles: %w", err)
	}
	if total <= 1 {
		return ErrLastProfile
	}

	if err := eraseProfileDataTx(ctx, tx, id); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM scan_profiles WHERE id = ?`, id); err != nil {
		return fmt.Errorf("failed to delete scan profile %q: %w", id, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit profile delete %q: %w", id, err)
	}
	return nil
}

// ProfileSummaries computes lightweight per-profile counts for switchers and
// management lists in a few grouped queries.
func (s *SQLiteStore) ProfileSummaries(ctx context.Context) (map[string]store.ProfileSummary, error) {
	out := map[string]store.ProfileSummary{}

	// Seed every existing profile so callers always get a complete map.
	profiles, err := s.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range profiles {
		out[p.ID] = store.ProfileSummary{ProfileID: p.ID}
	}

	rows, err := s.reader().QueryContext(ctx, `
		SELECT profile_id, COUNT(*) FROM assets WHERE status = ? GROUP BY profile_id`,
		string(store.AssetStatusActive))
	if err != nil {
		return nil, fmt.Errorf("failed to count profile assets: %w", err)
	}
	for rows.Next() {
		var pid string
		var n int
		if err := rows.Scan(&pid, &n); err != nil {
			rows.Close()
			return nil, err
		}
		sum := out[pid]
		sum.ProfileID = pid
		sum.AssetCount = n
		out[pid] = sum
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// Confirmed open findings across findings, live assessed signals, and secrets.
	fRows, err := s.reader().QueryContext(ctx, `
		SELECT profile_id, COUNT(*) FROM (
			SELECT a.profile_id FROM findings f
			JOIN assets a ON a.id = f.asset_id
			WHERE COALESCE(f.status, 'open') != 'resolved'
			UNION ALL
			SELECT a.profile_id FROM signal_observations o
			JOIN assets a ON a.id = o.asset_id
			WHERE COALESCE(o.status, 'open') != 'resolved' AND o.state IN ('ok', 'not_found')
			UNION ALL
			SELECT a.profile_id FROM secret_findings sf
			JOIN assets a ON a.id = sf.asset_id
			WHERE COALESCE(sf.status, 'open') != 'resolved'
		) GROUP BY profile_id`)
	if err != nil {
		return nil, fmt.Errorf("failed to count profile open findings: %w", err)
	}
	for fRows.Next() {
		var pid string
		var n int
		if err := fRows.Scan(&pid, &n); err != nil {
			fRows.Close()
			return nil, err
		}
		sum := out[pid]
		sum.ProfileID = pid
		sum.OpenFindingCount = n
		out[pid] = sum
	}
	if err := fRows.Err(); err != nil {
		fRows.Close()
		return nil, err
	}
	fRows.Close()

	rRows, err := s.reader().QueryContext(ctx, `
		SELECT profile_id, MAX(finished_at) FROM scan_runs GROUP BY profile_id`)
	if err != nil {
		return nil, fmt.Errorf("failed to query profile last scan times: %w", err)
	}
	for rRows.Next() {
		var pid string
		var last sql.NullString
		if err := rRows.Scan(&pid, &last); err != nil {
			rRows.Close()
			return nil, err
		}
		if last.Valid && last.String != "" {
			if t, err := parseTS("profile last_scan_at", last.String); err == nil {
				sum := out[pid]
				sum.ProfileID = pid
				sum.LastScanAt = &t
				out[pid] = sum
			}
		}
	}
	if err := rRows.Err(); err != nil {
		rRows.Close()
		return nil, err
	}
	rRows.Close()

	return out, nil
}

func scanProfile(r rowScanner) (store.ScanProfile, error) {
	var p store.ScanProfile
	var cfgJSON, createdAt, updatedAt string
	if err := r.Scan(&p.ID, &p.Name, &p.Description, &p.ScopeJSON, &cfgJSON, &createdAt, &updatedAt); err != nil {
		return store.ScanProfile{}, err
	}
	p.ScanConfig = store.DefaultScanConfig()
	if strings.TrimSpace(cfgJSON) != "" && strings.TrimSpace(cfgJSON) != "{}" {
		if err := json.Unmarshal([]byte(cfgJSON), &p.ScanConfig); err != nil {
			return store.ScanProfile{}, fmt.Errorf("failed to decode scan config for profile %q: %w", p.ID, err)
		}
	}
	var err error
	if p.CreatedAt, err = parseTS("profile created_at", createdAt); err != nil {
		return store.ScanProfile{}, err
	}
	if p.UpdatedAt, err = parseTS("profile updated_at", updatedAt); err != nil {
		return store.ScanProfile{}, err
	}
	return p, nil
}
