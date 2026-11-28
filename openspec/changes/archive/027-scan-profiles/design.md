# Design: 027-scan-profiles

## Architecture Overview

Trawl's storage and application layers adopt **context-carried profile scoping**
(`store.WithProfile(ctx, profileID)` / `store.ProfileFrom(ctx)`), matching the
existing `store.WithRun(ctx, ...)` idiom introduced in Change 025. When no
profile is attached to a context, `ProfileFrom` returns `store.DefaultProfileID`
(`"default"`), preserving backward compatibility for callers and tests that do
not name a profile.

```
[Angular UI] ──► WailsTransport (SetActiveProfileID) ──► app.go (stamps ctx) ──┐
             └── HttpTransport  (X-Trawl-Profile)   ──► server.go (middleware)─┴─► Core ──► Services / Scanners ──► SQLiteStore (profile_id)
```

## Domain Model (`pkg/store/profiles.go`)

```go
const DefaultProfileID = "default"

type ScanConfig struct {
    EnableSubdomainDiscovery bool   `json:"enableSubdomainDiscovery"`
    EnableDomainAssessment   bool   `json:"enableDomainAssessment"`
    EnableEmailPosture       bool   `json:"enableEmailPosture"`
    EnableServiceProbe       bool   `json:"enableServiceProbe"`
    EnableSecretScan         bool   `json:"enableSecretScan"`

    // Vantage assessment options
    AssessmentProfile string `json:"assessmentProfile"` // "", "standard", "deep"
    DiscoverExternal  bool   `json:"discoverExternal"`
    DiscoverActive    bool   `json:"discoverActive"`
    DiscoverBudget    int    `json:"discoverBudget"`
    ProbeAddresses    bool   `json:"probeAddresses"`

    // Service reachability probe profile ("most-common" | "extended")
    ServiceProbeProfile string `json:"serviceProbeProfile"`

    // Related-domain discovery defaults
    DiscoveryDepth   int `json:"discoveryDepth"`
    DiscoveryBudget  int `json:"discoveryBudget"`
    DiscoveryMaxSans int `json:"discoveryMaxSans"`
}

type ScanProfile struct {
    ID          string     `json:"id"`
    Name        string     `json:"name"`
    Description string     `json:"description"`
    ScopeJSON   string     `json:"-"` // persisted JSON of core.Scope
    ScanConfig  ScanConfig `json:"scanConfig"`
    CreatedAt   time.Time  `json:"createdAt"`
    UpdatedAt   time.Time  `json:"updatedAt"`
}
```

`DefaultScanConfig()` enables all five capabilities (`EnableSubdomainDiscovery`,
`EnableDomainAssessment`, `EnableEmailPosture`, `EnableServiceProbe`,
`EnableSecretScan`), uses `AssessmentProfile: ""` (Vantage standard),
`ServiceProbeProfile: "most-common"`, and conservative discovery defaults
(`depth: 1`, `budget: 50`, `maxSans: 25`), matching Trawl's pre-027 behaviour.

## Schema v12 Migration (`pkg/store/sqlite/db.go`)

### New Table

```sql
CREATE TABLE IF NOT EXISTS scan_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    scope_json TEXT NOT NULL DEFAULT '{}',
    scan_config_json TEXT NOT NULL DEFAULT '{}',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
```

### Partitioned vs Global Tables

| Category | Tables | Isolation Mechanism |
|---|---|---|
| **Profile root** | `scan_profiles` | `id PRIMARY KEY` |
| **Estate roots** | `assets`, `email_postures`, `scan_runs`, `scan_summaries`, `finding_events`, `jobs` | Direct `profile_id TEXT NOT NULL DEFAULT 'default'` column + composite uniqueness on `assets(profile_id, value)` and `email_postures(profile_id, domain)` |
| **Asset children** | `findings`, `finding_enrichments`, `secret_findings`, `posture_snapshots`, `asset_exposure_history`, `regressions`, `signal_observations`, `assessment_coverage`, `assessment_runs`, `asset_attribution`, `attribution_provenance`, `service_observations`, `asset_software`, `candidate_findings`, `candidate_enrichments` | Hang off `assets(id)` via `asset_id`; queries filter via `JOIN assets` / `asset_id IN (SELECT id FROM assets WHERE profile_id = ?)` |
| **Global shared** | `signal_registry`, `feed_snapshots`, `feed_checks`, `feed_records`, `feed_failures`, `software_lookup_cache`, `range_cache`, `calibration_experiments`, `calibration_observations`, `calibration_reachability`, `settings` | Shared across all profiles |

### Non-Additive Migration Step (`found < 12`)

Change 018 recorded that `addColumns` carries additive column changes only and
that the first non-additive change should introduce an explicit versioned step.
For `v11 -> v12`:

1. Disable `PRAGMA foreign_keys = OFF` *before* starting the transaction (SQLite
   ignores `PRAGMA foreign_keys` changes inside a transaction) when upgrading a
   pre-v12 database, then re-enable `PRAGMA foreign_keys = ON` and run
   `PRAGMA foreign_key_check` after the rebuild!
2. Rebuild `assets` with `profile_id TEXT NOT NULL DEFAULT 'default'` and
   `UNIQUE(profile_id, value)`, copying every existing row with
   `profile_id = 'default'`.
3. Rebuild `email_postures` with `profile_id TEXT NOT NULL DEFAULT 'default'`
   and `PRIMARY KEY(profile_id, domain)`, copying every existing row with
   `profile_id = 'default'`.
4. Add `profile_id TEXT NOT NULL DEFAULT 'default'` to `scan_runs`,
   `scan_summaries`, `finding_events`, and `jobs` (via `addedColumns` + indexes
   on `profile_id`).
5. Seed the `"default"` profile row in `scan_profiles` if no profiles exist yet,
   copying any existing `settings['scope_settings']` value into
   `scan_profiles.scope_json` and storing `DefaultScanConfig()` in
   `scan_config_json`.
6. Record `PRAGMA user_version = 12`.

Fresh databases create all tables directly in the v12 shape and seed `"default"`.
`TestAMigratedDatabaseHasTheSameShapeAsAFreshOne` verifies that migrating the
frozen `schemaAsShipped` literal yields the exact same columns and constraints
as a fresh database.

### Collision-Free Entity IDs

- For `profileID == "default"`, deterministic IDs remain identical to pre-027
  (`asset.ID = domain`, `SecretFindingID(repoURL, ruleID, filePath, redactedRef)`)
  so existing URLs, history keys, and tests stay unbroken.
- For `profileID != "default"`:
  - `store.ScopedAssetID(profileID, rawID)` prefixes non-default deterministic
    asset IDs (`"prof:" + profileID + ":" + rawID`) unless already prefixed.
  - `SaveAsset` upserts on `ON CONFLICT(profile_id, value)` and returns the
    canonical `id`.
  - `SaveSecretFinding` ensures non-default secret IDs are scoped by `profileID`
    (via `store.ScopedSecretFindingID(profileID, repoURL, ruleID, filePath, redactedRef)`)
    so two profiles scanning the same repository never collide on
    `secret_findings.id`.
  - `SignalObservation`, `ScanFindingID`, `CandidateFindingID`, and
    `AssetSoftwareID` all incorporate `assetID`, making them automatically
    collision-free once `assetID` is profile-scoped.

## Cross-Profile Feed Evaluation

External vulnerability catalogues (`cisa-kev`, `epss`, `nvd`) are global. When
`FeedIngestService` collects referenced CVEs or applies a snapshot to recompute
deterministic priorities and enrichments, it evaluates across **all profiles**
using `store.WithAllProfiles(ctx)` so that findings and candidates in inactive
profiles never drift out of sync with the ingested feed snapshot.

## Core, Transport & Event Semantics

### Core (`pkg/core/profiles.go`)

- `Profiles(ctx)` → `[]ProfileView` (profile metadata, parsed `Scope`,
  `ScanConfig`, and `ProfileSummary`: asset count, open finding count,
  authorised flag, last scan time).
- `Profile(ctx, id)` → `ProfileView`.
- `CreateProfile(ctx, CreateProfileRequest)` → validates non-empty unique name
  and valid `ScanConfig` (e.g., `AssessmentProfile` via `vaudit.ParseProfile`,
  `ServiceProbeProfile` in `{"", "most-common", "extended"}`), starts with an
  **unsigned** `Scope{}` (`isAuthorized: false`).
- `UpdateProfile(ctx, id, UpdateProfileRequest)` → updates name, description,
  and/or `ScanConfig` (scope mutations continue through `SaveScope` on that
  profile, keeping authorisation signing explicit).
- `DuplicateProfile(ctx, id, newName)` → clones target lists, consented
  endpoints, and `ScanConfig` into a new profile with `isAuthorized: false`,
  empty signer fields, and empty proposals/dismissals.
- `DeleteProfile(ctx, id)` → refuses if it is the last remaining profile;
  atomically deletes the profile and all of its estate data; if it was the
  persisted active profile, promotes another remaining profile to active.
- `ActiveProfileID(ctx)` / `SetActiveProfileID(ctx, id)` → validates that `id`
  exists and persists `active_profile_id` in `settings`.
- `Scope(ctx)` / `SaveScope(ctx, scope)` → reads/writes `scan_profiles.scope_json`
  for `store.ProfileFrom(ctx)` (and mirrors `"default"` to `settings['scope_settings']`
  only if needed for legacy compatibility, while `scan_profiles` is the source
  of truth).
- `RunScan(ctx, req)` → reads `Profile(ctx, store.ProfileFrom(ctx))` and honors
  its `ScanConfig`:
  - Runs subdomain discovery only if `EnableSubdomainDiscovery` is true.
  - Runs Vantage domain assessment only if `EnableDomainAssessment` is true,
    using `AssessmentProfile`, `DiscoverExternal` (gated on consented
    endpoints), `DiscoverActive`, `DiscoverBudget`, and `ProbeAddresses`.
  - Runs service probing only if `EnableServiceProbe` is true, using
    `ServiceProbeProfile`.
  - Runs email posture scan only if `EnableEmailPosture` is true.
  - Runs secret scan only if `EnableSecretScan` is true.

### Events (`pkg/event/bus.go`)

- Add `ProfileID string` field to `event.Event` (and `EventProfileUpdated = "profile:updated"`).
- `Core` stamps `ProfileID: store.ProfileFrom(ctx)` on published estate events
  and includes `profileId` in `ScanOutcome` / `ServiceProbeProgress` / SSE
  frames so clients viewing Profile B are not disrupted by live progress from
  Profile A.

### HTTP & Wails Parity (`cmd/trawl/server.go`, `app.go`)

- HTTP middleware `withProfile` reads `X-Trawl-Profile` header (falling back to
  `?profile=` query param). If neither is supplied, resolves to the persisted
  active profile (or `"default"`). If explicitly supplied and no such profile
  exists, responds `404 Not Found` immediately (fail-closed).
- `POST /api/v1/profiles`, `PUT /api/v1/profiles/{id}`,
  `DELETE /api/v1/profiles/{id}`, `POST /api/v1/profiles/{id}/duplicate`,
  `PUT /api/v1/profiles/active` are all wrapped with `s.authed`.
- Wails `App` holds an active `profileID` mutex-protected in memory (loaded from
  `ActiveProfileID` on startup and updated by `SetActiveProfileID`), stamps
  `store.WithProfile(a.ctx, a.currentProfileID())` on every profile-scoped call,
  and captures `profileID` before launching goroutines in `TriggerScan`.
- All new Wails bindings are registered in `cmd/trawl/parity_test.go`.

## Frontend UX (`app/`)

- `TrawlTransport` gains profile methods (`getProfiles`, `getProfile`,
  `createProfile`, `updateProfile`, `deleteProfile`, `duplicateProfile`,
  `getActiveProfileId`, `setActiveProfileId`) plus `setProfileId(id)` on
  `HttpTransport` so every request carries `X-Trawl-Profile`.
- `WailsIpcService` exposes `profiles`, `activeProfileId`, `activeProfile`
  (computed), `scanningProfiles` (set of profile IDs currently scanning), and
  `switchProfile(id)` which switches context, reloads scope + all estate views,
  and clears stale finding selections.
- `HeaderComponent` renders a profile switcher control showing the active
  profile name, authorisation dot, and quick switch dropdown (plus "Manage
  Profiles" shortcut to the `scope` tab).
- `ScopeComponent` (tab labelled **Profiles & Scope**) adds:
  1. **Scan Profiles selector & management bar**: list of profiles with asset /
     finding counts and auth badges, Create Profile form, Rename/Edit
     Description, Duplicate (noting it starts unsigned), and Delete (in-page
     confirmation, disabled when only one profile exists).
  2. **Scan Configuration panel** for the active profile: capability toggles,
     Vantage assessment profile (`standard` / `deep`), service probe profile
     (`most-common` / `extended`), and external discovery / dangling-address
     probe toggles with explicit save feedback.
  3. Existing Scope Authorization, Related Domain Discovery, and Erase
     Discovered Data panels clearly scoped to the active profile name.
