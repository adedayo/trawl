# Capability: scan-profiles

## Purpose

Allow one Trawl deployment to track multiple independent external attack
surfaces as named Scan Profiles, each with its own authorised scope, scan
configuration, discovered inventory, findings, email posture, regressions,
software inventory, and append-only history, while sharing global vulnerability
intelligence and reference caches.

## ADDED Requirements

### Requirement: Multiple isolated scan profiles exist in one store
The system SHALL persist named scan profiles in the primary store and SHALL
partition estate data — assets, findings, signal observations, assessment
coverage and runs, email postures, secret findings, regressions, posture
snapshots, exposure history, service observations, attribution, software
inventory, candidate findings, finding events, scan runs, scan summaries, and
worker jobs — strictly by profile.

#### Scenario: Two profiles track the same domain independently
- **GIVEN** two profiles `alpha` and `beta` in the same database
- **WHEN** `example.com` is saved and assessed in `alpha` and also saved and
  assessed in `beta`
- **THEN** both profiles store independent asset, finding, email-posture, and
  history records for `example.com`
- **AND** reading assets, findings, assessments, email postures, or history in
  `alpha` never returns rows belonging to `beta`

#### Scenario: Two profiles scan the same repository for secrets independently
- **GIVEN** two profiles `alpha` and `beta` in the same database
- **WHEN** the same exposed secret is recorded for `https://github.com/org/repo`
  in both `alpha` and `beta`
- **THEN** each profile records its own secret finding and event history without
  colliding on primary keys or leaking into the other profile

#### Scenario: Global reference data and feeds remain shared
- **GIVEN** two profiles `alpha` and `beta`
- **WHEN** a CISA KEV, EPSS, or NVD feed snapshot or software lookup cache entry
  is recorded
- **THEN** both profiles read from the same global feed snapshots and lookup
  cache without duplicating them per profile

### Requirement: Existing single-estate databases migrate losslessly to v12
The system SHALL migrate any pre-v12 SQLite database to schema version 12
atomically, seeding a `"default"` scan profile with any existing
`scope_settings` authorisation record and assigning all pre-existing estate
records to `"default"` while preserving their identities and history.

#### Scenario: Upgrading a v11 database preserves scope and estate data
- **GIVEN** a database created at an earlier schema version containing an
  authorised `scope_settings` entry, assets, findings, email postures, and
  history
- **WHEN** the store is opened by a build implementing schema version 12
- **THEN** a `"default"` profile exists holding the migrated scope authorisation
- **AND** all pre-existing assets, findings, email postures, and history remain
  readable under `"default"`
- **AND** the migrated database has the exact same table and column shape as a
  fresh v12 database

### Requirement: Scope authorisation never crosses profile boundaries
The system SHALL store an independent `Scope` (targets, consented endpoints,
proposals, dismissals, and authorisation signature) per profile. Creating or
duplicating a profile MUST start unsigned (`isAuthorized: false`) and fail
closed until explicitly signed.

#### Scenario: Newly created profile refuses scans until signed
- **GIVEN** an authorised `"default"` profile
- **WHEN** an operator creates a new profile `"Staging"` with seed domain
  `staging.example.com`
- **THEN** `"Staging"` starts with `isAuthorized: false`
- **AND** attempting to assess or scan `"Staging"` is refused until `"Staging"`
  is explicitly authorised

#### Scenario: Duplicating an authorised profile clears authorisation
- **GIVEN** an authorised profile `"Prod"` with seed domains and custom scan
  configuration
- **WHEN** the operator duplicates `"Prod"` as `"Prod Copy"`
- **THEN** `"Prod Copy"` copies seed targets, consented endpoints, and scan
  configuration
- **AND** `"Prod Copy"` has `isAuthorized: false` and empty signer metadata

### Requirement: Each profile governs its own scan configuration
The system SHALL persist a `ScanConfig` per profile (capability toggles,
Vantage assessment profile and discovery options, service reachability probe
profile, and related-domain discovery defaults), SHALL validate invalid profile
values before saving, and SHALL apply the target profile's `ScanConfig` when
running scans for that profile.

#### Scenario: Disabled capabilities are skipped during a profile scan
- **GIVEN** an authorised profile configured with `enableServiceProbe: false`
  and `enableEmailPosture: false`
- **WHEN** a scan runs for that profile
- **THEN** service probing and email-posture scanning do not execute for that
  run while enabled capabilities execute normally

#### Scenario: Invalid scan configuration values are rejected
- **GIVEN** a create or update profile request specifying an unrecognised
  Vantage assessment profile or service probe profile
- **WHEN** the request is submitted
- **THEN** the engine rejects the request with a validation error and persists
  nothing

### Requirement: Erasure and deletion are strictly bounded to the target profile
The system SHALL restrict `EraseDiscoveredData` to the target profile only,
preserving its scope and configuration and leaving all other profiles
untouched. Deleting a profile SHALL atomically remove that profile and all of
its estate data, and MUST refuse to delete the last remaining profile.

#### Scenario: Erasing discovered data in one profile preserves other profiles
- **GIVEN** profiles `alpha` and `beta` both containing assets, findings,
  email postures, and scan runs
- **WHEN** discovered data is erased for `alpha`
- **THEN** `alpha` has no assets, findings, email postures, or scan runs left,
  while its scope authorisation and scan configuration remain intact
- **AND** all assets, findings, email postures, and scan runs in `beta` remain
  untouched

#### Scenario: Deleting the last remaining profile is refused
- **GIVEN** a store containing only one profile
- **WHEN** deletion of that profile is requested
- **THEN** the store refuses the deletion with an error and leaves the profile
  intact

### Requirement: Profile operations maintain full deployment parity and fail closed
The system SHALL expose profile management and profile-scoped operations across
both Wails IPC and HTTP transports with parity enforced by automated tests.
HTTP requests specifying an explicit `X-Trawl-Profile` header or `profile`
query parameter naming an unknown profile MUST fail closed with HTTP `404`.

#### Scenario: Explicit unknown profile fails closed over HTTP
- **GIVEN** a running `trawl server`
- **WHEN** a client sends `GET /api/v1/assets` with `X-Trawl-Profile: nonexistent`
- **THEN** the server responds with HTTP `404 Not Found` and returns no assets

#### Scenario: Switching UI profile during an in-flight scan preserves isolation
- **GIVEN** a scan started against profile `alpha`
- **WHEN** the operator switches the active UI profile to `beta` before the
  scan finishes
- **THEN** the in-flight scan continues writing only to `alpha`
- **AND** events emitted by that scan carry `profileId: "alpha"` so the `beta`
  view is not overwritten with `alpha`'s data

### Requirement: Dashboard exposes profile switching and management
The Angular dashboard SHALL display the active scan profile in the header with
a switcher to change profiles, and SHALL allow creating, editing, configuring
scan options for, duplicating, and deleting profiles (with in-page confirmation
safe in WKWebView) without leaving the application.

#### Scenario: Switching profiles reloads all estate views for the chosen profile
- **GIVEN** two profiles `alpha` and `beta` with distinct assets and scopes
- **WHEN** the operator selects `beta` in the header profile switcher
- **THEN** the dashboard reloads scope, assets, findings, email postures,
  assessments, secrets, history, and software for `beta`
- **AND** the Profiles & Scope tab identifies `beta` as the profile being
  configured or erased
