# Tasks: 027-scan-profiles

**Complete — archived.** Multi-profile attack-surface tracking and per-profile
scan configuration across SQLite storage, core services, HTTP & Wails
transports, and the Angular dashboard.

**Depends on** 018 (schema migration durability), 016 (deployment parity), and
025 (findings history & run ledger).

## Phase 1 — Store types, context scoping & Schema v12 migration

- [x] Define `ScanProfile`, `ScanConfig`, `DefaultScanConfig`, `ProfileSummary`,
      `DefaultProfileID`, `WithProfile` / `ProfileFrom` / `WithAllProfiles`,
      `ScopedAssetID`, `ScopedSecretFindingID`, and `ProfileStore` in
      `pkg/store/profiles.go` and embed `ProfileStore` in `pkg/store/store.go`
      — `pkg/store/profiles.go`, `pkg/store/store.go`
- [x] Bump `schemaVersion` from `11` to `12` in `pkg/store/sqlite/db.go`; add
      `scan_profiles` table, transactional v12 migration rebuilding `assets`
      (`UNIQUE(profile_id, value)`) and `email_postures`
      (`PRIMARY KEY(profile_id, domain)`), adding `profile_id` to `scan_runs`,
      `scan_summaries`, `finding_events`, and `jobs`, verifying foreign keys,
      and seeding `"default"` from existing `settings['scope_settings']`
      — `pkg/store/sqlite/db.go` (`schemaVersion = 12`, `migrateToV12`, `verifyForeignKeys`)
- [x] Implement `ProfileStore` CRUD and summary queries in
      `pkg/store/sqlite/profiles.go` (including atomic cascade delete and
      refusal to delete the last remaining profile)
      — `pkg/store/sqlite/profiles.go`
- [x] Scope all estate queries and writes in `pkg/store/sqlite/` by
      `store.ProfileFrom(ctx)` (assets, findings, secret findings, posture &
      regressions, email postures, signals & coverage & runs, services &
      exposure history, attribution & provenance, software & candidate
      findings, history events/runs/summaries, jobs, and `EraseDiscoveredData`)
      — `pkg/store/sqlite/{assets,findings,secret_findings,posture,signals,services,contact,attribution,software,history,jobs,db}.go`
- [x] Extend `TestAMigratedDatabaseHasTheSameShapeAsAFreshOne` and add
      `pkg/store/sqlite/profiles_test.go` covering v11→v12 data/scope
      migration, cross-profile isolation for identical domains & repos,
      profile-bounded erasure, and last-profile deletion refusal
      — `pkg/store/sqlite/migration_test.go`, `pkg/store/sqlite/profiles_test.go`
      (`TestScanProfiles_CrossProfileIsolationSameDomainAndRepo`,
      `TestScanProfiles_DeleteAndConstraints`,
      `TestMigrationToV12PreservesLegacyScopeAndAllowsCrossProfileOverlap`)

## Phase 2 — Core, services, scanners & events

- [x] Add `ProfileID` field and `EventProfileUpdated` to `pkg/event/bus.go`
      — `pkg/event/bus.go`
- [x] Implement profile management in `pkg/core/profiles.go` (`Profiles`,
      `Profile`, `CreateProfile`, `UpdateProfile`, `DuplicateProfile`,
      `DeleteProfile`, `ActiveProfileID`, `SetActiveProfileID`) with fail-closed
      unsigned creation/duplication and `ScanConfig` validation
      — `pkg/core/profiles.go`
- [x] Migrate `Core.Scope` / `Core.SaveScope` to read/write the context
      profile's `scope_json`, and update `Core.RunScan` to apply the profile's
      `ScanConfig` (capability toggles, Vantage profile & options, service probe
      profile)
      — `pkg/core/core.go`, `pkg/core/scanoutcome.go`
- [x] Scope `AssessmentService`, `EmailScannerService`, `NetworkScanner`,
      `SecretScanner`, `CandidateLookupService`, and `CorrelateIngest` to emit
      profile-scoped asset/secret IDs and honour the context profile, while
      `FeedIngestService` evaluates global feed snapshots across all profiles
      — `pkg/service/feed_ingest.go`, `pkg/scanner/network.go`,
      `pkg/scanner/secrets.go`, `pkg/scanner/vantage/adapter.go`, `pkg/core/ingest.go`
- [x] Add Go unit tests in `pkg/core/profiles_test.go` covering fail-closed
      unsigned new/duplicated profiles, `ScanConfig` capability toggles and
      validation, cross-profile scan isolation, and global feed evaluation
      — `pkg/core/profiles_test.go`

## Phase 3 — Transport parity (HTTP server, Wails bindings & workers)

- [x] Add `/api/v1/profiles` CRUD, duplicate, and active endpoints plus
      `withProfile` middleware (`X-Trawl-Profile` / `?profile=` with fail-closed
      `404` on unknown IDs) and worker job/ingest `profileId` support in
      `cmd/trawl/server.go`
      — `cmd/trawl/server.go`, `cmd/trawl/stream.go`
- [x] Add profile-bound methods and thread-safe active profile state to
      `app.go` (capturing `profileID` before launching async scans) and update
      `cmd/trawl/parity_test.go`
      — `app.go`, `cmd/trawl/parity_test.go`, regenerated `app/wailsjs/go/`
- [x] Add HTTP transport tests in `cmd/trawl/profiles_http_test.go` verifying
      CRUD, fail-closed `404` on unknown `X-Trawl-Profile`, auth gating on
      mutations, and profile isolation over REST
      — `cmd/trawl/profiles_http_test.go` (`TestHTTPProfiles_CRUDIsolationAndFailClosed404`)

## Phase 4 — Angular dashboard UX & frontend tests

- [x] Add profile types and methods to `app/src/app/models/types.ts`,
      `app/src/app/transport/trawl-transport.ts`, `wails.transport.ts`, and
      `http.transport.ts` (sending `X-Trawl-Profile` on all HTTP requests)
      — `app/src/app/transport/{trawl-transport,wails.transport,http.transport}.ts`
- [x] Add profile signals, switching, CRUD actions, and profile-aware event
      handling in `app/src/app/wails-ipc.service.ts`
      — `app/src/app/wails-ipc.service.ts`, `app/src/app/app.ts`
- [x] Add compact profile switcher to `HeaderComponent` (`header.ts` /
      `header.html`) and profile management + `ScanConfig` editor + active
      profile scoping banners to `ScopeComponent` (`scope.ts` / `scope.html`)
      — `app/src/app/components/layout/header/header.{ts,html}`,
      `app/src/app/components/tabs/scope/scope.{ts,html}`
- [x] Add Vitest unit tests covering profile switching, `X-Trawl-Profile`
      header propagation, event filtering across profiles, and profile UI flows
      — `app/src/app/transport/profiles-transport.spec.ts`,
      `app/src/app/wails-ipc.service.spec.ts`,
      `app/src/app/components/tabs/scope/scope.spec.ts`

## Phase 5 — Verification & ledger

- [x] Run `go build ./...`, `go test ./...`, `gofmt -l pkg cmd jobs`,
      `go vet ./...`, `go run ./cmd/specledger --check`,
      `npm --prefix app run typecheck`, and `npm --prefix app run test:ci`
      — all passing, including `pkg/scanner/vantage`
      `TestUnmappedSignalsAreRetained` (asserting provenance against the live
      resolved `libraryVersion()` rather than hardcoding `1.0.0`)
- [x] End-to-end verification in the live embedded dashboard (`trawl server`
      at `http://127.0.0.1:8088` via integrated browser) creating multiple
      profiles (`Default`, `Subsidiary EU`, `Default (Copy)`), verifying
      fail-closed unsigned creation and duplication, saving per-profile
      `ScanConfig`, switching via header dropdown and profile cards with full
      scope/config isolation, deleting with in-page confirmation, and verifying
      desktop Wails binary compilation (`go build -tags "desktop,production"`)
