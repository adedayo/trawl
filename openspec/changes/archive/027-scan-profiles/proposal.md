# Change: 027-scan-profiles

## Status

**In progress.** Adds multi-profile attack-surface tracking and per-profile
scan configuration so one Trawl instance can monitor multiple distinct estates
without mixing scope authorisation, assets, findings, history, or scan
behaviour.

## Why

**1. Trawl currently assumes one attack surface per database.**
`assets.value` is globally `UNIQUE`, `email_postures.domain` is a global
`PRIMARY KEY`, and a single `scope_settings` JSON blob in `settings` governs
every scan. An operator tracking more than one estate — separate business
units, subsidiaries, staging versus production, or distinct client engagements
— must either swap `TRAWL_DB_DSN` and restart Trawl, or merge unrelated targets
into one scope and lose separation of authorisation, findings, executive
summaries, regressions, and history.

**2. Different attack surfaces need different scan postures and authorisations.**
One estate may authorise only passive DNS and email-authentication validation
under one signatory, while another estate authorises extended service
reachability probing and external certificate-transparency hostname discovery
under a different signatory. Today those choices are either hardcoded in
`Core.RunScan` or toggled globally.

**3. Authorisation must remain strictly bounded to the estate that granted it.**
Scope enforcement is defence-in-depth (Guardrail 2). Allowing multiple attack
surfaces in one store requires that each profile hold its own fail-closed
authorisation record and that no scan, discovery pass, worker ingest, or wipe
can cross a profile boundary.

## What Changes

- **First-class Scan Profiles.** A `scan_profiles` table storing profile
  identity (`id`, `name`, `description`), per-profile `Scope` (seed domains,
  CIDRs, repos, consented endpoints, proposals, dismissals, and independent
  authorisation signature), and per-profile `ScanConfig` (capability toggles,
  Vantage assessment profile & discovery options, service reachability probe
  profile, and related-domain discovery defaults).
- **Single-database logical isolation (Schema v12).** Keeps one SQLite database
  (`TRAWL_DB_DSN`, Litestream compatibility, shared global reference caches
  for KEV/EPSS/NVD snapshots, `software_lookup_cache`, `range_cache`,
  `signal_registry`, and isolated `calibration_*` experiments) while
  partitioning estate data by `profile_id`.
- **Non-additive migration from v11 to v12.** Rebuilds `assets` to widen
  `UNIQUE(value)` to `UNIQUE(profile_id, value)` and `email_postures` to widen
  `PRIMARY KEY(domain)` to `PRIMARY KEY(profile_id, domain)`; adds `profile_id`
  to `scan_runs`, `scan_summaries`, `finding_events`, and `jobs`; seeds the
  `"default"` profile with any existing `settings['scope_settings']` and assigns
  all pre-existing estate rows to `"default"` with zero data loss.
- **Collision-free cross-profile identities.** Two profiles tracking the same
  domain or repository produce independent `assets`, `findings`,
  `signal_observations`, `email_postures`, `secret_findings`, `asset_software`,
  `candidate_findings`, and `finding_events` rows without colliding on primary
  keys or cross-contaminating executive counts or history.
- **Per-profile scan execution & background isolation.** `Core.RunScan` reads
  the target profile's own `Scope` and `ScanConfig` and captures `profile_id`
  in context at invocation time so switching profiles in the UI while a scan is
  in flight never redirects writes or corrupts another profile.
- **Full transport parity (Change 016).** Profile CRUD, duplication (always
  starting unsigned), active-profile preference, and per-request profile
  selection (`X-Trawl-Profile` header / `?profile=` query parameter with
  fail-closed `404` on unknown IDs) across both HTTP (`cmd/trawl`) and Wails
  IPC (`app.go`), plus worker job/ingest `profileId` propagation.
- **Dashboard Profile Switcher and Management UI.** Header profile selector
  showing the active profile, authorisation state, and quick estate counts,
  plus profile creation, editing, scan-configuration controls, duplication, and
  in-page-confirmed deletion inside the Profiles & Scope tab.

## Explicitly Out of Scope

- **Cross-profile aggregated executive rollups.** Each view renders the
  selected profile cleanly; a multi-profile "portfolio of portfolios" executive
  rollup is deferred to Change 012 / future work.
- **Per-profile RBAC or multi-user authentication.** The server retains its
  existing single bearer-token auth model (Change 016).
- **Separate SQLite database files per profile.** Explicitly declined in favour
  of logical partitioning in one database so single-DSN deployments, Litestream
  replication, and shared KEV/EPSS/NVD/range caches remain intact.
- **Per-profile cron schedules.** Scheduled execution remains driven by
  external schedulers / workers passing `profileId` (Change 005).

## Impact

- **Schema:** Version 11 → 12. First non-additive migration in `pkg/store/sqlite`,
  using a versioned step inside the transactional `migrate()` flow with
  `PRAGMA foreign_key_check` verification and extended frozen-schema parity
  testing.
- **Feeds:** Global KEV/EPSS/NVD snapshots remain shared; applying a feed
  snapshot re-evaluates findings and candidates across all profiles so no
  inactive profile retains stale priorities.
- **Erasure:** `EraseDiscoveredData` wipes only the requested profile's
  discovered data while preserving its scope/config and leaving all other
  profiles untouched.
- **Parity:** Every new Wails binding has a matching HTTP route asserted by
  `TestEveryWailsMethodHasAnHTTPRoute`.

## Decisions Recorded Here

1. **Single SQLite database with `profile_id` partitioning over DB-per-profile.**
   Preserves `TRAWL_DB_DSN`, Litestream replication, `:memory:` tests, shared
   KEV/EPSS/NVD/range caches, instant profile switching, and future Postgres /
   LibSQL parity.
2. **A Scan Profile unifies estate scope AND scan configuration.** Operators
   manage one coherent unit per attack surface (targets, authorisation,
   capability toggles, Vantage profile, service probe depth) rather than
   pairing two separate concepts.
3. **Fail-closed authorisation and fail-closed profile resolution.** Creating or
   duplicating a profile always starts unsigned (`isAuthorized: false`). An
   explicit HTTP request naming a non-existent profile ID fails with `404`
   rather than silently falling back to `"default"`.
4. **Profile management lives in the header switcher + Profiles & Scope tab.**
   Keeps top-level navigation compact while putting profile CRUD, scan
   configuration, and scope authorisation in one place where authorisation
   context is unmistakable.
