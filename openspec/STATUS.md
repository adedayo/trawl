# Status

What is finished, what is in flight, what has not been started, and what is
real work that no change currently owns.

The per-change counts in the tables below are maintained by
`go run ./cmd/specledger`, which reads the ledgers and rewrites the numeric
cells. CI runs it with `--check`. Do not edit the counts by hand: counts
maintained by remembering to run something are counts that are wrong, which is
why the shell loop that used to live here was replaced.

The same command reports the structural failures this tree has actually
suffered — a change present under both `changes/` and `changes/archive/`, an
empty ledger, an archived change with open items, a closed ledger still sitting
in the active set, a change nobody indexed here. Those it reports and does not
correct, because each has a right answer only its author knows.

A ticked box means the work landed **or** that a decision not to do it was
recorded in place. Both are conclusions. An open box means work someone still
intends to do — which is why withdrawn and superseded items are ticked with
their reasoning rather than left to accumulate as phantom backlog.

---

## Archived — closed

| Change | Outcome |
|---|---|
| `002-susceptibility-scoring-integration` | **Superseded by 009.** Single-pass band lookup cannot say which evidence moved a number. Two constraints it got right are carried forward. |
| `003-go-sqlite-engine` | Complete. Store, event bus, removal of the previous datastore. |
| `004-desktop-wails-packaging` | Complete. The three scanner runners were **withdrawn**, not deferred. |
| `015-spec-datastore-hygiene` | Complete. Specification repair after 003, plus the CI guard that stops it recurring. |
| `017-email-posture-surface` | Complete. The four-state posture is rendered, and coverage is computed once, in Go, at the serialisation boundary. Phase 7 was added during implementation: displaying the advisories exposed a defect in them, in that a finding drawn from a set named the set and not the member. **Not retrospective** — observations stored before it carry no `detail` until their domain is re-scanned. |
| `019-vulnerability-feed-ingestion` | Complete. KEV, EPSS (plain or gzipped) and referenced-CVE NVD lookups are stored as content-addressed snapshots; failed refreshes record the failure and leave the previous snapshot in force; applying a snapshot recomputes deterministic priority via `ComputeFindingPriority` and raises catalogue regressions; four-state enrichment coverage and snapshot staleness are disclosed at every point of use, with offline file loading and `jobs/feed-ingest` supported. |
| `026-software-inventory-and-candidate-vulnerabilities` | Complete. Structured per-asset software inventory (`asset_software`, `config/software/`), NVD 2.0 `virtualMatchString` lookup with caching, rate pacing and optional API key, unconfirmed candidate findings kept apart from confirmed exposure, referenced-only KEV/EPSS enrichment, candidate narrative with distribution backport caveat and lint, and unified list/detail/executive/asset software UI. Browser-based deployment verification was deferred in favour of the standalone desktop app. |
| `027-scan-profiles` | Complete. Multi-profile attack-surface tracking and per-profile `ScanConfig` in one SQLite store (schema v12) with transactional non-additive migration rebuilding `assets` and `email_postures`, independent fail-closed scope authorisation, cross-profile global feed evaluation, full Wails & HTTP transport parity (`X-Trawl-Profile` fail-closed 404), and dashboard profile switcher and Profiles & Scope management UI verified end-to-end in the live embedded browser deployment. |
| `028-wails-v3-upgrade` | Complete. Upgraded desktop shell from Wails v2 to Wails v3 (`v3.1.0`), migrating `main.go`/`app.go` to `application.New`/`ServiceStartup`/`Event.Emit`, replacing `wails.json` and `app/wailsjs/` with `build/config.yml`, `Taskfile.yml`, `@wailsio/runtime@3.1.0`, and generated `app/bindings/`, and updating packaging validation, release scripts, CI workflows, and docs; verified `wails task package` produces a signed `build/bin/Trawl.app` (`com.adedayo.trawl`). |
| `029-pqc-crypto-audit` | Complete. Schema v13 (`crypto_observations`, `cbom_imports`), content-addressed PQC policy packs (`nist-ir-8547`, `cnsa-2.0`, `ncsc-uk`), Vantage `v1.9.0` TLS/STARTTLS/SSH/DNS PQC ingestion with regression tracking, CheckMate `v1.10.0` SDK public-repo scanning and private CycloneDX 1.6 CBOM import, cross-layer software/codebase correlation, four-state PQC coverage, `GET /api/v1/capabilities` agent manifest, full HTTP/Wails parity, and website/docs updates. |

## Active — substantially delivered

| Change | Open | Done | What is left |
|---|---:|---:|---|
| `018-schema-migration-durability` | 1 | 12 | Phases 1–3 landed. The store now records its shape in `PRAGMA user_version`, refuses a database written by a newer build with a message naming both formats, and states the mechanism's limits and the decision not to adopt a framework in `db.go` beside it. `TestAMigratedDatabaseHasTheSameShapeAsAFreshOne` compares a database brought forward from a **frozen** historical schema against a fresh one — verified by adding a column without its migration entry and watching it fail. Postures predating the four-state widening now read *rescan needed* rather than *0/7 assessed*. What remains is the release note. |
| `022-spec-lifecycle-automation` | 8 | 15 | Phase 1 landed: `cmd/specledger` generates these counts and reports the structural failures this tree has actually suffered. What remains is promoting accepted requirements into `openspec/specs/`, so that what is in force can be read without reconstructing it from the changelog, and a requirement-shape check for the scenario rule `config.yaml` states and nothing enforces. |
| `023-spartan-ui-adoption` | 14 | 6 | **Settles the oldest open decision in the project.** Adopted, not declined — the deciding factor is that focus management, `aria-*` wiring and focus trapping are what nobody hand-writes correctly, and 012's workbench will need overlays and data tables. Dependencies are installed and the suite is unchanged by them; no surface has been migrated yet. Sequence with 014's accessibility work or every surface's assertions get written twice. |
| `024-vantage-service-reachability` | 11 | 24 | Phases 0-4 and the structured TLS migration in Phase 5 have landed: Vantage service reachability observations populate exposure history and hand off directly into Change 007's contact-prior factor computation, with `TestNoAssessmentPathCanWriteAContactPosterior` enforcing prior/posterior separation. What remains is the raw-SYN benchmark comparison and external TCPScan/TLSAudit repository deprecation housekeeping. |
| `007-contact-probability` | 2 | 41 | **The keystone: supplies P(contact).** Phases 0-6 and Phase 4a's calibration infrastructure have landed: reviewed literature priors (`ambient-rate-evidence.md`), pure factor computation (`R`, `D`, `B`, `λ_ambient`), `ComputeContactEstimate` with 90% intervals, calibration labels and four-state coverage, heterogeneous instance aggregation with confirmed remediation residuals, required CI guardrails (`TestSignalRegistrySingleStageConsumption`, `TestNoAssessmentPathCanWriteAContactPosterior`), and the per-asset contact prior panel with one-step factor-removal what-if recomputation. Only the two deliberately deferred live-sensor Phase 4a operational items remain open. |
| `006-vantage-integration` | 1 | 70 | Phases 0–9 complete, and the commits are published — `go.mod` pins `vantage v1.8.0` with no `replace`, mapping all 86 catalogue identifiers (including `dangle`), `target-addresses` egress, multi-source `Observation.Discovery` inventory ingestion, and opt-in `ProbeAddresses` operator triggers. What remains is the single-run demonstration of the exit criteria, which is not a test but an observation against an authorised domain from one compiled artefact. Phase 9's gap analysis inverted the phase — the superseded code was not working code but a placeholder that reported its own failures as answers. **Rendering the four-state email posture was Change 017, which has landed and is archived**; the engine distinguishes a gap from an outage, and the view now shows the difference. |
| `016-deployment-parity` | 6 | 44 | Transport-parity assertion, the read-API authorisation model, cross-distribution documentation. Two items — a networked store and a cross-instance bus — are honestly labelled as what horizontal scaling would require, not as work in progress. |
| `013-distribution-and-release` | 3 | 33 | Three verification steps, all needing a **clean machine and a real workflow run**. Nothing here can be verified from a development machine, which is why it is still open. |
| `014-operator-dashboard` | 4 | 28 | Colour contrast in a real browser (jsdom cannot compute a ratio); attribution-refresh suppression, **now unblocked** — 006 Phase 8 landed it as `network_attribution`; two read-model checks. |
| `005-cloud-continuous-easm` | 6 | 13 | Background cron runner, remote-server configuration for the desktop app, Compose/Litestream setup. Its 006 Phase 9 gate has lifted. |
| `001-initial-build` | 20 | 36 | Reconciled 30 Aug 2026 against the code. Its remaining items are mostly tracked by later changes; what nothing tracks is listed under *Unclaimed work* below. Holds the **live capability specs**, so it is not archivable when its ledger closes. |

## Active — not started

| Change | Open | Notes |
|---|---:|---|
| `020-alerting-and-delivery` | 19 | Specified now, **deliberately unscheduled** — it earns its keep approaching production use. Written early because dedup identity and coverage-in-the-alert are cheap to honour while surfaces are being built and expensive to retrofit once several have grown their own notification paths. |
| `021-ai-annotation-and-triage` | 20 | Not scheduled; the product is complete without it. Phase 0 is worth doing early regardless: **014's "annotation labelled advisory and subordinate" currently passes because there is no annotation**, which is indistinguishable in CI from passing because it holds. |
| `025-findings-history-and-explanation` |  2 | Implemented and uncommitted, with the browser check still open. Append-only finding history with stable identity, resolution that respects coverage, drill-down, and a deterministic executive narrative. **Phase 1 fixed a live defect:** nothing resolved a signal observation, so a fixed email-authentication weakness kept counting the domain as deficient until the data was erased. Phase 6 persists the CISA catalogue, records when each feed was last refreshed, and fetches EPSS only for the CVEs on stored findings. |
| `008-risk-model-packs` | 15 | Versioned, signed, source-cited parameters. |
| `009-exploit-probability-engine` | 44 | Absorbs the archived 002. |
| `010-scenario-loss-model` | 32 | |
| `011-control-portfolio-roi` | 44 | |
| `012-executive-workbench` | 37 | Depends on 008–011. Until those land, **no view may state a monetary value or a probability of compromise** — enforced by the boundary test in `executive.spec.ts`, in CI rather than by review. |

---

## Unclaimed work

Real gaps that no change currently owns. Listed here because they were
invisible inside a ledger whose heading reads like history, and an invisible
gap is indistinguishable from a decision not to build something.

The three largest entries that stood here — alerting, feed ingestion, and the
AI layer — now have changes: **019**, **020** and **021**. They are no longer
unclaimed; they are scheduled, deferred and unscheduled respectively, and the
difference between those three is recorded rather than inferred.

**Smaller, well-defined:** incremental repository rescanning via a persisted
`lastScannedSha`; the dashboard toggle for `secretVerificationEnabled`; secret
findings wired into posture regression; the same-day redeployment runbook and
its rehearsal; the Playwright e2e suite, which is the same task as finishing
accessibility coverage including colour contrast.

## Open decisions

**There is no `openspec/specs/` tree.** Every requirement lives under
`changes/`, so *proposed* versus *in force* depends on knowing which change
shipped. The CI guard handles either layout, but the accepted requirements
should eventually be promoted into a live spec tree, so that reading the
requirements does not mean reading the changelog. **Now Change 022 Phase 2**,
so this is a scheduled task rather than an open question.

The spartan/ui question that stood here since 001 has been decided: **adopt**,
under Change 023, with the reasoning and the accepted cost recorded there.

## Housekeeping note

Archiving is `git mv <change> openspec/changes/archive/`, one change per
commit. If an editor has unsaved buffers open on files in the moved directory,
it will write them back to the old path and silently recreate the directory —
this has happened twice, and also produced two zero-byte ledgers. **After
archiving, run `go run ./cmd/specledger`.** It catches both failures, which is
why it exists; `ls openspec/changes` caught neither, because nobody ran it.
