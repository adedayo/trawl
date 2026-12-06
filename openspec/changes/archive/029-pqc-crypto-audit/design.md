# Design: 029-pqc-crypto-audit

## Components

1. **Store schema v13** (`pkg/store/crypto.go`, `pkg/store/sqlite/crypto.go`,
   `pkg/store/sqlite/db.go`):
   - Profile-scoped `crypto_observations` and `cbom_imports` tables plus
     `crypto_policy_packs` metadata.
   - Safe additive migration from v12 to v13 preserving full schema parity and
     profile/erase lifecycle semantics.
2. **Engine** (`pkg/cryptoaudit/`):
   - Versioned content-addressed policy packs (`nist-ir-8547`, `cnsa-2.0`,
     `ncsc-uk`) with pure re-evaluation over stored observations.
   - Vantage transport (TLS/STARTTLS/SSH) and DNS (DNSSEC/DKIM) crypto
     observation ingestion + posture regression tracking (`tls_pqc_kex`,
     `ssh_pqc_kex`).
   - CheckMate SDK public-repo crypto scanning (enforcing `ErrAuthenticatedRepo`)
     and CycloneDX 1.6 CBOM import for private repos.
   - Cross-layer correlator linking external wire observations, `AssetSoftware`
     versions (Change 026), and codebase/IaC CBOM assets.
   - Four-state coverage summary and deterministic HNDL-first readiness report.
3. **Core & HTTP/Wails parity**:
   - Extend `pkg/scanner/vantage/reachability.go` with deterministic PQC
     service advisories.
   - Expose crypto audit operations on `pkg/core` and `/api/crypto/...` HTTP
     routes.
