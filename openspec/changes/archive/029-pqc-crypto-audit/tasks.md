# Tasks: 029-pqc-crypto-audit

- [x] Add schema v13 (`crypto_observations`, `cbom_imports`, `crypto_policy_packs`) with profile scoping, erase support, and migration tests
- [x] Implement content-addressed PQC policy packs (`nist-ir-8547`, `cnsa-2.0`, `ncsc-uk`) and pure re-evaluation in `pkg/cryptoaudit`
- [x] Ingest Vantage TLS/STARTTLS/SSH and DNSSEC/DKIM crypto observations with PQC regression detection
- [x] Wire CheckMate `sdk.CryptoScanner` for public repos and CycloneDX 1.6 CBOM import for private repos
- [x] Implement cross-layer correlator (wire + software inventory + codebase) and four-state PQC coverage report
- [x] Add deterministic PQC advisories in `pkg/scanner/vantage/reachability.go` and expose `pkg/core` + `/api/crypto/...` HTTP routes
- [x] Cut tagged releases of `vantage` (`v1.9.0`) and `checkmate` (`v1.10.0`) and bump `trawl/go.mod` pins to remove local `go.work` override
