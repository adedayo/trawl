# OpenSpec Proposal: 029-pqc-crypto-audit

**Status:** In Progress
**Capabilities:** `pqc-crypto-audit` (new), `vantage-service-reachability`, `software-inventory`
**Type:** Feature

## Goal

Unify Post-Quantum Cryptography (PQC) readiness auditing in Trawl across
external transport and DNS observations (via embedded Vantage), public
repository codebase inventories (via embedded CheckMate SDK), and private
repository CycloneDX 1.6 CBOM imports, with cross-layer correlation against
Trawl's software inventory (Change 026), longitudinal PQC regression tracking,
four-state coverage accounting, and versioned content-addressed policy packs.

## Guardrails

1. **Preserve external/unauthenticated scope.** Trawl never accepts repository
   credentials; private codebases enter via explicit CycloneDX 1.6 CBOM import.
2. **Four-state coverage.** Unprobed ports, failed handshakes, or unimported
   private codebases never read as PQC-ready (`ok` / `not_found` /
   `not_checked` / `check_failed`).
3. **Deterministic evaluation, no opaque composite scores.** Every finding and
   priority derives purely from observed evidence and a named, content-addressed
   policy pack (`nist-ir-8547`, `cnsa-2.0`, `ncsc-uk`).
4. **Regression separation.** Transport downgrades (e.g. `X25519MLKEM768` to
   `X25519`) raise confirmed regressions; policy-pack switches record baselines
   without emitting false estate regressions.
