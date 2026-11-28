# Capability: desktop-wails-v3

## Purpose

Deliver the Trawl desktop application on Wails v3 (`v3.1.0`) while preserving
strict deployment parity with `trawl server`, single-binary asset embedding,
and deterministic packaging validation.

## ADDED Requirements

### Requirement: Desktop shell runs on Wails v3 with identical core parity
The system SHALL bind `App` as a Wails v3 service (`application.NewService`)
serving the embedded Angular bundle and forwarding every desktop operation to
`pkg/core`, with every bound service method (excluding Wails lifecycle hooks
`ServiceStartup`/`ServiceShutdown`) matched to an HTTP route by automated
parity testing.

#### Scenario: Parity and boundary tests hold under Wails v3
- **GIVEN** `App` implements `ServiceStartup` and exposes all bound methods
- **WHEN** `go test ./cmd/trawl` runs
- **THEN** `TestEveryWailsMethodHasAnHTTPRoute` and
  `TestTransportsHoldNoBehaviour` pass without excluding any feature method

### Requirement: Frontend WailsTransport speaks Wails v3 runtime
The Angular `WailsTransport` SHALL detect the Wails v3 desktop runtime,
invoke bound `main.App` service methods through `@wailsio/runtime`, and unwrap
Wails v3 event envelopes (`WailsEvent.data`) so components receive identical
payloads across Wails v3 desktop and HTTP SSE transports.

#### Scenario: Wails v3 event unwrapping preserves payload parity
- **GIVEN** a subscriber registered with `WailsTransport.on('scan:progress', fn)`
- **WHEN** Wails v3 emits a `WailsEvent` with `{ name: 'scan:progress', data: payload }`
- **THEN** `fn` receives `payload` directly, matching `HttpTransport`

### Requirement: Build, packaging and release scripts use Wails v3 configuration
The repository SHALL define desktop metadata and build tasks in
`build/config.yml` and `Taskfile.yml`, SHALL validate packaging coherence
against `build/config.yml`, and SHALL build a valid macOS `.app` bundle via
the Wails v3 CLI.

#### Scenario: Packaging validation succeeds against Wails v3 config
- **GIVEN** `build/config.yml`, `build/darwin/Info*.plist`,
  `build/windows/nsis/project.nsi`, and `packaging/linux/nfpm.yaml`
- **WHEN** `./scripts/validate-packaging.sh` runs
- **THEN** all manifest, bundle-identifier, and binary-name checks pass
