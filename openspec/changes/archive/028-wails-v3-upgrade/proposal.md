# Change: 028-wails-v3-upgrade

## Status

**In progress.** Upgrades Trawl's desktop shell from Wails v2 to Wails v3
(`v3.1.0`), replacing `wails.json` and `app/wailsjs/` with `build/config.yml`,
Taskfile-driven builds, `@wailsio/runtime`, and generated v3 TypeScript
bindings while keeping full deployment parity with `trawl server`.

## Why

1. **Toolchain compatibility.** Wails v2's CLI fails on Go 1.27 toolchains with
   `go/packages` export-data mismatches unless manually rebuilt, whereas Wails
   v3 (`v3.1.0`) is the actively maintained release line with native Go 1.26+
   support, proper `ServiceStartup` lifecycle hooks, and npm-packaged
   `@wailsio/runtime`.
2. **Clean service and transport boundaries.** Trawl already isolates all
   desktop IPC behind `TrawlTransport` / `WailsTransport` and holds all engine
   behaviour in `pkg/core`, so moving the desktop shell to Wails v3 affects
   only the thin desktop adapter, build configuration, and packaging pipeline.
3. **Coherent dev and release workflows.** `wails dev`, `wails build`, and
   `wails generate bindings` work directly with the v3 CLI (`build/config.yml`
   and `Taskfile.yml`) without maintaining a parallel v2 CLI installation.

## What Changes

- **Go desktop shell (`go.mod`, `main.go`, `app.go`):** Replace
  `github.com/wailsapp/wails/v2` with `github.com/wailsapp/wails/v3 v3.1.0`,
  migrate `main.go` to `application.New` + `Window.NewWithOptions` +
  `application.NewService`, and migrate `app.go` to `ServiceStartup` +
  `application.Get().Event.Emit`.
- **Wails v3 build configuration (`build/config.yml`, `Taskfile.yml`,
  `build/Taskfile.yml`, `build/{darwin,windows,linux}/Taskfile.yml`):** Replace
  `wails.json` with v3 config targeting `app/` as the frontend directory,
  `build/bin` as the output directory, and `Trawl` as the application binary
  name; update `build/darwin/Info*.plist` and `build/windows/nsis/` for v3.
- **Frontend transport (`app/package.json`, `app/src/app/transport/wails.transport.ts`):**
  Install `@wailsio/runtime@3.1.0`, generate v3 TypeScript bindings into
  `app/bindings/`, update `WailsTransport` to use `@wailsio/runtime` (`Call`,
  `Events`) and detect v3 runtime, remove legacy `app/wailsjs/`, and update
  transport unit tests.
- **Parity, packaging, release & CI:** Update `cmd/trawl/parity_test.go` to
  ignore v3 lifecycle hook `ServiceStartup`, update `scripts/release.sh`,
  `scripts/validate-packaging.sh`, `test.sh`, `.github/workflows/release.yml`,
  `openspec/project.md`, `.github/copilot-instructions.md`, and docs.

## Explicitly Out of Scope

- **Mobile (iOS/Android) builds.** Trawl targets macOS, Windows, and Linux
  desktops plus headless container server deployments.
- **Changes to `pkg/core`, `pkg/store`, `pkg/service`, or `cmd/trawl` API
  behaviour.** Deployment parity requires identical engine behaviour across
  Wails v3 desktop and HTTP server transports.
