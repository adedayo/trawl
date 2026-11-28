# Tasks: 028-wails-v3-upgrade

**Complete — archived.** Upgraded Trawl desktop shell, bindings, packaging,
and CI from Wails v2 to Wails v3 (`v3.1.0`).

## Phase 1 — Go module, entrypoint & service bindings

- [x] Upgrade `go.mod` from `github.com/wailsapp/wails/v2` to
      `github.com/wailsapp/wails/v3 v3.1.0` and run `go mod tidy`
      — `go.mod`, `go.sum`
- [x] Migrate `main.go` to `application.New`, `application.NewService`,
      `AssetFileServerFS`, and `Window.NewWithOptions`
      — `main.go`
- [x] Migrate `app.go` to `ServiceStartup(ctx, options)` and Wails v3
      `Event.Emit`, keeping all bound methods forwarding to `pkg/core`
      — `app.go`
- [x] Update `cmd/trawl/parity_test.go` to skip Wails v3 lifecycle hooks
      (`ServiceStartup`, `ServiceShutdown`) while preserving strict parity checks
      — `cmd/trawl/parity_test.go` (`TestEveryWailsMethodHasAnHTTPRoute`, `TestTransportsHoldNoBehaviour`)

## Phase 2 — Wails v3 build config & platform assets

- [x] Add `build/config.yml`, `Taskfile.yml`, `build/Taskfile.yml`, and
      `build/{darwin,windows,linux}/Taskfile.yml` configured for `app/` and
      `build/bin/Trawl`
      — `Taskfile.yml`, `build/config.yml`, `build/Taskfile.yml`,
      `build/{darwin,windows,linux}/Taskfile.yml`
- [x] Update `build/darwin/Info.plist`, `build/darwin/Info.dev.plist`,
      `build/darwin/icons.icns`, and `build/windows/nsis/project.nsi` for
      Wails v3 (`com.adedayo.trawl`), and remove obsolete `wails.json` and
      `build/windows/installer/`
      — `build/darwin/{Info.plist,Info.dev.plist,icons.icns}`,
      `build/windows/nsis/{project.nsi,wails_tools.nsh}`

## Phase 3 — Frontend runtime, bindings & tests

- [x] Install `@wailsio/runtime@3.1.0` in `app/package.json`
      — `app/package.json`, `app/package-lock.json`
- [x] Generate Wails v3 TypeScript bindings into `app/bindings/` and remove
      legacy `app/wailsjs/`
      — `app/bindings/` (1 service, 46 methods, 14 enums, 50 models)
- [x] Update `app/src/app/transport/wails.transport.ts` to use `@wailsio/runtime`
      (`Call.ByName`, `Events.On` unwrapping `event.data`) and v3 detection
      — `app/src/app/transport/wails.transport.ts`
- [x] Update transport unit tests (`findings-transport.spec.ts`,
      `profiles-transport.spec.ts`) for `@wailsio/runtime`
      — `app/src/app/transport/{findings,profiles}-transport.spec.ts`

## Phase 4 — Release scripts, packaging validation, CI & docs

- [x] Update `scripts/release.sh`, `scripts/validate-packaging.sh`, `test.sh`,
      `.gitignore`, and `.github/workflows/release.yml` for Wails v3
      — `scripts/release.sh`, `scripts/validate-packaging.sh`, `test.sh`,
      `.gitignore`, `.github/workflows/release.yml`
- [x] Update `build/README.md`, `docs/development.md`, `openspec/project.md`,
      `openspec/STATUS.md`, and `.github/copilot-instructions.md`
      — updated in lockstep with the v3 migration

## Phase 5 — Verification

- [x] Verify `wails generate bindings -d app/bindings -ts -i`,
      `wails task package` (`build/bin/Trawl.app` signed & verified with
      `com.adedayo.trawl`), `wails build DEV=true`, `go test -race ./...`,
      `./scripts/validate-packaging.sh`, `go run ./cmd/specledger --check`,
      `go run ./cmd/prosecheck`, `npm --prefix app run typecheck`,
      `npm --prefix app run test:ci`, and `npm --prefix app run build`
