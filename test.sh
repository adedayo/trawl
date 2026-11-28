#!/usr/bin/env bash
set -euo pipefail

# Trawl — local test runner.
#
# This mirrors .github/workflows/ci.yml step for step, so that a green run here
# means a green run there. If you add a gate to CI, add it here too; a local
# check that is weaker than the remote one is worse than no local check,
# because it tells you that you are done when you are not.
#
# Usage:
#   ./test.sh            # everything except the Docker image build
#   ./test.sh --docker   # also build and smoke-test the server image
#   ./test.sh --desktop  # also build the Wails desktop application
#   ./test.sh --quick    # skip the production bundle build (the slow step)

WITH_DOCKER=false
WITH_DESKTOP=false
QUICK=false
for arg in "$@"; do
  case "${arg}" in
    --docker)  WITH_DOCKER=true ;;
    --desktop) WITH_DESKTOP=true ;;
    --quick)   QUICK=true ;;
    -h|--help)
      sed -n '3,15p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown option: ${arg}" >&2; exit 1 ;;
  esac
done

STEP=0
step() {
  STEP=$((STEP + 1))
  echo ""
  echo "──────────────────────────────────────────────────────────────"
  echo "  [${STEP}] $1"
  echo "──────────────────────────────────────────────────────────────"
}

echo "============================================================"
echo "          Trawl — Local Test Runner                        "
echo "============================================================"

# ─── Go engine ────────────────────────────────────────────────────────────────
# ./... is deliberately not used: the root package embeds the built dashboard
# via go:embed, so it cannot compile without a prior Angular build.

step "Go — formatting"
if [ -n "$(gofmt -l ./pkg ./cmd)" ]; then
  echo "The following files are not formatted. Run: gofmt -w ./pkg ./cmd" >&2
  gofmt -l ./pkg ./cmd >&2
  exit 1
fi
echo "✔ gofmt clean"

step "Go — vet"
go vet ./pkg/... ./cmd/...
echo "✔ vet clean"

step "Go — build"
go build ./pkg/... ./cmd/...
echo "✔ engine builds"

# -race is not optional here: the job queue is claimed concurrently by multiple
# workers, and its exclusivity test spawns goroutines to prove it.
step "Go — tests (race detector enabled)"
go test -race -count=1 ./pkg/... ./cmd/...

# ─── Frontend ─────────────────────────────────────────────────────────────────

step "TypeScript — typecheck"
npm run typecheck

step "Frontend — unit tests"
npm test

step "Dependency gate — classifier tests"
npm run test:classifier

# The same check the pre-push hook runs. Having it here too means a dependency
# that becomes vulnerable is reported by the ordinary development loop rather
# than discovered at the moment of pushing, when the intent is to be finished.
step "Dependencies — vulnerability gate"
./scripts/check-vulns.sh

# ─── Specifications ───────────────────────────────────────────────────────────

# The ledger is this project's central argument, and it has twice been broken
# by ordinary housekeeping: a change archived with `git mv` recreated at its
# old path by an editor buffer, and a tasks.md truncated to nothing behind a
# proposal still citing its phases. Neither is visible on inspection.
step "Specifications — ledger reconciliation"
go run ./cmd/specledger --check

# House style: em dashes are for the prose in this repository, not for the
# product. They render unpredictably in terminals and in the plain-text half of
# an email report, and they are awkward enough to type that they drift into
# inconsistency. This checks only strings a user reads, never comments.
step "Prose — em dashes in user-visible text"
go run ./cmd/prosecheck

# ─── Deployment ───────────────────────────────────────────────────────────────

step "Compose — manifest validation"
docker compose -f deploy/compose/docker-compose.yml config -q
docker compose -f deploy/compose/docker-compose.dev.yml config -q
echo "✔ compose manifests valid"

# Packaging defects are invisible locally, invisible in CI, and discovered by a
# user on a platform nobody here owns, hours after a tag was pushed. The cheap
# subset of those checks is worth running on every commit rather than only at
# release time.
step "Packaging — manifest validation"
./scripts/validate-packaging.sh

if [ "${QUICK}" = false ]; then
  step "Angular — production bundle"
  npm run build > /dev/null
  echo "✔ production bundle builds"
else
  echo ""
  echo "  (skipping production bundle build — --quick)"
fi

if [ "${WITH_DOCKER}" = true ]; then
  step "Server image — build and smoke test"
  docker build -q -f deploy/compose/Dockerfile.server -t trawl-server:local . > /dev/null
  docker rm -f trawl-local > /dev/null 2>&1 || true
  docker run -d --name trawl-local -p 8099:8080 trawl-server:local > /dev/null
  trap 'docker rm -f trawl-local > /dev/null 2>&1 || true' EXIT

  HEALTHY=false
  for _ in $(seq 1 30); do
    if curl -sf http://127.0.0.1:8099/healthz > /dev/null; then HEALTHY=true; break; fi
    sleep 1
  done

  if [ "${HEALTHY}" = false ]; then
    echo "FAIL: server did not become healthy within 30s" >&2
    docker logs trawl-local >&2
    exit 1
  fi

  # Round-trip a job through the queue: enqueue, claim, then confirm the queue
  # reports empty rather than erroring.
  curl -sf -X POST http://127.0.0.1:8099/api/jobs \
    -H 'Content-Type: application/json' \
    -d '{"type":"scan","targets":["example.com"]}' > /dev/null
  CLAIMED=$(curl -sf "http://127.0.0.1:8099/api/jobs/pop?type=scan")
  echo "${CLAIMED}" | grep -q '"status":"running"' \
    || { echo "FAIL: claimed job was not marked running: ${CLAIMED}" >&2; exit 1; }
  EMPTY=$(curl -sf "http://127.0.0.1:8099/api/jobs/pop?type=scan")
  [ "${EMPTY}" = "{}" ] \
    || { echo "FAIL: drained queue returned '${EMPTY}', expected {}" >&2; exit 1; }

  echo "✔ server image healthy; job round-trips through the queue"
else
  echo ""
  echo "  (skipping server image build — pass --docker to include it)"
fi

if [ "${WITH_DESKTOP}" = true ]; then
  step "Wails v3 — desktop application build"
  export PATH="${PATH}:$(go env GOPATH)/bin"
  WAILS_BIN="$(command -v wails3 || command -v wails || true)"
  if [ -z "${WAILS_BIN}" ]; then
    echo "FAIL: Wails v3 CLI not found. Install with:" >&2
    echo "  go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0" >&2
    exit 1
  fi
  "${WAILS_BIN}" build > /dev/null
  echo "✔ desktop application builds"

  # Regenerated bindings that differ from the committed ones mean the frontend
  # is calling a backend surface that no longer matches. Catch it here rather
  # than as a runtime "method not found" in the packaged app.
  if ! git diff --quiet -- app/bindings; then
    echo "FAIL: Wails v3 bindings in app/bindings are stale — commit the regenerated files:" >&2
    git diff --stat -- app/bindings >&2
    exit 1
  fi
  echo "✔ committed Wails v3 bindings match the bound Go methods"
else
  echo ""
  echo "  (skipping desktop build — pass --desktop to include it)"
fi

echo ""
echo "============================================================"
echo "  ✔ ALL CHECKS PASSED — READY TO COMMIT"
echo "============================================================"
