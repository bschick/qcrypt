#!/usr/bin/env bash
#
# run_e2e.sh — wraps the two-stage Playwright e2e suite (sequential then
# parallel). Optional --loops N repeats the whole suite; exits on the first
# failing iteration.
#
# For --project local it also owns a frozen dev serve (no watch/live-reload) so
# a file save during a run can't trigger a reload that aborts in-flight
# requests; the serve is stopped on exit.
#
# --suite secrets runs the heap secret scans in tests/secrets instead. Locally
# those are served from the optimized test build, because the development build
# keeps destroyed views reachable and the scans would report them as leaks. They
# run in one worker, because parallel heap snapshots exhaust memory on a 6 GiB VM
# and the account tests then time out; pass --workers=N to override.
#
# Usage:
#   run_e2e.sh --project local|prod [--suite e2e|secrets] [--loops N] [extra playwright args...]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

PROJECT=""
SUITE="e2e"
LOOPS=1
PASSTHROUGH=()

while [[ $# -gt 0 ]]; do
   case "$1" in
      --project)
         PROJECT="$2"
         shift 2
         ;;
      --suite)
         SUITE="$2"
         shift 2
         ;;
      --loops)
         LOOPS="$2"
         shift 2
         ;;
      --)
         shift
         ;;
      *)
         PASSTHROUGH+=("$1")
         shift
         ;;
   esac
done

if [[ -z "$PROJECT" ]]; then
   echo "run_e2e.sh: --project local|prod is required" >&2
   exit 2
fi

if [[ "$SUITE" != "e2e" && "$SUITE" != "secrets" ]]; then
   echo "run_e2e.sh: --suite must be e2e or secrets (got: $SUITE)" >&2
   exit 2
fi

if ! [[ "$LOOPS" =~ ^[0-9]+$ ]] || [[ "$LOOPS" -lt 1 ]]; then
   echo "run_e2e.sh: --loops must be a positive integer (got: $LOOPS)" >&2
   exit 2
fi

if [[ "$PROJECT" == "local" ]]; then
   export NODE_EXTRA_CA_CERTS=./apps/web/localssl/qcrypt.pem
fi

SERVE_URL="https://t1.quickcrypt.org:4200"
SERVE_PID=""
# When E2E_SERVE_LOG is set (e.g. CI wants to upload it as an artifact) the
# serve log is written there and kept; otherwise a temp file is used and
# removed on exit.
SERVE_LOG="${E2E_SERVE_LOG:-}"

# Kill a process and every descendant. Portable fallback for platforms without
# setsid/process-group signaling: pgrep -P walks the child tree.
kill_tree() {
   local pid=$1
   local child
   for child in $(pgrep -P "$pid" 2>/dev/null); do
      kill_tree "$child"
   done
   kill "$pid" 2>/dev/null || true
}

# Kill the whole serve tree (nx spawns children), preserving the script's exit
# status so cleanup can't mask a test failure. Prefer the setsid process-group
# kill; fall back to a tree kill where setsid was unavailable at start.
stop_serve() {
   local rc=$?
   if [[ -n "$SERVE_PID" ]]; then
      echo "run_e2e.sh: stopping frozen serve"
      if command -v setsid >/dev/null 2>&1; then
         kill -- -"$SERVE_PID" 2>/dev/null || true
      else
         kill_tree "$SERVE_PID"
      fi
      wait "$SERVE_PID" 2>/dev/null || true
   fi
   if [[ -n "$SERVE_LOG" && -z "${E2E_SERVE_LOG:-}" ]]; then
      rm -f "$SERVE_LOG"
   fi
   return $rc
}
trap stop_serve EXIT

# True if something is already listening on the serve port.
port_in_use() {
   (echo > /dev/tcp/127.0.0.1/4200) >/dev/null 2>&1
}

serve_ready() {
   curl -sk -o /dev/null --max-time 3 "$SERVE_URL"
}

# Start a serve with watch and live-reload off, so a file save during a run
# can't reload the page and abort an in-flight request. setsid isolates it in its
# own process group so stop_serve can take down the whole tree; where setsid is
# absent (e.g. macOS) it runs without it and stop_serve tree-kills instead.
start_frozen_serve() {
   if [[ -z "$SERVE_LOG" ]]; then
      SERVE_LOG="$(mktemp -t run_e2e_serve.XXXXXX.log)"
   fi
   echo "run_e2e.sh: starting frozen serve (no watch, no live-reload); log: $SERVE_LOG"
   local setsid_prefix=""
   if command -v setsid >/dev/null 2>&1; then
      setsid_prefix="setsid"
   fi
   local build_target=()
   if [[ "$SUITE" == "secrets" ]]; then
      build_target=(--buildTarget=web:build:test)
   fi
   $setsid_prefix pnpm exec nx serve web ${build_target[@]+"${build_target[@]}"} \
      --hmr false --live-reload false --watch false \
      --host 0.0.0.0 --ssl \
      --ssl-cert apps/web/localssl/localhost.crt \
      --ssl-key apps/web/localssl/localhost.key > "$SERVE_LOG" 2>&1 &
   SERVE_PID=$!

   local waited=0
   until serve_ready; do
      if ! kill -0 "$SERVE_PID" 2>/dev/null; then
         echo "run_e2e.sh: frozen serve exited before becoming ready; last log lines:" >&2
         tail -n 20 "$SERVE_LOG" >&2
         exit 1
      fi
      if [[ "$waited" -ge 180 ]]; then
         echo "run_e2e.sh: frozen serve not ready after ${waited}s; last log lines:" >&2
         tail -n 20 "$SERVE_LOG" >&2
         exit 1
      fi
      sleep 3
      waited=$((waited + 3))
   done
   echo "run_e2e.sh: frozen serve ready at $SERVE_URL"
}

if [[ "$PROJECT" == "local" ]]; then
   if port_in_use; then
      echo "run_e2e.sh: port 4200 is already in use; stop the existing server and retry" >&2
      exit 1
   fi
   start_frozen_serve
fi

# Run a Playwright stage. Tolerates "No tests found" by treating it as a
# skip so a grep that only matches the parallel suite doesn't abort the run.
run_stage() {
   local label="$1"
   shift
   local out
   out=$(mktemp)
   set +e
   "$@" 2>&1 | tee "$out"
   local rc=${PIPESTATUS[0]}
   set -e
   if [[ $rc -ne 0 ]] && grep -q "No tests found" "$out"; then
      echo "run_e2e.sh: no tests matched the $label stage; skipping"
      rc=0
   fi
   rm -f "$out"
   return $rc
}

for ((i = 1; i <= LOOPS; i++)); do
   if [[ "$LOOPS" -gt 1 ]]; then
      echo "===== run_e2e.sh: iteration $i of $LOOPS ====="
   fi
   if [[ "$SUITE" == "secrets" ]]; then
      pnpm exec playwright test --config apps/web/playwright.config.ts \
         --project="$PROJECT" --workers=1 apps/web/tests/secrets \
         ${PASSTHROUGH[@]+"${PASSTHROUGH[@]}"}
   else
      run_stage "sequential" \
         pnpm exec playwright test --config apps/web/playwright.config.ts \
         --project="$PROJECT" --workers=1 apps/web/tests/sequential \
         ${PASSTHROUGH[@]+"${PASSTHROUGH[@]}"}
      pnpm exec playwright test --config apps/web/playwright.config.ts \
         --project="$PROJECT" apps/web/tests/parallel \
         --grep-invert "/@fullfuzz/" \
         ${PASSTHROUGH[@]+"${PASSTHROUGH[@]}"}
   fi
done
