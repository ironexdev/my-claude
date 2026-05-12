#!/usr/bin/env bash

HOOKS_DIR="${BATS_TEST_DIRNAME}/../.claude/hooks"

# Run a hook with the given JSON payload on stdin.
# Usage: run_hook <hook-name> <json>
run_hook() {
  local hook="$1"
  local json="$2"
  run bash -c "printf '%s' \"\$1\" | '${HOOKS_DIR}/${hook}'" _ "$json"
}
