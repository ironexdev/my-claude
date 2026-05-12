#!/usr/bin/env bats

load helpers

# stop-notification dispatches to a platform notifier and swallows all errors,
# so the contract is: exit 0, no stdout, regardless of whether the notifier
# is installed. We stub `uname` per test to exercise each branch.

setup() {
  STUB_DIR="$(mktemp -d)"
  PATH="${STUB_DIR}:${PATH}"
  export PATH
}

teardown() {
  rm -rf "${STUB_DIR}"
}

stub_uname() {
  cat >"${STUB_DIR}/uname" <<EOF
#!/usr/bin/env bash
echo "$1"
EOF
  chmod +x "${STUB_DIR}/uname"
}

# Capture which notifier was invoked by stubbing it to touch a marker file.
stub_notifier() {
  local name="$1"
  local marker="$2"
  cat >"${STUB_DIR}/${name}" <<EOF
#!/usr/bin/env bash
touch "${marker}"
EOF
  chmod +x "${STUB_DIR}/${name}"
}

@test "exits 0 on macOS and calls osascript" {
  marker="${STUB_DIR}/called"
  stub_uname "Darwin 23.0.0"
  stub_notifier osascript "$marker"
  run_hook stop-notification '{"hook_event_name":"Stop"}'
  [ "$status" -eq 0 ]
  [ -f "$marker" ]
}

@test "exits 0 on WSL and calls wsl-notify-send.exe" {
  marker="${STUB_DIR}/called"
  stub_uname "Linux 6.6.87.2-microsoft-standard-WSL2"
  stub_notifier wsl-notify-send.exe "$marker"
  run_hook stop-notification '{"hook_event_name":"Stop"}'
  [ "$status" -eq 0 ]
  [ -f "$marker" ]
}

@test "exits 0 on native Linux and calls notify-send" {
  marker="${STUB_DIR}/called"
  stub_uname "Linux 6.6.0-generic"
  stub_notifier notify-send "$marker"
  run_hook stop-notification '{"hook_event_name":"Stop"}'
  [ "$status" -eq 0 ]
  [ -f "$marker" ]
}

@test "exits 0 even when notifier is missing" {
  stub_uname "Linux 6.6.0-generic"
  # no notify-send stub: command will fail, but hook must swallow it
  run_hook stop-notification '{"hook_event_name":"Stop"}'
  [ "$status" -eq 0 ]
}

@test "exits 0 on unknown platform (no branch matches)" {
  stub_uname "FreeBSD 14.0"
  run_hook stop-notification '{"hook_event_name":"Stop"}'
  [ "$status" -eq 0 ]
}

@test "produces no stdout" {
  stub_uname "Linux 6.6.0-generic"
  stub_notifier notify-send "${STUB_DIR}/called"
  run_hook stop-notification '{"hook_event_name":"Stop"}'
  [ -z "$output" ]
}
