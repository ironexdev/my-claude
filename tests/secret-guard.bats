#!/usr/bin/env bats

load helpers

# --- file_path: deny --------------------------------------------------------

@test "denies Write to .env" {
  run_hook secret-guard '{"tool_input":{"file_path":".env"}}'
  [ "$status" -eq 2 ]
  [[ "$stderr" == *"sensitive file path"* ]] || [[ "$output" == *"sensitive file path"* ]]
}

@test "denies Write to .env.local" {
  run_hook secret-guard '{"tool_input":{"file_path":".env.local"}}'
  [ "$status" -eq 2 ]
}

@test "denies Write to .env.production" {
  run_hook secret-guard '{"tool_input":{"file_path":"path/to/.env.production"}}'
  [ "$status" -eq 2 ]
}

@test "denies Write to secrets/foo.yml" {
  run_hook secret-guard '{"tool_input":{"file_path":"secrets/foo.yml"}}'
  [ "$status" -eq 2 ]
}

@test "denies Write to .vault-pass" {
  run_hook secret-guard '{"tool_input":{"file_path":".vault-pass"}}'
  [ "$status" -eq 2 ]
}

@test "denies Write to vault.yml" {
  run_hook secret-guard '{"tool_input":{"file_path":"vault.yml"}}'
  [ "$status" -eq 2 ]
}

@test "denies Write to .envrc" {
  run_hook secret-guard '{"tool_input":{"file_path":".envrc"}}'
  [ "$status" -eq 2 ]
}

@test "denies Write to app/etc/env.php" {
  run_hook secret-guard '{"tool_input":{"file_path":"app/etc/env.php"}}'
  [ "$status" -eq 2 ]
}

@test "denies Write to auth.json" {
  run_hook secret-guard '{"tool_input":{"file_path":"auth.json"}}'
  [ "$status" -eq 2 ]
}

@test "denies NotebookEdit on .env via notebook_path" {
  run_hook secret-guard '{"tool_input":{"notebook_path":".env"}}'
  [ "$status" -eq 2 ]
}

# --- file_path: allow -------------------------------------------------------

@test "allows Write to .env.example" {
  run_hook secret-guard '{"tool_input":{"file_path":".env.example"}}'
  [ "$status" -eq 0 ]
}

@test "allows Write to bare secrets/ dir" {
  run_hook secret-guard '{"tool_input":{"file_path":"secrets/"}}'
  [ "$status" -eq 0 ]
}

@test "allows Write to unrelated file" {
  run_hook secret-guard '{"tool_input":{"file_path":"src/index.ts"}}'
  [ "$status" -eq 0 ]
}

@test "allows empty payload" {
  run_hook secret-guard '{}'
  [ "$status" -eq 0 ]
}

# --- Bash: sensitive paths --------------------------------------------------

@test "denies Bash cat .env" {
  run_hook secret-guard '{"tool_input":{"command":"cat .env"}}'
  [ "$status" -eq 2 ]
}

@test "allows Bash cat .env.example" {
  run_hook secret-guard '{"tool_input":{"command":"cat .env.example"}}'
  [ "$status" -eq 0 ]
}

@test "denies Bash referencing secrets/foo" {
  run_hook secret-guard '{"tool_input":{"command":"cp secrets/db.yml /tmp"}}'
  [ "$status" -eq 2 ]
}

@test "allows Bash listing bare secrets/" {
  run_hook secret-guard '{"tool_input":{"command":"ls secrets/"}}'
  [ "$status" -eq 0 ]
}

# --- Bash: env var printing -------------------------------------------------

@test "denies printenv DB_PASSWORD" {
  run_hook secret-guard '{"tool_input":{"command":"printenv DB_PASSWORD"}}'
  [ "$status" -eq 2 ]
}

@test "denies echo \$GITHUB_TOKEN" {
  run_hook secret-guard '{"tool_input":{"command":"echo $GITHUB_TOKEN"}}'
  [ "$status" -eq 2 ]
}

@test "denies echo \${STRIPE_API_KEY}" {
  run_hook secret-guard '{"tool_input":{"command":"echo ${STRIPE_API_KEY}"}}'
  [ "$status" -eq 2 ]
}

@test "denies printenv PGUSER (exact match)" {
  run_hook secret-guard '{"tool_input":{"command":"printenv PGUSER"}}'
  [ "$status" -eq 2 ]
}

@test "denies printenv AWS_ACCESS_KEY_ID" {
  run_hook secret-guard '{"tool_input":{"command":"printenv AWS_ACCESS_KEY_ID"}}'
  [ "$status" -eq 2 ]
}

@test "allows echo of harmless string" {
  run_hook secret-guard '{"tool_input":{"command":"echo hello world"}}'
  [ "$status" -eq 0 ]
}

@test "allows echo of unrelated var" {
  run_hook secret-guard '{"tool_input":{"command":"echo $HOME"}}'
  [ "$status" -eq 0 ]
}

# --- Bash: ansible-vault ----------------------------------------------------

@test "denies ansible-vault view" {
  run_hook secret-guard '{"tool_input":{"command":"ansible-vault view group_vars/prod.yml"}}'
  [ "$status" -eq 2 ]
}

@test "denies ansible-vault decrypt" {
  run_hook secret-guard '{"tool_input":{"command":"ansible-vault decrypt foo.yml"}}'
  [ "$status" -eq 2 ]
}

@test "allows ansible-vault encrypt" {
  run_hook secret-guard '{"tool_input":{"command":"ansible-vault encrypt foo.yml"}}'
  [ "$status" -eq 0 ]
}
