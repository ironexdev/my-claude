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

# --- Grep: deny -------------------------------------------------------------

@test "denies Grep with path .env" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":".*","path":".env"}}'
  [ "$status" -eq 2 ]
  [[ "$output" == *"blocked search targeting sensitive path"* ]]
}

@test "denies Grep with absolute Windows path to .env" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"KEY","path":"C:\\proj\\.env"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with Windows path under secrets\\" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":".","path":"C:\\proj\\secrets\\db.yml"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with path .env.production" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","path":"app/.env.production"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob .env" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":".env"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob .env*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":".env*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob **/.env.*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"**/.env.*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob *.env" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"*.env"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob .env?" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":".env?"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with brace glob {.env,x}" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"{.env,x}"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob .envrc*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":".envrc*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob secrets/*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"secrets/*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob vault.y*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"vault.y*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with glob auth.*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"token","glob":"auth.*"}}'
  [ "$status" -eq 2 ]
}

# --- Grep: allow ------------------------------------------------------------

@test "allows Grep for secret-looking pattern in normal code" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"API_KEY|.env","path":"src"}}'
  [ "$status" -eq 0 ]
}

@test "allows Grep with glob *.ts" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"foo","glob":"*.ts"}}'
  [ "$status" -eq 0 ]
}

@test "allows Grep in .env.example" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","path":".env.example"}}'
  [ "$status" -eq 0 ]
}

@test "denies Grep over the secrets/ dir itself" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","path":"config/secrets/"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep over secrets dir without trailing slash" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","path":"secrets"}}'
  [ "$status" -eq 2 ]
}

@test "allows Grep in dir merely named like secrets_helpers" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","path":"src/secrets_helpers"}}'
  [ "$status" -eq 0 ]
}

# --- Glob -------------------------------------------------------------------

@test "denies Glob pattern .env*" {
  run_hook secret-guard '{"tool_name":"Glob","tool_input":{"pattern":"**/.env*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Glob with path .env" {
  run_hook secret-guard '{"tool_name":"Glob","tool_input":{"pattern":"*","path":"config/.env"}}'
  [ "$status" -eq 2 ]
}

@test "allows Glob pattern **/*.ts" {
  run_hook secret-guard '{"tool_name":"Glob","tool_input":{"pattern":"**/*.ts"}}'
  [ "$status" -eq 0 ]
}

@test "allows Glob pattern .env.example" {
  run_hook secret-guard '{"tool_name":"Glob","tool_input":{"pattern":".env.example"}}'
  [ "$status" -eq 0 ]
}

# --- Search globs: aimed at secrets vs generic ------------------------------

@test "denies Grep glob *env*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"*env*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep glob .e*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":".e*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep glob .* (all dotfiles)" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":".*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep glob .[e]nv" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":".[e]nv"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep brace glob mixing generic and secret: *.{ts,json,env}" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"*.{ts,json,env}"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep nested brace glob x{.ts,{.env,.y}}" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"x{.ts,{.env,.y}}"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with several space-separated globs" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"*.ts **/.e*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep with several comma-separated globs" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"*.ts,*env*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep glob app/etc/*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"app/etc/*"}}'
  [ "$status" -eq 2 ]
}

@test "denies pathological brace glob" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"=","glob":"{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}"}}'
  [ "$status" -eq 2 ]
  [[ "$output" == *"overly complex"* ]]
}

@test "allows generic Grep glob *" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","glob":"*"}}'
  [ "$status" -eq 0 ]
}

@test "allows generic Grep glob **/*" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","glob":"**/*"}}'
  [ "$status" -eq 0 ]
}

@test "allows generic Grep glob *.json (not aimed at auth.json)" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","glob":"*.json"}}'
  [ "$status" -eq 0 ]
}

@test "allows generic Grep glob **/*.yml (not aimed at vault.yml)" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","glob":"**/*.yml"}}'
  [ "$status" -eq 0 ]
}

@test "allows Grep brace glob *.{ts,tsx}" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","glob":"src/**/*.{ts,tsx}"}}'
  [ "$status" -eq 0 ]
}

@test "allows Grep exclusion glob !.env" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","glob":"!.env"}}'
  [ "$status" -eq 0 ]
}

@test "allows Glob pattern .eslintrc*" {
  run_hook secret-guard '{"tool_name":"Glob","tool_input":{"pattern":"**/.eslintrc*"}}'
  [ "$status" -eq 0 ]
}

# --- Case-insensitive filesystems (Windows / macOS) -------------------------

@test "denies Read of .ENV (case-insensitive FS)" {
  run_hook secret-guard '{"tool_input":{"file_path":"C:\\Proj\\.ENV"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep path Secrets\\Db.yml (case-insensitive FS)" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","path":"C:\\Proj\\Secrets\\Db.yml"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep glob .ENV* (case-insensitive FS)" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","glob":".ENV*"}}'
  [ "$status" -eq 2 ]
}

@test "denies Bash cat of .Env (case-insensitive FS)" {
  run_hook secret-guard '{"tool_input":{"command":"cat .Env"}}'
  [ "$status" -eq 2 ]
}

@test "env-var check stays case-sensitive: allows echo of lowercase word ending in key" {
  run_hook secret-guard '{"tool_input":{"command":"echo monkey"}}'
  [ "$status" -eq 0 ]
}

# --- Windows separators -----------------------------------------------------

@test "denies Read of app\\etc\\env.php" {
  run_hook secret-guard '{"tool_input":{"file_path":"C:\\shop\\app\\etc\\env.php"}}'
  [ "$status" -eq 2 ]
}

@test "denies Grep over Windows secrets dir" {
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","path":"C:\\proj\\secrets"}}'
  [ "$status" -eq 2 ]
}

# --- Native jq.exe under Git Bash prints CRLF -------------------------------

crlf_jq() {
  local shim="$BATS_TEST_TMPDIR/bin" real_jq
  real_jq=$(command -v jq)
  mkdir -p "$shim"
  cat >"$shim/jq" <<EOF
#!/usr/bin/env bash
"$real_jq" "\$@" | awk '{ printf "%s\r\n", \$0 }'
EOF
  chmod +x "$shim/jq"
  export PATH="$shim:$PATH"
}

@test "CRLF jq: still denies Glob pattern .env*" {
  crlf_jq
  run_hook secret-guard '{"tool_name":"Glob","tool_input":{"pattern":"**/.env*"}}'
  [ "$status" -eq 2 ]
}

@test "CRLF jq: still denies Grep over secrets dir" {
  crlf_jq
  run_hook secret-guard '{"tool_name":"Grep","tool_input":{"pattern":"x","path":"secrets"}}'
  [ "$status" -eq 2 ]
}

@test "CRLF jq: still allows harmless Glob" {
  crlf_jq
  run_hook secret-guard '{"tool_name":"Glob","tool_input":{"pattern":"**/*.ts"}}'
  [ "$status" -eq 0 ]
}
