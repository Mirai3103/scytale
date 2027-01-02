#!/bin/sh
# Verify that every configured custom lint rule rejects its sample file. If a
# rule is removed or added without a sample, this check fails and with it the
# build.
set -eu

gopath_bin="$(go env GOPATH)/bin"
if command -v cygpath >/dev/null 2>&1; then
  gopath_bin="$(cygpath -u "$gopath_bin")"
fi
export PATH="$gopath_bin:$PATH"

config_rules="$(
  awk '
    /^    depguard:/ { in_dep = 1; next }
    in_dep && /^    [a-z]/ { exit }
    in_dep && /^      rules:/ { in_rules = 1; next }
    in_rules && /^        [A-Za-z0-9_-]+:$/ {
      name = $1
      sub(/:$/, "", name)
      print name
    }
  ' .golangci.yml | sort
)"
expected_rules="$(printf '%s\n' config-leaf postgres-is-infrastructure identity-is-domain tenancy-is-domain authz-is-domain keyring-is-domain audit-is-domain maintenance-is-infrastructure | sort)"
if [ "$config_rules" != "$expected_rules" ]; then
  echo "depguard rules in .golangci.yml do not match the sampled rules:" >&2
  echo "configured: $config_rules" >&2
  echo "expected: $expected_rules" >&2
  exit 1
fi

output_file="$(mktemp)"
trap 'rm -f "$output_file"' EXIT

set +e
golangci-lint run \
  --config .golangci.yml \
  --build-tags=linttest \
  --tests=false \
  --enable-only=depguard,forbidigo \
  --output.text.colors=false \
  --output.text.print-issued-lines=false \
  ./internal/config/linttest/... \
  ./internal/postgres/linttest/... \
  ./internal/identity/linttest/... \
  ./internal/tenancy/linttest/... \
  ./internal/authz/linttest/... \
  ./internal/keyring/linttest/... \
  ./internal/audit/linttest/... \
  ./internal/maintenance/linttest/... \
  ./internal/httpapi/linttest/... \
  ./internal/linttest/... >"$output_file" 2>&1
status=$?
set -e

if [ "$status" -eq 0 ]; then
  echo "lint rule samples produced no issues; a custom rule is missing or not applied" >&2
  cat "$output_file" >&2
  exit 1
fi

check_sample() {
  file="$1"
  linter="$2"
  marker="$3"
  if ! grep -F -- "$file" "$output_file" | grep -F -- "($linter)" | grep -qF -- "$marker"; then
    echo "sample $file was not rejected by $linter ($marker)" >&2
    cat "$output_file" >&2
    exit 1
  fi
  echo "ok: $linter rejects $file"
}

check_sample config_import_direction.go depguard config-leaf
check_sample postgres_import_direction.go depguard postgres-is-infrastructure
check_sample identity_import_direction.go depguard identity-is-domain
check_sample tenancy_import_direction.go depguard tenancy-is-domain
check_sample authz_import_direction.go depguard authz-is-domain
check_sample keyring_import_direction.go depguard keyring-is-domain
check_sample audit_import_direction.go depguard audit-is-domain
check_sample maintenance_import_direction.go depguard maintenance-is-infrastructure
check_sample env_read.go forbidigo os.Getenv
check_sample syscall_env_read.go forbidigo syscall.Environ
check_sample huma_register.go forbidigo huma.Register
