#!/bin/sh
# Verify that each custom lint rule rejects its sample file. If a rule is
# removed, the sample stops producing an issue, this check fails, and the
# build fails with it.
set -eu

gopath_bin="$(go env GOPATH)/bin"
if command -v cygpath >/dev/null 2>&1; then
  gopath_bin="$(cygpath -u "$gopath_bin")"
fi
export PATH="$gopath_bin:$PATH"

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
  ./internal/linttest/... >"$output_file" 2>&1
status=$?
set -e

if [ "$status" -eq 0 ]; then
  echo "lint rule samples produced no issues; a custom rule is missing or not applied" >&2
  cat "$output_file" >&2
  exit 1
fi

check_sample() {
  local file="$1"
  local linter="$2"
  if ! grep -F -- "$file" "$output_file" | grep -qF -- "($linter)"; then
    echo "sample $file was not rejected by $linter" >&2
    cat "$output_file" >&2
    exit 1
  fi
  echo "ok: $linter rejects $file"
}

check_sample config_import_direction.go depguard
check_sample postgres_import_direction.go depguard
check_sample env_read.go forbidigo
