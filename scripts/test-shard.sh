#!/bin/sh
# Run one of <n> shares of internal/provider's tests: scripts/test-shard.sh <i> <n>, i from 1. Every test is in exactly one.
# AUTHPROXY_TF_BINARY picks another Terraform or OpenTofu than the `terraform` on PATH.
set -eu
i="${1:?usage: test-shard.sh <i> <n>}"
n="${2:?usage: test-shard.sh <i> <n>}"
all="$(go test -list . ./internal/provider/ | grep '^Test')"
mine="$(printf '%s\n' "$all" | awk -v i="$i" -v n="$n" 'NR % n == i % n' | paste -sd'|' -)"
[ -n "$mine" ] || { echo "test-shard.sh: no tests in share $i of $n" >&2; exit 1; }
exec go test -count=1 -run "^($mine)\$" ./internal/provider/
