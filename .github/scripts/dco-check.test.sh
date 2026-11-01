#!/usr/bin/env bash
# Tests for dco-check.sh against a throwaway fixture repository.
# Usage: dco-check.test.sh
set -euo pipefail

check=$(cd "$(dirname "$0")" && pwd)/dco-check.sh
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT

cd "$repo"
git init -q -b main
git config user.name "Ada Author"
git config user.email "ada@example.com"
git config commit.gpgsign false

commit() { git commit -q --allow-empty "$@"; }

commit -m "base"
base=$(git rev-parse HEAD)

failures=0
expect() { # expect <pass|fail> <description> <head>
    local want=$1 what=$2 head=$3 got=pass
    "$check" "$base" "$head" > /dev/null || got=fail
    if [ "$got" = "$want" ]; then
        echo "ok   $what"
    else
        echo "FAIL $what (expected $want, got $got)"
        failures=$((failures + 1))
    fi
}

expect pass "empty range" "$base"

commit -s -m "signed by its author"
signed=$(git rev-parse HEAD)
expect pass "commit signed off by its author" "$signed"

commit -m "not signed"
expect fail "commit without Signed-off-by" HEAD

git reset -q --hard "$signed"
commit -m "signed by someone else" -m "Signed-off-by: Mallory <mallory@example.com>"
expect fail "Signed-off-by that does not match the author" HEAD

git reset -q --hard "$signed"
commit -m "sign-off in the body, not a trailer" -m "Signed-off-by: Ada Author <ada@example.com> is what this says." -m "More text."
expect fail "Signed-off-by text that is not a trailer" HEAD

git reset -q --hard "$signed"
commit -m "two trailers" -m "Co-Authored-By: Bot <bot@example.com>
Signed-off-by: Ada Author <ada@example.com>"
expect pass "matching Signed-off-by among other trailers" HEAD

git reset -q --hard "$signed"
git switch -q -c side "$base"
commit -s -m "side work"
git switch -q main
git merge -q --no-ff --no-edit side
expect pass "unsigned merge commit is skipped" HEAD

if "$check" > /dev/null 2>&1; then
    echo "FAIL missing arguments are rejected"
    failures=$((failures + 1))
else
    echo "ok   missing arguments are rejected"
fi

[ "$failures" -eq 0 ] && echo "all DCO checks passed"
[ "$failures" -eq 0 ]
