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
expect() { # expect <exit status> <description> <base> <head>
    local want=$1 what=$2 got=0
    "$check" "$3" "$4" > /dev/null || got=$?
    if [ "$got" = "$want" ]; then
        echo "ok   $what"
    else
        echo "FAIL $what (expected exit $want, got $got)"
        failures=$((failures + 1))
    fi
}

expect 1 "empty range fails" "$base" "$base"

commit -s -m "signed by its author"
signed=$(git rev-parse HEAD)
expect 0 "commit signed off by its author" "$base" "$signed"

expect 2 "unknown base ref" no-such-branch "$signed"
expect 2 "base commit missing from the clone" 0123456789abcdef0123456789abcdef01234567 "$signed"
expect 2 "unknown head ref" "$base" no-such-branch

commit -m "not signed"
expect 1 "commit without Signed-off-by" "$base" HEAD

git reset -q --hard "$signed"
commit -m "signed by someone else" -m "Signed-off-by: Mallory <mallory@example.com>"
expect 1 "Signed-off-by that does not match the author" "$base" HEAD

git reset -q --hard "$signed"
commit -m "sign-off in the body, not a trailer" -m "Signed-off-by: Ada Author <ada@example.com> is what this says." -m "More text."
expect 1 "Signed-off-by text that is not a trailer" "$base" HEAD

git reset -q --hard "$signed"
commit -m "two trailers" -m "Co-Authored-By: Bot <bot@example.com>
Signed-off-by: Ada Author <ada@example.com>"
expect 0 "matching Signed-off-by among other trailers" "$base" HEAD

git reset -q --hard "$signed"
git switch -q -c side "$base"
commit -s -m "side work"
git switch -q main
git merge -q --no-ff --no-edit side
expect 0 "unsigned merge commit is skipped" "$base" HEAD

got=0
"$check" > /dev/null 2>&1 || got=$?
if [ "$got" = 2 ]; then
    echo "ok   missing arguments are a usage error"
else
    echo "FAIL missing arguments are a usage error (expected exit 2, got $got)"
    failures=$((failures + 1))
fi

[ "$failures" -eq 0 ] && echo "all DCO checks passed"
[ "$failures" -eq 0 ]
