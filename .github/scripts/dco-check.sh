#!/usr/bin/env bash
# Developer Certificate of Origin check.
#
# Fails when a non-merge commit in <base>..<head> lacks a
# `Signed-off-by: <author name> <author email>` trailer that matches its
# author (what `git commit -s` adds).
#
# Usage: dco-check.sh <base> <head>
# Exit status: 0 every commit is signed off; 1 a commit is not, or the range
# is empty; 2 usage error, or <base> or <head> is not a commit in this clone.
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <base> <head>" >&2
    exit 2
fi
base=$1
head=$2

for ref in "$base" "$head"; do
    if ! git rev-parse --verify --quiet "$ref^{commit}" > /dev/null; then
        echo "::error::$ref is not a commit in this clone (a typo, or a shallow clone without it)"
        exit 2
    fi
done

# Captured rather than piped into the loop, so a git error stops the script.
revs=$(git rev-list --no-merges "$base..$head")
if [ -z "$revs" ]; then
    echo "::error::no commits to check in $base..$head"
    exit 1
fi

checked=0
failed=0
while read -r sha; do
    checked=$((checked + 1))
    author=$(git log -1 --format='%an <%ae>' "$sha")
    signoffs=$(git log -1 --format='%(trailers:key=Signed-off-by,valueonly,separator=%x0A)' "$sha")
    if ! printf '%s\n' "$signoffs" | grep -Fxq -- "$author"; then
        echo "::error::commit ${sha:0:12} has no 'Signed-off-by: $author' trailer; amend it with 'git commit --amend -s' or rebase with 'git rebase --signoff'"
        failed=$((failed + 1))
    fi
done <<< "$revs"

echo "DCO: checked $checked commit(s), $failed without a matching Signed-off-by"
[ "$failed" -eq 0 ]
