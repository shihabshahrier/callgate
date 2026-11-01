#!/usr/bin/env bash
# Developer Certificate of Origin check.
#
# Fails when a non-merge commit in <base>..<head> lacks a
# `Signed-off-by: <author name> <author email>` trailer that matches its
# author (what `git commit -s` adds).
#
# Usage: dco-check.sh <base> <head>
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <base> <head>" >&2
    exit 2
fi
base=$1
head=$2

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
done < <(git rev-list --no-merges "$base..$head")

echo "DCO: checked $checked commit(s), $failed without a matching Signed-off-by"
[ "$failed" -eq 0 ]
