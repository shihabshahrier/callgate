#!/usr/bin/env bash
# ci-target.sh: one cargo target directory per runner user, kept across CI
# jobs (#264). Each job's checkout cleans the workspace, so a target inside it
# is rebuilt from nothing, dependencies included, on every job. The box runner
# runs one job at a time, so one directory outside the workspace is safe to
# share between jobs. Only same-repository pull requests and main run on the
# runner (the jobs' `if` in ci.yml), so no untrusted branch writes into it.
#
# Appends CARGO_TARGET_DIR and CARGO_INCREMENTAL=0 to $GITHUB_ENV. Empties the
# directory first when it holds more than CI_TARGET_MAX_GB (default 25), and
# removes nextest's reports so a job never uploads an older run's.
set -euo pipefail

dir="${HOME:?}/ci-target"
max_gb="${CI_TARGET_MAX_GB:-25}"
env_file="${GITHUB_ENV:?}"

mkdir -p "$dir"
used_kb=$(du -sk "$dir" | cut -f1)
if (( used_kb > max_gb * 1024 * 1024 )); then
    echo "ci-target: $((used_kb / 1024 / 1024)) GB is over ${max_gb} GB; emptying $dir"
    find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    used_kb=0
fi
rm -rf "$dir/nextest"

{
    echo "CARGO_TARGET_DIR=$dir"
    echo "CARGO_INCREMENTAL=0"
} >>"$env_file"
echo "ci-target: $dir ($((used_kb / 1024)) MB before this job)"
