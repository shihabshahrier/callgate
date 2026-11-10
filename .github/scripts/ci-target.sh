#!/usr/bin/env bash
# ci-target.sh: one cargo target directory per runner user, kept across CI
# jobs (#264). Each job's checkout cleans the workspace, so a target inside it
# is rebuilt from nothing, dependencies included, on every job. The box runner
# runs one job at a time, so one directory outside the workspace is safe to
# share between jobs. Only same-repository pull requests and main run on the
# runner (the jobs' `if` in ci.yml), so no untrusted branch writes into it.
#
# Appends CARGO_TARGET_DIR and CARGO_INCREMENTAL=0 to $GITHUB_ENV. Empties the
# directory first when it holds more than CI_TARGET_MAX_GB (default 15), or
# when its filesystem has less than CI_TARGET_MIN_FREE_GB free (default 15),
# so CI never pushes the box toward the 8 GB floor every session stops at.
# Removes nextest's reports so a job never uploads an older run's. Each job
# prints the directory's size, which measures a full CI pass.
set -euo pipefail

dir="${HOME:?}/ci-target"
max_gb="${CI_TARGET_MAX_GB:-15}"
min_free_gb="${CI_TARGET_MIN_FREE_GB:-15}"
env_file="${GITHUB_ENV:?}"

mkdir -p "$dir"
used_kb=$(du -sk "$dir" | cut -f1)
free_kb=$(df -Pk "$dir" | awk 'NR == 2 { print $4 }')
if (( used_kb > max_gb * 1024 * 1024 )); then
    echo "ci-target: $((used_kb / 1024 / 1024)) GB is over ${max_gb} GB; emptying $dir"
    find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    used_kb=0
elif (( free_kb < min_free_gb * 1024 * 1024 )); then
    echo "ci-target: $((free_kb / 1024 / 1024)) GB free is under ${min_free_gb} GB; emptying $dir"
    find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    used_kb=0
fi
rm -rf "$dir/nextest"

{
    echo "CARGO_TARGET_DIR=$dir"
    echo "CARGO_INCREMENTAL=0"
} >>"$env_file"
echo "ci-target: $dir ($((used_kb / 1024)) MB before this job, $((free_kb / 1024 / 1024)) GB free)"
