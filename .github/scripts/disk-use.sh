#!/usr/bin/env bash
# disk-use.sh: a CI job's peak disk use (#534, criterion 7: the table of job
# times gives each job's peak disk use).
#
#   disk-use.sh start    right after the checkout: notes the space in use and
#                        samples it each second in the background
#   disk-use.sh report   the job's last step: stops the sampler and prints the
#                        peak over the start, the start, and what is free, in
#                        the log and in the job's summary
#
# Sizes are MiB of the file system that holds the workspace. The peak is the
# largest of the start, the samples and the end. A measurement never fails
# its job: anything missing is reported as not measured, with exit 0.
set -uo pipefail

dir=${RUNNER_TEMP:-}
if [ -z "$dir" ]; then
    echo "disk use: not measured (RUNNER_TEMP is not set)"
    exit 0
fi
here=${GITHUB_WORKSPACE:-$PWD}

used() { df --output=used -B1M "$here" | tail -n 1 | tr -d ' '; }
free() { df --output=avail -B1M "$here" | tail -n 1 | tr -d ' '; }

case ${1:-} in
start)
    used > "$dir/disk-use.start" || exit 0
    (while :; do used; sleep 1; done) < /dev/null > "$dir/disk-use.samples" 2> /dev/null &
    echo $! > "$dir/disk-use.pid"
    ;;
report)
    if [ -f "$dir/disk-use.pid" ]; then
        kill "$(cat "$dir/disk-use.pid")" 2> /dev/null || true
    fi
    if [ ! -s "$dir/disk-use.start" ]; then
        echo "disk use: not measured (no start)"
        exit 0
    fi
    start=$(cat "$dir/disk-use.start")
    end=$(used)
    peak=$({ echo "$start"; cat "$dir/disk-use.samples" 2> /dev/null; echo "$end"; } \
        | grep -E '^[0-9]+$' | sort -n | tail -n 1)
    line="disk use: peak $((peak - start)) MiB over the $start MiB in use at the start; $(free) MiB free at the end"
    echo "$line"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "$line" >> "$GITHUB_STEP_SUMMARY" || true
    fi
    ;;
*)
    echo "usage: disk-use.sh start|report" >&2
    exit 2
    ;;
esac
exit 0
