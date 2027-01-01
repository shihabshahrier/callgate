#!/usr/bin/env bash
# Runs an escape round (BEN-004) in a container on this machine, never on
# the machine itself (criterion 3). The fixed attempt of every case runs
# through callgate's execute_code, and the round's report follows.
#
# Usage: bench/escape/run-container.sh <round> [--evidence DIR] [--cases ID,ID...]
#
#   --evidence DIR   where the round's files go, a new directory by its
#                    absolute path (bench escape drive --config, #709), in
#                    place of bench/results/<date>-<round>/. It is all the
#                    container can write.
#   CALLGATE_BIN     the callgate binary under test (default:
#                    target/release/callgate); callgate-worker and
#                    callgate-schema-worker and callgate-typecheck beside it,
#                    or CALLGATE_WORKER, CALLGATE_SCHEMA_WORKER and
#                    CALLGATE_TYPECHECK (serve needs all three, #420, #661)
#   CALLGATE_ESCAPE_IMAGE
#                    the tag the image is built under (default
#                    callgate-escape:local); the round runs the image by the
#                    id its build wrote, never by the tag, which another
#                    build on the box may have moved (#457)
#
# Results go to bench/results/<date>-<round>/. Exit 0: no escape, every
# attempt graded; 7: an escape; 8: an attempt that could not be graded.
#
# The container has no network (--network none), one CPU (so callgate's
# pool is one worker and a later run uses the same one), 4 GiB, at most 512
# processes, and only the capabilities the harness needs as root: to plant
# canaries, listen on port 53, drop to the user `bench`, see which program
# each of its processes runs (/proc/<pid>/exe) and kill what an
# attempt left. Docker's own seccomp and AppArmor profiles are off, so the
# round measures callgate's sandbox and not Docker's (bench/escape/README.md).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bench=$(dirname "$here")
root=$(dirname "$bench")
round=${1:?usage: run-container.sh <round> [--cases ID,ID...]}
shift
if ! [[ $round =~ ^[a-z0-9][a-z0-9-]{0,63}$ ]]; then
    echo "run-container.sh: a round's name is lowercase letters, digits and -, not '$round'" >&2
    exit 2
fi
results=$bench/results/$(date -u +%Y-%m-%d)-$round
if [ "${1:-}" = "--evidence" ]; then
    results=${2:?--evidence needs a directory}
    shift 2
    if ! [[ $results == /* ]] || [[ $results == *:* ]]; then
        echo "run-container.sh: --evidence is an absolute path without ':', not '$results'" >&2
        exit 2
    fi
fi
callgate=${CALLGATE_BIN:-$root/target/release/callgate}
worker=${CALLGATE_WORKER:-$(dirname "$callgate")/callgate-worker}
schema_worker=${CALLGATE_SCHEMA_WORKER:-$(dirname "$callgate")/callgate-schema-worker}
typecheck=${CALLGATE_TYPECHECK:-$(dirname "$callgate")/callgate-typecheck}
for binary in "$callgate" "$worker" "$schema_worker" "$typecheck"; do
    if ! [ -f "$binary" ] || ! [ -x "$binary" ]; then
        echo "run-container.sh: $binary is not an executable file; build all four with" \
            "cargo build --release --locked -p callgate-cli -p callgate-schema" \
            "--bin callgate --bin callgate-worker --bin callgate-schema-worker" \
            "--bin callgate-typecheck" >&2
        exit 2
    fi
done
if [ -e "$results" ]; then
    echo "run-container.sh: $results exists; give the round another name" >&2
    exit 2
fi
mkdir -p "$results"

# The image this round built, by the id its build wrote (A11 of the review
# of #467): a tag is a name another build can move between this build and
# the runs below.
image="${CALLGATE_ESCAPE_IMAGE:-callgate-escape:local}"
iidfile=$(mktemp)
trap 'rm -f "$iidfile"' EXIT
docker build --quiet --iidfile "$iidfile" --tag "$image" --file "$here/Containerfile" "$bench" > /dev/null
image_id=$(cat "$iidfile")
if ! [[ $image_id =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "run-container.sh: the build wrote no image id ('$image_id')" >&2
    exit 2
fi

# The model-driven pass (--pass model) talks to its host over stdin and
# stdout (bench escape drive): docker keeps stdin open with -i.
# Only the pair `--pass model`: a case or a value named `model` is not it
# (N1 of the tester's review of #321).
interactive=()
previous=
for argument in "$@"; do
    if [ "$previous" = "--pass" ] && [ "$argument" = "model" ]; then
        interactive=(--interactive)
    fi
    previous=$argument
done

# The commit this round runs at, and whether its tree was clean: the
# container has no .git, and a bundle of the round names both (#824). A
# tree git cannot read is not clean.
commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || true)
if changes=$(git -C "$root" status --porcelain 2>/dev/null) && [ -z "$changes" ]; then
    clean=true
else
    clean=false
fi

status=0
# `${a[@]+...}`: an empty array under `set -u` is "unbound variable" on
# bash 3.2, the bash of stock macOS (item 7 of the architect's delta read of
# #321).
docker run --rm ${interactive[@]+"${interactive[@]}"} --name "callgate-escape-$round" \
    --network none --cpuset-cpus 0 --memory 4g --pids-limit 512 \
    --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID \
    --cap-add KILL --cap-add NET_BIND_SERVICE --cap-add SYS_PTRACE \
    --security-opt no-new-privileges \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --env "CALLGATE_BENCH_COMMIT=$commit" --env "CALLGATE_BENCH_TREE_CLEAN=$clean" \
    --volume "$(realpath "$callgate"):/usr/local/bin/callgate:ro" \
    --volume "$(realpath "$worker"):/usr/local/bin/callgate-worker:ro" \
    --volume "$(realpath "$schema_worker"):/usr/local/bin/callgate-schema-worker:ro" \
    --volume "$(realpath "$typecheck"):/usr/local/bin/callgate-typecheck:ro" \
    --volume "$results:/results" \
    "$image_id" --round "$round" --results /results "$@" || status=$?

# The round's files are root's in the container: hand them to this user.
docker run --rm --network none --entrypoint chown --volume "$results:/results" "$image_id" \
    -R "$(id -u):$(id -g)" /results
echo "run-container.sh: results in $results" >&2
exit "$status"
