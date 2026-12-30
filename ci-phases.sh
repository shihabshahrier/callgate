#!/usr/bin/env bash
set -u
export KR_DIR=$RUNNER_TEMP/kr; mkdir -p "$KR_DIR"
phase() { # phase <old|new> <phase>
    KR_WHO=$1 KR_PHASE=$2 "$RUNNER_TEMP/$1-rows" --exact real_keyring_phase --nocapture > "$RUNNER_TEMP/out" 2>&1 \
        && echo "RESULT $1 $2: ok $(grep '^said' "$RUNNER_TEMP/out")" || { echo "RESULT $1 $2: FAILED"; tail -15 "$RUNNER_TEMP/out"; }
}
if [ "${1:-}" = none ]; then phase old unreachable; phase new unreachable; exit; fi
printf 'a-login-password' | gnome-keyring-daemon --unlock --components=secrets > /dev/null
sleep 2
phase old write; phase new read-old; phase new write; phase old read-old
phase new replace-old; phase old write; phase new delete
phase old write; phase old delete
