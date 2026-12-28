#!/usr/bin/env bash
# Type-check the named packages for macOS from a Linux host (testing.md,
# "Build hygiene on the box"): `cargo check --locked --target
# aarch64-apple-darwin --all-targets -p <package>...`. Run it before pushing
# a change that touches one side of a `cfg` pair or a file with macOS-only
# code: a pull request's own pass builds on Linux only (#670).
#
# Some dependencies compile C in their build scripts (`psm`, `aws-lc-sys`),
# and a Linux host has no C compiler for Apple targets, so a plain check
# stops there, before any callgate crate. This script gives that one cargo
# command a stub C compiler for the target: the stub compiles nothing and
# writes an empty file for each object asked for, so the build scripts
# finish. A check links nothing, so the Rust code of every crate is still
# checked as on macOS. The stub is this script itself, called by the build
# scripts with CHECK_MACOS_STUB=1.
#
# RUSTC_WRAPPER is emptied for that command too: cc-rs puts sccache in front
# of the C compiler when it wraps rustc, and sccache refuses the stub. On a
# macOS host the real compiler is there, so neither is changed. cc-rs reruns
# a build script when its compiler variable changes, so a later build
# without the stub does not reuse the empty objects.
#
# What it cannot show: nothing links and nothing runs, so the hosted macOS
# job still decides.
#
# Exits with cargo's status, or 2 when no package is named or a name is not
# a letter or `_` followed by letters, digits, `_` and `-` (so no flag
# reaches cargo).
# Usage: check-macos.sh <package>...   (CARGO_BUILD_JOBS and the rest of
# cargo's settings apply as usual)
set -euo pipefail

target=aarch64-apple-darwin

# The stub C compiler. cc-rs asks what compiler it is with `-E` on a file of
# macros; the answer `clang` makes it pass clang's flags (`-o <object>`),
# not MSVC's (`-Fo<object>`). Every form of the output flag is still read,
# and the object is written empty.
if [ "${CHECK_MACOS_STUB:-}" = 1 ]; then
    out=
    preprocess=
    while [ $# -gt 0 ]; do
        case $1 in
            -o)
                out=${2:-}
                shift
                ;;
            -o*) out=${1#-o} ;;
            -Fo*) out=${1#-Fo} ;;
            /Fo*) out=${1#/Fo} ;;
            --output=*) out=${1#--output=} ;;
            -E) preprocess=1 ;;
        esac
        shift || true
    done
    if [ -n "$preprocess" ]; then
        if [ -n "$out" ]; then
            echo clang > "$out"
        else
            echo clang
        fi
    elif [ -n "$out" ]; then
        : > "$out"
    fi
    exit 0
fi

if [ $# -eq 0 ]; then
    echo "check-macos: name the packages to check, e.g. check-macos.sh callgate-exec callgate" >&2
    exit 2
fi
packages=()
for package in "$@"; do
    if ! [[ $package =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]]; then
        echo "check-macos: a package's name is a letter or _, then letters, digits, _ and -" >&2
        exit 2
    fi
    packages+=(-p "$package")
done

stub=()
if [ "$(uname -s)" != Darwin ]; then
    self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
    # cc-rs reads CC_<target> with the target's `-` as `_`.
    var=${target//-/_}
    stub=(
        env
        CHECK_MACOS_STUB=1
        RUSTC_WRAPPER=
        "CC_$var=$self"
        "CXX_$var=$self"
        "AR_$var=ar"
    )
fi
status=0
# `${stub[@]+...}`: an empty array is unset to bash 3.2's `set -u` (macOS).
${stub[@]+"${stub[@]}"} cargo check --locked --target "$target" --all-targets "${packages[@]}" || status=$?
if [ "$status" -eq 0 ]; then
    echo "check-macos: the Rust code checks for $target; nothing was linked or run, so the hosted macOS job still decides" >&2
fi
exit "$status"
