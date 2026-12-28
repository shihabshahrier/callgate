#!/usr/bin/env bash
# Tests for check-macos.sh: on a Linux host it runs one `cargo check` for
# aarch64-apple-darwin with the stub C compiler and an empty RUSTC_WRAPPER,
# on a macOS host it changes neither, and it refuses what is not a package's
# name. A fake cargo records its arguments and environment, then calls the
# C compiler it was given as cc-rs does: `-E` to ask what it is, then each
# form of the output flag. A fake uname says which host it is.
# Usage: check-macos.test.sh
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
check=$scripts/check-macos.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
failures=0
fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

mkdir -p "$t/bin"
cat > "$t/bin/uname" << 'FAKE'
#!/usr/bin/env bash
echo "${FAKE_UNAME:-Linux}"
FAKE
# The fake cargo. It writes its arguments to $FAKE_DIR/args and the
# variables the script sets to $FAKE_DIR/env (`unset` for one not set).
# With a C compiler for the target, it calls it as cc-rs does and writes
# each call's status and output under $FAKE_DIR. It exits FAKE_STATUS.
cat > "$t/bin/cargo" << 'FAKE'
#!/usr/bin/env bash
d=$FAKE_DIR
echo "$*" > "$d/args"
{
    echo "CHECK_MACOS_STUB=${CHECK_MACOS_STUB-unset}"
    echo "RUSTC_WRAPPER=${RUSTC_WRAPPER-unset}"
    echo "CC=${CC_aarch64_apple_darwin-unset}"
    echo "CXX=${CXX_aarch64_apple_darwin-unset}"
    echo "AR=${AR_aarch64_apple_darwin-unset}"
} > "$d/env"
cc=${CC_aarch64_apple_darwin:-}
if [ -n "$cc" ]; then
    printf '#ifdef __clang__\nclang\n#endif\n' > "$d/family.c"
    "$cc" -E "$d/family.c" > "$d/probe.out"
    echo "probe $?" >> "$d/status"
    "$cc" -E "$d/family.c" -o "$d/probe.i"
    echo "probe-o $?" >> "$d/status"
    for object in a b c d e; do
        echo "not empty" > "$d/$object.o"
    done
    "$cc" -O0 -arch arm64 -c src/x.s -o "$d/a.o"
    echo "o $?" >> "$d/status"
    "$cc" -c src/x.c "-o$d/b.o"
    echo "o-joined $?" >> "$d/status"
    "$cc" -nologo -c src/x.c "-Fo$d/c.o"
    echo "Fo $?" >> "$d/status"
    "$cc" -c src/x.c "/Fo$d/d.o"
    echo "slash-Fo $?" >> "$d/status"
    "$cc" -c src/x.c "--output=$d/e.o"
    echo "output $?" >> "$d/status"
    "$cc" -c src/x.c
    echo "none $?" >> "$d/status"
    "$cc" -c src/x.c -o
    echo "o-last $?" >> "$d/status"
fi
exit "${FAKE_STATUS:-0}"
FAKE
chmod +x "$t/bin/uname" "$t/bin/cargo"

# run <name> [VAR=value ...] -- <argument>...: the script from a directory
# of its own, by a relative path, with the fakes first on PATH. Sets `d`
# (the fake's directory), `out`, `err` and `status`.
run() {
    local name=$1
    shift
    local vars=()
    while [ "$1" != -- ]; do
        vars+=("$1")
        shift
    done
    shift
    d=$t/$name
    mkdir -p "$d/work"
    cp "$check" "$d/work/check-macos.sh"
    status=0
    (cd "$d/work" && env PATH="$t/bin:$PATH" FAKE_DIR="$d" RUSTC_WRAPPER=sccache \
        ${vars[@]+"${vars[@]}"} ./check-macos.sh "$@") > "$d/out" 2> "$d/err" || status=$?
    out=$(cat "$d/out")
    err=$(cat "$d/err")
}
has() { grep -qxF -- "$2" "$1"; }

# No package named: usage, and cargo does not run.
run none --
[ "$status" -eq 2 ] || fail "none: status $status, wanted 2"
[[ $err == *"name the packages"* ]] || fail "none: no usage on stderr: $err"
[ ! -e "$d/args" ] || fail "none: cargo ran"

# A name that is not a package's: refused before cargo runs, so no flag or
# shell word reaches it.
n=0
for bad in --workspace -p 1st 'a b' 'a;b' "\$(x)" ''; do
    n=$((n + 1))
    run "bad$n" -- callgate "$bad"
    [ "$status" -eq 2 ] || fail "bad '$bad': status $status, wanted 2"
    [ ! -e "$d/args" ] || fail "bad '$bad': cargo ran"
done

# Linux: one check of every package named, with the stub for the target.
run linux -- callgate-exec callgate
[ "$status" -eq 0 ] || fail "linux: status $status: $err"
has "$d/args" "check --locked --target aarch64-apple-darwin --all-targets -p callgate-exec -p callgate" ||
    fail "linux: cargo's arguments: $(cat "$d/args")"
has "$d/env" "CHECK_MACOS_STUB=1" || fail "linux: CHECK_MACOS_STUB: $(cat "$d/env")"
has "$d/env" "RUSTC_WRAPPER=" || fail "linux: RUSTC_WRAPPER is not empty: $(cat "$d/env")"
has "$d/env" "CC=$d/work/check-macos.sh" || fail "linux: CC is not the script's absolute path: $(cat "$d/env")"
has "$d/env" "CXX=$d/work/check-macos.sh" || fail "linux: CXX: $(cat "$d/env")"
has "$d/env" "AR=ar" || fail "linux: AR: $(cat "$d/env")"
[[ $err == *"nothing was linked or run"* ]] || fail "linux: no closing line: $err"
[ -z "$out" ] || fail "linux: printed on stdout: $out"
# The stub, as cc-rs calls it: every call succeeds, `-E` answers clang, and
# each object is there and empty.
for call in probe probe-o o o-joined Fo slash-Fo output none o-last; do
    has "$d/status" "$call 0" || fail "stub: '$call' did not exit 0: $(cat "$d/status")"
done
has "$d/probe.out" clang || fail "stub: -E did not answer clang: $(cat "$d/probe.out")"
has "$d/probe.i" clang || fail "stub: -E -o did not write clang"
for object in a b c d e; do
    if ! [ -f "$d/$object.o" ] || [ -s "$d/$object.o" ]; then
        fail "stub: $object.o is not an empty file"
    fi
done

# cargo's status is the script's, and a failed check has no closing line.
run failed FAKE_STATUS=101 -- callgate
[ "$status" -eq 101 ] || fail "failed: status $status, wanted 101"
[[ $err != *"nothing was linked"* ]] || fail "failed: printed the closing line"

# macOS: the real compiler is there, so neither the compiler nor the
# wrapper is changed.
run darwin FAKE_UNAME=Darwin -- callgate_exec
[ "$status" -eq 0 ] || fail "darwin: status $status: $err"
has "$d/args" "check --locked --target aarch64-apple-darwin --all-targets -p callgate_exec" ||
    fail "darwin: cargo's arguments: $(cat "$d/args")"
for line in CHECK_MACOS_STUB=unset RUSTC_WRAPPER=sccache CC=unset CXX=unset AR=unset; do
    has "$d/env" "$line" || fail "darwin: wanted $line: $(cat "$d/env")"
done

if [ "$failures" -ne 0 ]; then
    echo "check-macos.test.sh: $failures failed"
    exit 1
fi
echo "check-macos.test.sh: ok"
