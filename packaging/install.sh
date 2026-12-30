#!/bin/sh
# Installs callgate's four binaries on macOS or Linux:
#
#   curl --proto '=https' --tlsv1.2 -LsSf <release URL>/callgate-installer.sh | sh
#
# They go to ~/.local/bin, or to the directory CALLGATE_INSTALL_DIR names. All
# four are replaced, or none: a run that fails puts back what was there.
#
# This is the script's source. `cargo xtask release installer` writes the
# version and the archives' checksums into it at each release (#538).
#
# All of it is one function, called on the last line: a download that is cut
# short runs nothing.

do_install_callgate() {
    set -eu
    umask 022
    LC_ALL=C
    export LC_ALL
    unset TAR_OPTIONS

    version='@VERSION@'
    binaries='callgate-worker callgate-schema-worker callgate-typecheck callgate'
    tmp='' stage='' moved='' finished='' keep=''

    say() { printf '%s\n' "$*"; }
    fail() {
        printf 'callgate was not installed: %s\n' "$*" >&2
        exit 1
    }

    # At every exit. A run that did not finish puts each binary back. One that
    # cannot be is named, with where it is, and does not stop the next.
    clean_up() {
        trap '' HUP INT TERM
        if [ -z "$finished" ]; then
            for name in $moved; do
                if [ -e "$stage/old/$name" ] || [ -L "$stage/old/$name" ]; then
                    if ! mv -f "$stage/old/$name" "$dir/$name"; then
                        say "the $name that was there is in $stage/old" >&2
                        keep=yes
                    fi
                elif ! rm -f "${dir:?}/${name:?}"; then
                    say "$dir/$name is new, and could not be removed" >&2
                fi
            done
        fi
        if [ -n "$tmp" ]; then rm -rf "${tmp:?}"; fi
        if [ -n "$stage" ] && [ -z "$keep" ]; then rm -rf "${stage:?}"; fi
    }

    [ "$#" -eq 0 ] || fail 'it takes no arguments; CALLGATE_INSTALL_DIR names the directory'
    case "$version" in
        *@*) fail 'this is the source of the script; take the one of a release' ;;
    esac

    machine=$(uname -m)
    case "$(uname -s)" in
        Linux)
            case "$machine" in
                x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
                aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
                *) fail "there is no release for Linux on $machine" ;;
            esac
            ;;
        Darwin)
            # A shell under Rosetta 2 says x86_64 on Apple silicon.
            if [ "$(sysctl -n hw.optional.arm64 2> /dev/null || :)" = 1 ]; then
                machine=arm64
            fi
            case "$machine" in
                arm64) target=aarch64-apple-darwin ;;
                x86_64) target=x86_64-apple-darwin ;;
                *) fail "there is no release for macOS on $machine" ;;
            esac
            ;;
        *) fail "there is no release for $(uname -s) on $machine" ;;
    esac
    case "$target" in
        x86_64-unknown-linux-musl) checksum='@SHA256:x86_64-unknown-linux-musl@' ;;
        aarch64-unknown-linux-musl) checksum='@SHA256:aarch64-unknown-linux-musl@' ;;
        aarch64-apple-darwin) checksum='@SHA256:aarch64-apple-darwin@' ;;
        x86_64-apple-darwin) checksum='@SHA256:x86_64-apple-darwin@' ;;
    esac

    dir=${CALLGATE_INSTALL_DIR:-${HOME:?}/.local/bin}
    case "$dir" in
        /*) ;;
        *) fail "$dir is not an absolute path" ;;
    esac
    for name in $binaries; do
        if [ -d "$dir/$name" ]; then fail "$dir/$name is a directory"; fi
    done
    if command -v sha256sum > /dev/null 2>&1; then
        sha256='sha256sum'
    elif command -v shasum > /dev/null 2>&1; then
        sha256='shasum -a 256'
    else
        fail 'sha256sum or shasum is needed to check the download'
    fi
    for name in curl tar mktemp; do
        command -v "$name" > /dev/null 2>&1 || fail "$name is needed"
    done

    trap clean_up EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/callgate.XXXXXX")
    top="callgate-$version-$target"
    url="https://github.com/shihabshahrier/callgate/releases/download/v$version/$top.tar.gz"
    say "downloading $url"
    # -q: a ~/.curlrc cannot weaken this.
    curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 \
        -o "$tmp/archive" "$url" || fail 'the download failed'

    got=$($sha256 < "$tmp/archive")
    [ "${got%% *}" = "$checksum" ] || fail "the archive's checksum is not the release's"

    # The archive holds regular files, each once, and no other than these.
    tar -tzf "$tmp/archive" > "$tmp/names" || fail 'the archive cannot be read'
    tar -tvzf "$tmp/archive" > "$tmp/kinds" || fail 'the archive cannot be read'
    if grep -q -e '^[^-]' -e ' link to ' -e ' -> ' "$tmp/kinds"; then
        fail 'the archive holds something that is not a file'
    fi
    [ -z "$(sort "$tmp/names" | uniq -d)" ] || fail 'the archive holds a file twice'
    while IFS= read -r name; do
        case "$name" in
            "$top/callgate" | "$top/callgate-worker" | "$top/callgate-schema-worker" | \
                "$top/callgate-typecheck" | "$top/LICENSE" | "$top/NOTICE" | \
                "$top/THIRD-PARTY-NOTICES") ;;
            "$top/licenses/"*)
                case "${name#"$top/licenses/"}" in
                    '' | . | .. | *[!A-Za-z0-9._-]*) fail "the archive holds $name" ;;
                esac
                ;;
            *) fail "the archive holds $name" ;;
        esac
    done < "$tmp/names"

    # Unpacked beside where they go, so that each move is a rename.
    mkdir -p "$dir"
    stage=$(mktemp -d "$dir/.callgate-install.XXXXXX")
    mkdir "$stage/new" "$stage/old"
    for name in $binaries; do
        tar -xzof "$tmp/archive" -C "$stage/new" "$top/$name" || fail "the archive has no $name"
        chmod 755 "$stage/new/$top/$name"
        if [ -e "$dir/$name" ] || [ -L "$dir/$name" ]; then
            cp -pRP "$dir/$name" "$stage/old/$name"
        fi
    done
    says=$("$stage/new/$top/callgate" --version) || fail "this machine cannot run $target binaries"
    [ "$says" = "callgate $version" ] || fail "the archive's callgate says it is $says"

    for name in $binaries; do
        moved="$moved $name"
        mv -f "$stage/new/$top/$name" "$dir/$name"
    done
    finished=yes

    say "callgate $version is in $dir"
    case ":$PATH:" in
        *":$dir:"*) ;;
        *)
            say 'That directory is not on your PATH. Add this line to your shell profile:'
            say "  export PATH=\"$dir:\$PATH\""
            ;;
    esac
}

do_install_callgate "$@"
