#!/usr/bin/env bash
# Installs the dev box's nightly checks (#83, #86) from this checkout:
#
# - the run side, box-nightly.sh, and the report side, box-nightly-report.py, as
#   root-owned copies (so a run cannot change what runs the next night);
# - the systemd units: the mirror fetch and the report as ubuntu, the run as
#   ghrunner (the nightly's own user; the Actions runners run as ghr-callgate
#   and ghr-bb), and the timer;
# - ghrunner's rustup and the toolchains the checkout names (rust-toolchain.toml,
#   and the nightly, cargo-fuzz and cargo-nextest that CI pins), which the
#   run then keeps current itself;
# - the box's read-only mirror of callgate, /srv/git/callgate.git (ubuntu's,
#   readable by ghrunner), and the run directories, /var/lib/callgate-nightly
#   (ghrunner's, readable by ubuntu).
#
# It then checks, as ghrunner, that no GitHub credential is reachable and the
# mirror is readable but not writable, and enables the timer. Run it from a
# checkout of main, and again whenever these files change on main:
#
#   sudo scripts/box-nightly-install.sh <reports owner>/<name> <tracking issue number> <source owner>/<name>
#
# The reports go to the first repository and the mirror follows the third;
# they may differ (#540, F1). The report posts crash reproducers, so the
# reports' repository must be private: before it installs anything, this asks
# it with ubuntu's gh, as the report does, and refuses any answer but PRIVATE.
# A mirror that is already there must follow the source repository; one that
# follows another stops the install, before anything is written.
set -euo pipefail

die() {
    echo "box-nightly-install: error: $*" >&2
    exit 1
}
repository='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
if [ $# != 3 ] || ! [[ $1 =~ $repository ]] || ! [[ $2 =~ ^[1-9][0-9]*$ ]] || ! [[ $3 =~ $repository ]]; then
    echo "usage: sudo $0 <reports owner>/<name> <tracking issue number> <source owner>/<name>" >&2
    exit 2
fi
gh_repo=$1
issue=$2
source_repo=$3
mirror=/srv/git/callgate.git
[ "$(id -u)" = 0 ] || die "run it as root (sudo)"
[ "$(getent passwd ghrunner | cut -d: -f6)" = /home/ghrunner ] ||
    die "there is no ghrunner user with the home /home/ghrunner (the nightly's user)"
[ "$(getent passwd ubuntu | cut -d: -f6)" = /home/ubuntu ] ||
    die "there is no ubuntu user with the home /home/ubuntu (the user whose gh login posts)"
systemctl cat ghrunner-firewall.service > /dev/null 2>&1 ||
    die "there is no ghrunner-firewall.service (the runner's firewall)"
for tool in git jq python3 gh flock curl sha256sum; do
    command -v "$tool" > /dev/null || die "$tool is not installed"
done
runuser -u ubuntu -- gh auth status > /dev/null 2>&1 ||
    die "ubuntu's gh is not logged in, so the report could not post"
visibility=$(runuser -u ubuntu -- timeout 120 gh repo view "$gh_repo" --json visibility --jq .visibility 2> /dev/null) ||
    visibility=""
[ "$visibility" = PRIVATE ] ||
    die "$gh_repo is not a private repository, or gh did not say it is; the report posts only to a private one"
# --- mirror check (#540, F1) ---
# The <owner>/<name> a GitHub remote URL names, in lower case (GitHub's names
# ignore case); nothing for any other URL.
github_repository_of() {
    local url=${1%/}
    url=${url%.git}
    if [[ $url =~ ^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$ ]]; then
        echo "${BASH_REMATCH[2],,}"
    fi
}
if [ -e "$mirror" ]; then
    # Read as a file: git would refuse ubuntu's repository to root.
    origin=$(git config --file "$mirror/config" --get remote.origin.url 2> /dev/null) || origin=""
    if [ -z "$origin" ] || [ "$(github_repository_of "$origin")" != "${source_repo,,}" ]; then
        # Shown without a user:password@ part, which may hold a token (F2).
        shown=$origin
        if [[ $origin =~ ^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@(.*)$ ]]; then
            shown="${BASH_REMATCH[1]}${BASH_REMATCH[2]} (with a user:password@ part, not shown)"
        fi
        die "the mirror $mirror follows ${shown:-no origin}, not $source_repo; move it away, or pass the repository it follows"
    fi
fi
# --- end mirror check ---
source=$(cd "$(dirname "$0")" && pwd)
as_ghrunner() {
    runuser -u ghrunner -- env -i HOME=/home/ghrunner PATH=/usr/local/bin:/usr/bin:/bin \
        XDG_CONFIG_HOME=/home/ghrunner/nightly/.config "$@"
}

install -d -m 755 /usr/local/libexec/callgate-nightly /etc/callgate-nightly
install -m 755 "$source/box-nightly.sh" /usr/local/libexec/callgate-nightly/box-nightly.sh
install -m 644 "$source/box-nightly-report.py" /usr/local/libexec/callgate-nightly/box-nightly-report.py
printf 'BOX_NIGHTLY_ISSUE=%s\nBOX_NIGHTLY_GH_REPO=%s\n' "$issue" "$gh_repo" > /etc/callgate-nightly/env.new
chmod 644 /etc/callgate-nightly/env.new
mv /etc/callgate-nightly/env.new /etc/callgate-nightly/env

# Run directories: new files take the directory's group (setgid), so ubuntu
# reads them without ghrunner being in ubuntu's group.
install -d -o ghrunner -g ubuntu -m 2750 /var/lib/callgate-nightly
install -d -o ghrunner -g ghrunner -m 750 /home/ghrunner/nightly
# The run may write only these; the runner normally has the toolchain ones already.
for dir in /home/ghrunner/.cargo /home/ghrunner/.rustup; do
    [ -d "$dir" ] || install -d -o ghrunner -g ghrunner -m 755 "$dir"
done
runuser -u ubuntu -- install -d -m 700 /home/ubuntu/.local/state/callgate-nightly

# ghrunner's toolchains, from what this checkout names.
repo=$(cd "$source/.." && pwd)
channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$repo/rust-toolchain.toml")
mapfile -t components < <(sed -n 's/^components *= *\[\(.*\)\].*/\1/p' "$repo/rust-toolchain.toml" | tr -d '" ' | tr ',' '\n')
nightly=$(sed -n 's/^ *NIGHTLY: *\(nightly-[0-9-]*\) *$/\1/p' "$repo/.github/workflows/nightly.yml")
fuzz_version=$(sed -n '/cargo-fuzz@/{s/.*cargo-fuzz@\([0-9][0-9.]*\).*/\1/p;q;}' "$repo/.github/workflows/nightly.yml")
nextest_version=$(sed -n '/cargo-nextest@/{s/.*cargo-nextest@\([0-9][0-9.]*\).*/\1/p;q;}' "$repo/.github/workflows/ci.yml")
[[ $channel =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $nightly =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ &&
    $fuzz_version =~ ^[0-9.]+$ && $nextest_version =~ ^[0-9.]+$ ]] ||
    die "cannot read the toolchain versions from rust-toolchain.toml, nightly.yml and ci.yml"
as_ghrunner_home() {
    runuser -u ghrunner -- env -i HOME=/home/ghrunner PATH=/home/ghrunner/.cargo/bin:/usr/local/bin:/usr/bin:/bin \
        CARGO_TERM_COLOR=never "$@"
}
if [ ! -x /home/ghrunner/.cargo/bin/rustup ]; then
    # rustup-init over HTTPS from the Rust project, checked against its
    # published sha256 (which catches a corrupt download).
    url=https://static.rust-lang.org/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init
    download=$(runuser -u ghrunner -- mktemp -d)
    as_ghrunner_home curl --proto '=https' --tlsv1.2 -sSf -o "$download/rustup-init" "$url" ||
        die "cannot download $url"
    as_ghrunner_home curl --proto '=https' --tlsv1.2 -sSf -o "$download/rustup-init.sha256" "$url.sha256" ||
        die "cannot download $url.sha256"
    [ "$(sha256sum "$download/rustup-init" | cut -d ' ' -f 1)" = "$(cut -d ' ' -f 1 "$download/rustup-init.sha256")" ] ||
        die "rustup-init does not match its published sha256"
    chmod 755 "$download/rustup-init"
    as_ghrunner_home "$download/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
    rm -rf "$download"
fi
component_flags=()
for component in "${components[@]}"; do
    component_flags+=(--component "$component")
done
as_ghrunner_home rustup toolchain install "$channel" --profile minimal "${component_flags[@]}"
as_ghrunner_home rustup toolchain install "$nightly" --profile minimal
[ "$(as_ghrunner_home cargo "+$nightly" fuzz --version 2> /dev/null)" = "cargo-fuzz $fuzz_version" ] ||
    as_ghrunner_home cargo "+$nightly" install --locked "cargo-fuzz@$fuzz_version"
[ "$(as_ghrunner_home cargo "+$channel" nextest --version 2> /dev/null | cut -d ' ' -f 1,2)" = "cargo-nextest $nextest_version" ] ||
    as_ghrunner_home cargo "+$channel" install --locked "cargo-nextest@$nextest_version"
echo "toolchains for ghrunner: $channel (${components[*]}), $nightly, cargo-fuzz $fuzz_version, cargo-nextest $nextest_version"

if [ ! -d "$mirror" ]; then
    install -d -m 755 /srv/git
    install -d -o ubuntu -g ubuntu -m 755 "$mirror"
    runuser -u ubuntu -- env HOME=/home/ubuntu GIT_TERMINAL_PROMPT=0 \
        git clone --quiet --bare "https://github.com/$source_repo.git" "$mirror"
fi

install -m 644 "$source"/systemd/callgate-nightly.service "$source"/systemd/callgate-nightly-mirror.service \
    "$source"/systemd/callgate-nightly-report.service "$source"/systemd/callgate-nightly.timer /etc/systemd/system/
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/callgate-nightly.service /etc/systemd/system/callgate-nightly-mirror.service \
    /etc/systemd/system/callgate-nightly-report.service /etc/systemd/system/callgate-nightly.timer

# The run side must reach no GitHub credential (#86), and read the mirror only.
as_ghrunner gh auth status > /dev/null 2>&1 && die "gh is logged in as ghrunner; the run must hold no credential"
as_ghrunner test -r /home/ubuntu/.config/gh/hosts.yml && die "ghrunner can read ubuntu's gh login"
as_ghrunner git -c safe.directory=/srv/git/callgate.git ls-remote --exit-code file:///srv/git/callgate.git \
    refs/heads/main > /dev/null || die "ghrunner cannot read main from /srv/git/callgate.git"
as_ghrunner test -w /srv/git/callgate.git && die "ghrunner can write the mirror"
echo "checked: as ghrunner, gh is not logged in, ubuntu's login is unreadable, and the mirror is read-only"

systemctl enable --now callgate-nightly.timer
systemctl list-timers callgate-nightly.timer --no-pager
echo "A run now: sudo systemctl start --no-block callgate-nightly.service (its summary follows on $gh_repo#$issue)"
