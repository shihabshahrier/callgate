#!/usr/bin/env bash
# Installs the dev box's nightly checks (#83, #86) from this checkout:
#
# - the run side, box-nightly.sh, and the report side, box-nightly-report.py, as
#   root-owned copies (so a run cannot change what runs the next night);
# - the systemd units: the mirror fetch and the report as ubuntu, the run as
#   ghrunner, and the timer;
# - the box's read-only mirror of callgate, /srv/git/callgate.git (ubuntu's,
#   readable by ghrunner), and the run directories, /var/lib/callgate-nightly
#   (ghrunner's, readable by ubuntu).
#
# It then checks, as ghrunner, that no GitHub credential is reachable and the
# mirror is readable but not writable, and enables the timer. Run it from a
# checkout of main, and again whenever these files change on main:
#
#   sudo scripts/box-nightly-install.sh <tracking issue number>
set -euo pipefail

die() {
    echo "box-nightly-install: error: $*" >&2
    exit 1
}
if [ $# != 1 ] || ! [[ $1 =~ ^[1-9][0-9]*$ ]]; then
    echo "usage: sudo $0 <tracking issue number>" >&2
    exit 2
fi
[ "$(id -u)" = 0 ] || die "run it as root (sudo)"
[ "$(getent passwd ghrunner | cut -d: -f6)" = /home/ghrunner ] ||
    die "there is no ghrunner user with the home /home/ghrunner (the GitHub Actions runner's user)"
[ "$(getent passwd ubuntu | cut -d: -f6)" = /home/ubuntu ] ||
    die "there is no ubuntu user with the home /home/ubuntu (the user whose gh login posts)"
systemctl cat ghrunner-firewall.service > /dev/null 2>&1 ||
    die "there is no ghrunner-firewall.service (the runner's firewall)"
for tool in git jq python3 gh flock; do
    command -v "$tool" > /dev/null || die "$tool is not installed"
done
runuser -u ubuntu -- gh auth status > /dev/null 2>&1 ||
    die "ubuntu's gh is not logged in, so the report could not post"
source=$(cd "$(dirname "$0")" && pwd)
as_ghrunner() {
    runuser -u ghrunner -- env -i HOME=/home/ghrunner PATH=/usr/local/bin:/usr/bin:/bin \
        XDG_CONFIG_HOME=/home/ghrunner/nightly/.config "$@"
}

install -d -m 755 /usr/local/libexec/callgate-nightly /etc/callgate-nightly
install -m 755 "$source/box-nightly.sh" /usr/local/libexec/callgate-nightly/box-nightly.sh
install -m 644 "$source/box-nightly-report.py" /usr/local/libexec/callgate-nightly/box-nightly-report.py
printf 'BOX_NIGHTLY_ISSUE=%s\n' "$1" > /etc/callgate-nightly/env.new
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

if [ ! -d /srv/git/callgate.git ]; then
    install -d -m 755 /srv/git
    install -d -o ubuntu -g ubuntu -m 755 /srv/git/callgate.git
    runuser -u ubuntu -- env HOME=/home/ubuntu GIT_TERMINAL_PROMPT=0 \
        git clone --quiet --bare https://github.com/shihabshahrier/callgate.git /srv/git/callgate.git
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
echo "A run now: sudo systemctl start --no-block callgate-nightly.service (its summary follows on #$1)"
