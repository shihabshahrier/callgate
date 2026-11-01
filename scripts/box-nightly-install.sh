#!/usr/bin/env bash
# Installs the dev box's nightly checks (#83) from this checkout:
# box-nightly.sh as a root-owned copy (so a run cannot change what runs the
# next night), the systemd service and timer, and the settings file. Run it from
# a checkout of main, and again whenever these files change on main:
#
#   sudo scripts/box-nightly-install.sh <tracking issue number>
#
# It enables the timer only when the GitHub token is in place. To put it there,
# paste it into this command and press Ctrl-D, then run this script again:
#
#   sudo sh -c 'umask 077; cat > /etc/callgate-nightly/github-token'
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
systemctl cat ghrunner-firewall.service > /dev/null 2>&1 ||
    die "there is no ghrunner-firewall.service (the runner's firewall)"
source=$(cd "$(dirname "$0")" && pwd)

install -d -m 755 /usr/local/libexec/callgate-nightly /etc/callgate-nightly
install -m 755 "$source/box-nightly.sh" /usr/local/libexec/callgate-nightly/box-nightly.sh
printf 'BOX_NIGHTLY_ISSUE=%s\n' "$1" > /etc/callgate-nightly/env.new
chmod 644 /etc/callgate-nightly/env.new
mv /etc/callgate-nightly/env.new /etc/callgate-nightly/env
install -m 644 "$source/systemd/callgate-nightly.service" "$source/systemd/callgate-nightly.timer" \
    /etc/systemd/system/
install -d -o ghrunner -g ghrunner -m 750 /home/ghrunner/nightly
# The service may write only these; the runner normally has the toolchain ones already.
for dir in /home/ghrunner/.cargo /home/ghrunner/.rustup; do
    [ -d "$dir" ] || install -d -o ghrunner -g ghrunner -m 755 "$dir"
done
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/callgate-nightly.service /etc/systemd/system/callgate-nightly.timer

if [ -s /etc/callgate-nightly/github-token ]; then
    chown root:root /etc/callgate-nightly/github-token
    chmod 600 /etc/callgate-nightly/github-token
    systemctl enable --now callgate-nightly.timer
    systemctl list-timers callgate-nightly.timer --no-pager
else
    systemctl disable --now callgate-nightly.timer 2> /dev/null || true
    echo "Installed, but the timer is off: /etc/callgate-nightly/github-token is missing or empty."
    echo "Put the token there, then run this script again:"
    echo "  sudo sh -c 'umask 077; cat > /etc/callgate-nightly/github-token'"
fi
