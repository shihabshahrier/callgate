#!/bin/sh
# Runs a release's filled installer on this machine, on the release's own files
# (#538). Usage: installer-smoke.sh <directory of the GitHub release's files>
#
# The release does not exist yet, so a stand-in for curl gives the installer
# the archive from the directory. Everything else is the machine's own.
set -eu

files=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
mkdir "$work/commands" "$work/home"
cat > "$work/commands/curl" << 'EOF'
#!/bin/sh
for url; do :; done
while [ "$1" != -o ]; do shift; done
exec cp "$FILES/${url##*/}" "$2"
EOF
chmod +x "$work/commands/curl"

FILES="$files" HOME="$work/home" PATH="$work/commands:$PATH" \
    sh "$files/callgate-installer.sh"
cd "$work/home/.local/bin"
for name in callgate callgate-worker callgate-schema-worker callgate-typecheck; do
    test -x "$name"
done
said=$(./callgate --version)
echo "$said"
grep -qF "version='${said#callgate }'" "$files/callgate-installer.sh"
printf 'version = 1\n\n[server.echo]\ncommand = "echo-mcp-server"\n' > "$work/smoke.toml"
./callgate check "$work/smoke.toml"
