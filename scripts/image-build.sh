#!/usr/bin/env bash
# Builds callgate's container image for this machine's platform (OPS-004,
# #692) and saves it as an archive. Nothing is compiled for the image and
# nothing is pushed: its binaries are those of the platform's npm archive,
# which `cargo xtask npm-platform` packs with the license files beside them.
#
# Usage: image-build.sh <platform.tgz> <out.oci.tar> <tag>
#
#   <platform.tgz>  shahriar-labs-callgate-linux-<arch>-<version>.tgz
#   <out.oci.tar>   where `docker save` writes the image
#   <tag>           the local name the image gets
#
# The staged directory holds the image's whole file system: BuildKit gives a
# directory it makes the mode of what is copied into it, so each one is made
# here with its own. Needs docker with BuildKit, and cargo.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 <platform.tgz> <out.oci.tar> <tag>" >&2
  exit 2
fi
archive=$1 out=$2 tag=$3
repo=$(cd "$(dirname "$0")/.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

mkdir "$stage/package"
tar -xzf "$archive" -C "$stage/package" --strip-components=1 --no-same-owner package

root=$stage/context/root
doc=$root/usr/share/doc/callgate
umask 022
install -d -m 755 "$stage/context" "$root/usr/local/bin" "$doc/licenses" "$root/etc/ssl/certs" \
  "$root/home" "$root/var/lib"
install -d -m 1777 "$root/tmp"
install -d -m 755 "$stage/context/private/home" "$stage/context/private/lib"
install -d -m 700 "$stage/context/private/home/nonroot" "$stage/context/private/lib/callgate"
for name in callgate callgate-worker callgate-schema-worker callgate-typecheck; do
  install -m 755 "$stage/package/bin/$name" "$root/usr/local/bin/$name"
done
install -m 644 "$stage/package/LICENSE" "$stage/package/NOTICE" \
  "$stage/package/THIRD-PARTY-NOTICES" "$doc/"
install -m 644 "$stage/package/licenses/"* "$doc/licenses/"
(cd "$repo" && cargo xtask package roots "$root/etc/ssl/certs/ca-certificates.crt")
chmod 644 "$root/etc/ssl/certs/ca-certificates.crt"

# No cache: BuildKit takes a directory whose mode alone changed as the same one.
docker build --no-cache --pull=false --tag "$tag" --file "$repo/packaging/docker/Dockerfile" "$stage/context"
docker save --output "$out" "$tag"

# What `docker save` writes depends on docker's version and image store. This
# says which form it is; `cargo xtask package verify` refuses one it cannot read.
docker version --format 'docker {{.Server.Version}}'
docker info --format 'image store: {{.Driver}} {{.DriverStatus}}'
python3 -I - "$out" <<'PY'
import json, sys, tarfile
with tarfile.open(sys.argv[1]) as archive:
    names = set(archive.getnames())
    print("archive:", "an OCI layout" if {"oci-layout", "index.json"} <= names else "not an OCI layout",
          "with docker's manifest.json" if "manifest.json" in names else "")
    if "index.json" in names:
        for entry in json.load(archive.extractfile("index.json"))["manifests"]:
            print("  ", entry["mediaType"], entry["digest"])
PY
