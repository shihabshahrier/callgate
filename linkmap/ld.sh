#!/bin/sh
# The default linker driver, with a link map beside it. Nothing else changes.
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=
prev=
for arg in "$@"; do
  [ "$prev" = -o ] && out=$arg
  prev=$arg
done
case "$(basename -- "${out:-none}")" in
  callgate*)
    mkdir -p "$here/maps"
    printf '%s\n' "$@" > "$here/maps/$(basename -- "$out").args"
    if [ "$(uname -s)" = Darwin ]; then flag=-map; else flag=-Map; fi
    exec cc "$@" "-Wl,$flag,$here/maps/$(basename -- "$out").map" ;;
  *) exec cc "$@" ;;
esac
