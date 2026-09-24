#!/bin/sh
# Pulls the "local" benchmark images from bench/images.json and exports each
# one with `docker save` into bench/cache/<name>.tar (git-ignored).
# Idempotent: an existing tarball is kept unless --force is given.
#
# usage: bench/fetch.sh [--force] [name ...]
#   With no names, every image in the "local" set is fetched.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
manifest="$here/images.json"
cache="$here/cache"

force=0
if [ "${1:-}" = "--force" ]; then
    force=1
    shift
fi

command -v docker >/dev/null 2>&1 || {
    echo "fetch.sh: docker is required on PATH" >&2
    exit 1
}
mkdir -p "$cache"

# Every "local" entry is written on one line in images.json, so a line-wise
# scan is enough to read name and ref without a JSON parser.
sed -n '/"local"/,/\]/p' "$manifest" | grep '"ref"' | while IFS= read -r line; do
    name=$(printf '%s\n' "$line" | sed 's/.*"name": *"\([^"]*\)".*/\1/')
    ref=$(printf '%s\n' "$line" | sed 's/.*"ref": *"\([^"]*\)".*/\1/')
    tar="$cache/$name.tar"

    if [ "$#" -gt 0 ]; then
        wanted=0
        for n in "$@"; do
            [ "$n" = "$name" ] && wanted=1
        done
        [ "$wanted" -eq 1 ] || continue
    fi

    if [ -s "$tar" ] && [ "$force" -eq 0 ]; then
        echo "keep  $tar"
        continue
    fi
    echo "pull  $ref"
    docker pull --quiet "$ref" >/dev/null
    echo "save  $tar"
    docker save "$ref" -o "$tar.part"
    mv "$tar.part" "$tar"
done
echo "done: $(ls "$cache"/*.tar 2>/dev/null | wc -l | tr -d ' ') tarball(s) in $cache"
