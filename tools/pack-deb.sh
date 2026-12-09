#!/bin/sh
# Pack a static swivy binary as a .deb that installs /usr/bin/swivy.
# usage: pack-deb.sh <binary> <debian-arch> <version> <out.deb>
set -eu
if [ "$#" -ne 4 ]; then
  echo "usage: pack-deb.sh <binary> <debian-arch> <version> <out.deb>" >&2
  exit 1
fi
bin=$1
arch=$2
version=$3
out=$4
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/DEBIAN" "$root/usr/bin"
chmod 755 "$root" "$root/usr" "$root/usr/bin"
install -m 755 "$bin" "$root/usr/bin/swivy"
cat > "$root/DEBIAN/control" <<EOF
Package: swivy
Version: ${version}
Section: utils
Priority: optional
Architecture: ${arch}
Maintainer: David Barrat <david@barrat.io>
Description: Container image vulnerability scanner
EOF
mkdir -p "$(dirname "$out")"
dpkg-deb --root-owner-group --build "$root" "$out"
