#!/bin/sh
# bench/parallel-check.sh — validates that N concurrent `z2 scan` processes
# against one shared local database do not serialize the way N concurrent
# `trivy image` processes against one shared trivy.db do, per the read
# path's "no locks, no reader-side mutable state" design (src/db/reader.zig,
# the only lock in the whole subsystem is db/publish.zig's writer-only
# UPDATE.lock). Not part of `just ci`/`bench-check`: ad hoc, real-DB,
# real-Trivy validation, run by hand.
#
# Usage: bench/parallel-check.sh [--z2 <path>] [--db-dir <dir>] [--tar-dir <dir>]
#
# Needs 5 real (non-fixture) tarballs under --tar-dir (default bench/cache,
# git-ignored): python.tar, node.tar, golang.tar, ruby.tar, ubuntu.tar —
# fetch with `bench/fetch.sh python-3.12 node-20 ...` or point --tar-dir at
# any 5 tarballs of your own naming (edit IMAGES below). The committed `ci`
# fixtures under testdata/ are too small (near-zero real findings) to put
# any real load on either tool's database.
#
# For each tool, runs the same N images two ways:
#   sequential  — one after another, sum of wall times
#   parallel    — all N launched at once, wall time from first spawn to
#                 last exit
# If a tool's database serializes concurrent readers, "parallel" stays
# close to "sequential" (no overlap gained); if reads are lock-free,
# "parallel" approaches the slowest single scan (near-full overlap).

set -eu

Z2=zig-out/bin/z2
DB_DIR=bench/parity/db
TAR_DIR=bench/cache
IMAGES="python node golang ruby ubuntu"

while [ $# -gt 0 ]; do
    case "$1" in
        --z2) Z2=$2; shift 2 ;;
        --db-dir) DB_DIR=$2; shift 2 ;;
        --tar-dir) TAR_DIR=$2; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 64 ;;
    esac
done

if [ ! -x "$Z2" ]; then
    echo "z2 binary not found or not executable: $Z2 (build it first: zig build -Doptimize=ReleaseFast)" >&2
    exit 1
fi
if [ ! -d "$DB_DIR" ]; then
    echo "z2 database not found: $DB_DIR (build it first: just parity-db)" >&2
    exit 1
fi
if ! command -v trivy >/dev/null 2>&1; then
    echo "trivy not on PATH" >&2
    exit 1
fi
for img in $IMAGES; do
    if [ ! -f "$TAR_DIR/$img.tar" ]; then
        echo "missing $TAR_DIR/$img.tar (fetch it, or pass --tar-dir/edit IMAGES)" >&2
        exit 1
    fi
done

now_ns() { date +%s%N; }

ms_since() {
    start=$1
    end=$(now_ns)
    echo $(( (end - start) / 1000000 ))
}

echo "images: $IMAGES"
echo "z2: $Z2 ($($Z2 --version))"
echo "trivy: $(trivy --version | head -1)"
echo

# --- z2, sequential ---------------------------------------------------
start=$(now_ns)
for img in $IMAGES; do
    "$Z2" scan --tar "$TAR_DIR/$img.tar" --db-only --db-dir "$DB_DIR" --format json >/dev/null 2>/dev/null || true
done
z2_seq_ms=$(ms_since "$start")

# --- z2, parallel -------------------------------------------------------
start=$(now_ns)
for img in $IMAGES; do
    "$Z2" scan --tar "$TAR_DIR/$img.tar" --db-only --db-dir "$DB_DIR" --format json >/dev/null 2>/dev/null &
done
wait
z2_par_ms=$(ms_since "$start")

# --- trivy, sequential ---------------------------------------------------
start=$(now_ns)
for img in $IMAGES; do
    trivy image --input "$TAR_DIR/$img.tar" --skip-db-update --format json >/dev/null 2>/dev/null || true
done
trivy_seq_ms=$(ms_since "$start")

# --- trivy, parallel ------------------------------------------------------
start=$(now_ns)
for img in $IMAGES; do
    trivy image --input "$TAR_DIR/$img.tar" --skip-db-update --format json >/dev/null 2>/dev/null &
done
wait
trivy_par_ms=$(ms_since "$start")

echo "TOOL   SEQUENTIAL ms   PARALLEL ms   OVERLAP (seq/par, higher = more concurrency gained)"
printf "z2     %14d   %11d   %.2fx\n" "$z2_seq_ms" "$z2_par_ms" "$(awk "BEGIN { print $z2_seq_ms / $z2_par_ms }")"
printf "trivy  %14d   %11d   %.2fx\n" "$trivy_seq_ms" "$trivy_par_ms" "$(awk "BEGIN { print $trivy_seq_ms / $trivy_par_ms }")"
echo
printf "z2 parallel / trivy parallel: %.2fx (>= 1 means z2 wins the parallel case)\n" "$(awk "BEGIN { print $trivy_par_ms / $z2_par_ms }")"
