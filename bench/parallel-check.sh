#!/bin/sh
# bench/parallel-check.sh — validates that N concurrent `swivy scan` processes
# against one shared local database do not serialize the way N concurrent
# `trivy image` processes against one shared trivy.db do, per the read
# path's "no locks, no reader-side mutable state" design (src/db/reader.zig,
# the only lock in the whole subsystem is db/publish.zig's writer-only
# UPDATE.lock). Not part of `just ci`/`bench-check`: ad hoc, real-DB,
# real-Trivy validation, run by hand.
#
# Usage: bench/parallel-check.sh [--swivy <path>] [--db-dir <dir>] [--tar-dir <dir>]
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

SWIVY=zig-out/bin/swivy
DB_DIR=bench/parity/db
TAR_DIR=bench/cache
IMAGES="python node golang ruby ubuntu"

while [ $# -gt 0 ]; do
    case "$1" in
        --swivy) SWIVY=$2; shift 2 ;;
        --db-dir) DB_DIR=$2; shift 2 ;;
        --tar-dir) TAR_DIR=$2; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 64 ;;
    esac
done

if [ ! -x "$SWIVY" ]; then
    echo "swivy binary not found or not executable: $SWIVY (build it first: zig build -Doptimize=ReleaseFast)" >&2
    exit 1
fi
if [ ! -d "$DB_DIR" ]; then
    echo "swivy database not found: $DB_DIR (build it first: just parity-db)" >&2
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
echo "swivy: $SWIVY ($($SWIVY --version))"
echo "trivy: $(trivy --version | head -1)"
echo

# --- swivy, sequential ---------------------------------------------------
start=$(now_ns)
for img in $IMAGES; do
    "$SWIVY" scan --tar "$TAR_DIR/$img.tar" --db-only --db-dir "$DB_DIR" --format json >/dev/null 2>/dev/null || true
done
swivy_seq_ms=$(ms_since "$start")

# --- swivy, parallel -------------------------------------------------------
start=$(now_ns)
for img in $IMAGES; do
    "$SWIVY" scan --tar "$TAR_DIR/$img.tar" --db-only --db-dir "$DB_DIR" --format json >/dev/null 2>/dev/null &
done
wait
swivy_par_ms=$(ms_since "$start")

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
printf "swivy     %14d   %11d   %.2fx\n" "$swivy_seq_ms" "$swivy_par_ms" "$(awk "BEGIN { print $swivy_seq_ms / $swivy_par_ms }")"
printf "trivy  %14d   %11d   %.2fx\n" "$trivy_seq_ms" "$trivy_par_ms" "$(awk "BEGIN { print $trivy_seq_ms / $trivy_par_ms }")"
echo
printf "swivy parallel / trivy parallel: %.2fx (>= 1 means swivy wins the parallel case)\n" "$(awk "BEGIN { print $trivy_par_ms / $swivy_par_ms }")"
