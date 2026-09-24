default:
    @just --list

# Build the project
build:
    zig build

# Run the app (pass args after --)
run *args:
    zig build run -- {{args}}

# Run all tests
test:
    zig build test

# Check formatting
fmt-check:
    zig fmt --check .

# Format sources in place
fmt:
    zig fmt .

# Run formatting check and tests
ci: fmt-check test

# Benchmark z2 (and trivy if installed) on a ReleaseFast build; pass bench args after --
bench *args:
    zig build bench -Doptimize=ReleaseFast -- {{args}}

# Benchmark the committed fixtures and fail if a z2 median exceeds bench/budget.json
bench-check:
    zig build -Doptimize=ReleaseFast
    zig-out/bin/bench --set ci --check bench/budget.json --iterations 3 --z2 zig-out/bin/z2

# Build z2 in ReleaseFast with symbols and frame pointers for `perf record`
build-profile:
    zig build -Dprofile
