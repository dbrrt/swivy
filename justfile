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
