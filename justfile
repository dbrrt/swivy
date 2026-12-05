default:
    @just --list

# Build the project
build:
    zig build

# Run the app (pass args after --)
run *args:
    zig build run -- {{args}}

# Scan an image (registry reference, e.g. alpine:3.20) — pass extra swivy scan flags after the image
scan image *args:
    zig build run -- scan {{image}} {{args}}

# Show the local vulnerability database's generation, build/refresh time, age and per-ecosystem metadata
db-status *args:
    zig build run -- db status {{args}}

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

# Benchmark swivy (and trivy if installed) on a ReleaseFast build; pass bench args after --
bench *args:
    zig build bench -Doptimize=ReleaseFast -- {{args}}

# Benchmark the committed fixtures and fail if a swivy median exceeds bench/budget.json
bench-check:
    zig build -Doptimize=ReleaseFast
    zig-out/bin/bench --set ci --check bench/budget.json --iterations 3 --swivy zig-out/bin/swivy

# Build swivy in ReleaseFast with symbols and frame pointers for `perf record`
build-profile:
    zig build -Dprofile

# Live registry benchmark (spec 007 T006, like-for-like since 008 T011): needs the network, docker, trivy and bench/parity/db (`just parity-db`); never run by CI. `just bench-live --mirror mirror.gcr.io` when Docker Hub's anonymous pull limit is spent (args go straight after the recipe name: just forwards a `--` literally)
bench-live *args:
    zig build bench -Doptimize=ReleaseFast -- --set live --iterations 3 --db-dir bench/parity/db {{args}}

# Build the swivy database the parity run scans against (spec 007 US1): the 10 OSV.dev ecosystems the reference images need, into bench/parity/db (git-ignored, ~2 GB)
parity-db:
    zig build -Doptimize=ReleaseFast
    zig-out/bin/swivy db update --db-dir bench/parity/db --ecosystems "Alpine,Debian,Ubuntu,Red Hat,npm,PyPI,Maven,RubyGems,Go,crates.io"

# Trivy parity on the pinned reference images (spec 007 US1); needs docker, trivy's DB (`trivy image --download-db-only`), bench/parity/db (`just parity-db`); args after --
parity *args:
    zig build parity -Doptimize=ReleaseFast -- --db-dir bench/parity/db {{args}}

# Fail on any unexplained swivy/Trivy difference (what the gated CI parity job runs)
parity-check:
    zig build parity -Doptimize=ReleaseFast -- --db-dir bench/parity/db --check

# Cross-compile stripped ReleaseFast swivy for x86_64-linux-musl, aarch64-linux-musl and aarch64-macos into dist/<target>/swivy (+ dist/SHA256SUMS, written by build.zig), then smoke-test the host binary and the sums
release:
    zig build release
    dist/x86_64-linux-musl/swivy --version
    cd dist && sha256sum -c SHA256SUMS

# Fail when ../zocker HEAD differs from the commit pinned in zocker.lock
zocker-check:
    #!/usr/bin/env sh
    set -eu
    locked=$(tr -d '[:space:]' < zocker.lock)
    head=$(git -C ../zocker rev-parse HEAD)
    if [ "$locked" != "$head" ]; then
        echo "zocker-check: ../zocker HEAD is $head but zocker.lock pins $locked" >&2
        echo "zocker-check: update zocker.lock (git -C ../zocker rev-parse HEAD > zocker.lock) or check out the pinned commit" >&2
        exit 1
    fi
    # CI checks zocker out from GitHub at the pinned commit, so a pin that
    # only exists locally (unpushed) breaks CI at the checkout step. Checked
    # against the last-fetched remote-tracking branches; skipped when there
    # are none (a CI checkout by SHA has no origin/* refs).
    if [ -n "$(git -C ../zocker branch -r 2>/dev/null)" ] \
        && [ -z "$(git -C ../zocker branch -r --contains "$locked" 2>/dev/null)" ]; then
        echo "zocker-check: $locked is on no remote-tracking branch of ../zocker (last fetch); push zocker (or fetch it) before enabling CI, which checks zocker out from GitHub at that commit" >&2
        exit 1
    fi
    echo "zocker-check: ../zocker is at the locked commit $head"

# Build the documentation site (docs/site/, mdBook) to docs/site/book/ — needs `mdbook` on PATH
docs-build:
    mdbook build docs/site

# Build and serve the documentation site locally at http://localhost:3000 with live reload
docs-serve:
    mdbook serve docs/site

# Serve the documentation site locally with live reload and open it in the default browser
doc:
    mdbook serve --open docs/site
