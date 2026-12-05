# Research: Streaming Registry Acquisition

1. **Streaming HTTP bodies** — `std.http.Client.Response.reader(transfer_buffer)`
   returns an `Io.Reader` over the body; chain it into `std.compress.zstd`
   or `flate` decompressors and then `std.tar.Iterator`. Verify the blob
   digest by wrapping the raw body reader with a SHA-256 hashing reader before
   decompression (digest is over compressed bytes).
2. **Tarball layers without buffering** — index the outer tar once
   (header offsets and sizes of every entry), then each layer task uses a
   positional-read reader (`readPositional` at offset+pos, bounded by size)
   as its stream source. No shared file cursor, no locks.
3. **OCI layout** — `index.json` → manifest blob → layer blobs at
   `blobs/<algo>/<hex>`; layers stream from files directly.
4. **Registry API** — `GET /v2/<name>/manifests/<ref>` with Accept headers
   for OCI index/manifest and Docker v2 schema2/list; on 401 parse
   `WWW-Authenticate: Bearer realm=...,service=...,scope=...`, fetch a token
   (Basic creds if available), retry. Blobs `GET /v2/<name>/blobs/<digest>`,
   follow redirects (CDN), `Range: bytes=<n>-` on resume. Schema 1 → clear
   error. Foreign layers (`vnd.docker.image.rootfs.foreign.diff.tar.gzip`) →
   skipped with a warning.
5. **Media types → decompressor** — `*.tar+gzip`/`*.tar.gzip` → flate gzip;
   `*.tar+zstd` → zstd; `*.tar` → identity; unknown → sniff magic bytes.
6. **Layer cache format** — `z2lc` magic, u16 version, digest, then
   length-prefixed records: kind, path, data; whiteouts; os-release. Written
   to a temp file and renamed into place (atomic); readers ignore files with
   an unknown version. Cache hit skips download and extraction entirely.
7. **Concurrency cap** — parent spawns layer tasks in waves of `--parallel`
   using `Io.Group` per wave; simpler than a semaphore and keeps
   slot-exclusive ownership.
8. **Credentials** — parse `~/.docker/config.json`: `auths[host].auth`
   (base64 `user:pass`), `credHelpers[host]` or `credsStore` → run
   `docker-credential-<name> get` with the server URL on stdin, parse
   `{Username,Secret}`. Env `SWIVY_REGISTRY_TOKEN` and CLI flags override.
