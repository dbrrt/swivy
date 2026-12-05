# Database mirrors: `swivy db pack` and `swivy db update --mirror`

Spec 008 (US1/US2/US4). A mirror is a directory of static files that any
HTTP host (S3, GitHub Pages, a plain `nginx`) or a shared filesystem can
serve. Installing from one gives a CI runner a verified, ready-to-scan
database in seconds without parsing OSV.dev's dumps.

## Layout

```
index.json                       generations listed by the mirror + key_id
gen-<seq>/MANIFEST.swivym           the packed generation's manifest, verbatim
gen-<seq>/MANIFEST.sig           64-byte Ed25519 signature ++ one 32-byte BLAKE3 per shard
shards/<body_blake3 hex>.swivys     one immutable shard file per distinct body hash
```

`index.json`:

```json
{
  "generations": [
    {
      "seq": 42,
      "built_unix": 1790335621,
      "format_major": 1,
      "format_minor": 0,
      "manifest_blake3": "<64 hex>",
      "manifest_len": 18944,
      "shard_count": 37,
      "total_bytes": 412345678
    }
  ],
  "key_id": "<16 hex: first 8 bytes of BLAKE3(public key)>"
}
```

`<seq>` is the publisher's generation number, zero-padded hex exactly like
the local `gen-` directories. Shard files are content-addressed, so a new
generation only adds the shards that changed; `db pack` skips files the
mirror already has.

## What the signature covers

`MANIFEST.sig` is `Ed25519(manifest bytes || D)` followed by `D`, where `D`
is the concatenation of every shard's *whole-file* BLAKE3-256 in SHARD-table
order. The manifest alone pins each shard's `body_blake3`, which covers
`[4096, file_len)` but not the header, the section table or the page-0
padding, and a section table an attacker can rewrite would silently
redirect NAMES/KEYS lookups. Attesting the whole file closes that without
changing the on-disk format. A downloaded shard is accepted only when its
length equals the manifest row's `file_len`, its whole-file BLAKE3 equals
the signed digest and its body BLAKE3 equals the row. The tamper fuzz test
(`src/db/mirror.zig`, 50 seeds) flips one random byte in the manifest, the
signature file or a shard and asserts every install is rejected before
anything is published.

## Publishing

```sh
swivy db keygen --out mirror.key          # prints the public key (64 hex chars)
swivy db update                           # build or refresh the local generation
swivy db pack --out ./mirror --sign mirror.key [--db-dir <dir>]
rsync -a ./mirror/ user@host:/srv/swivy-mirror/   # or aws s3 sync, gh-pages, ...
```

`mirror.key` holds the 32-byte Ed25519 seed (`0600`, never overwritten).
Keep it outside the repository; rotating it means packing with the new key
and telling users the new public key (`index.json`'s `key_id` names the key
in use, so a stale pin fails fast with `KeyIdMismatch`).

## Installing

```sh
swivy db update --mirror https://host/swivy-mirror --mirror-key <64 hex>
SWIVY_MIRROR_KEY=<64 hex> swivy db update --mirror /mnt/shared/swivy-mirror
swivy db update --mirror ... --insecure-mirror     # no signature check; never in CI
swivy db status                                    # source: mirror <url> (mirror generation N, key ...)
```

The key comes from `--mirror-key`, then `SWIVY_MIRROR_KEY`, then the built-in
default (`mirror.default_public_key_hex`, unset until an official mirror
exists). Without any key the command refuses (exit 64) unless
`--insecure-mirror` is given.

What `install` does, in order:

1. fetch `index.json`; pick the newest generation whose `format_major` is
   this binary's (a newer major is skipped with an upgrade hint; none
   compatible is exit 1);
2. take `UPDATE.lock` (exit 75 when busy, `--wait` polls); if the current
   local generation's `SOURCE` already names this mirror manifest, exit 0
   with nothing to do;
3. fetch the manifest, check its length and BLAKE3 against the index,
   fetch `MANIFEST.sig` and verify the signature over the raw bytes, and
   only then parse the manifest; refuse a generation whose encoding
   identity (hash/name-norm/encoders versions) differs from this binary's;
4. for every SHARD row, reuse the local current generation's file when its
   signed whole-file digest matches (hard link, copy fallback); otherwise
   download `shards/<hash>.swivys` into `cache/mirror/<hash>.swivys.part` — one
   task per shard, `--parallel` at a time, resumed with `Range` on rerun,
   three attempts with backoff — and verify it;
5. claim a local generation directory, link everything into place, write
   the `SOURCE` sidecar, re-encode the manifest under the local
   `generation`/`previous_generation` (every table, string and `built_unix_ns`
   unchanged, except `BASE_ECO.zent_len`, zeroed because the mirror carries
   no `entries.zent` central-directory tables) and publish it through
   `publish.zig`'s P2–P4 sequence, then GC.

Any failure before step 5's publish removes the claimed directory and leaves
`CURRENT` untouched; the exit code is 1 and the reason is printed (`rejected:
SignatureInvalid`, `ShardMismatch`, ...). A partial `.part` whose bytes fail
verification is deleted so it is never resumed.

Freshness (`--db-max-age`, `db status`) uses the manifest's `built_unix_ns`
from the publisher, not the download time. After a mirror install, a plain
`swivy db update` against OSV.dev works as usual: the manifest carries the
upstream ETags, so unchanged ecosystems are carried forward by hard link.
