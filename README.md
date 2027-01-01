# git-pack

[![CI](https://github.com/mueezahmed455/git-pack/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/git-pack/actions/workflows/ci.yml)

Zero-dependency, pure-`std` Rust implementation of Git's Packfile v2 (`.pack`) and Pack Index v2 (`.idx`) format, including an RFC 1950/1951 zlib/DEFLATE decompressor, binary delta reconstructor (`OFS_DELTA` and `REF_DELTA`), CRC32 checker, and FIPS 180-4 SHA-1 verifier.

## Features

- **Zero external crates** — built exclusively on Rust `std` (edition 2024).
- **RFC 1950 / RFC 1951 zlib + DEFLATE** (`src/inflate.rs`) — supports stored (`BTYPE=00`), fixed Huffman (`BTYPE=01`), and dynamic Huffman (`BTYPE=10`, including RLE code-length symbols `16`/`17`/`18`) blocks with 9-bit fast lookup tables, exact input byte consumption for back-to-back streams, Adler-32 validation, and bounded output allocation.
- **Git Delta Reconstruction** (`src/delta.rs`) — decodes source/target varints, copy commands (including `size == 0` -> `0x10000`), and literal inserts with checked bounds and exact size verification.
- **Pack Index v2** (`src/idx.rs`) — parses `\xfftOc` v2 headers, 256-entry fanout tables, sorted OID tables, IEEE CRC32 tables, 32-bit + 64-bit large offset tables, and trailing pack/index SHA-1 checksums, with `O(log N)` fanout-narrowed binary search.
- **Packfile v2** (`src/pack.rs`) — parses `PACK` v2 headers, entry type/size varints, `OFS_DELTA` negative varint offsets, and `REF_DELTA` OID references; resolves delta chains iteratively with cycle detection, depth limits (`512`), and a memory-bounded offset cache.
- **FIPS 180-4 SHA-1** (`src/sha1.rs`) — streaming SHA-1 and Git object hashing (`"<type> <len>\0<payload>"`).

## Usage

```sh
# Verify a packfile (and its companion .idx, CRC32, and every object's SHA-1)
cargo run --release -- verify path/to/pack-<hash>.pack

# Extract a raw object payload by 40-char hex OID
cargo run --release -- cat path/to/pack-<hash>.pack <hex-oid>

# Inspect and verify all packfiles inside a Git repository
cargo run --release -- inspect path/to/repo

# Run end-to-end benchmark against a freshly generated Git repository
cargo run --release -- --bench
```

## Real `git` Interoperability

Integration tests (`tests/git_interop.rs`) invoke the system `git` binary to create repositories with nested trees, edited multi-KB text files, incompressible binary blobs, and annotated tags, then verify:

- **`git gc --aggressive`** (`OFS_DELTA` packfile): verified against `git verify-pack -v`, and every single object in the packfile is compared byte-for-byte with `git cat-file <type>` and `git cat-file -p`.
- **`git pack-objects` + `git index-pack`** (`REF_DELTA` packfile): forces `REF_DELTA` encoding and validates every reconstructed object byte-for-byte against `git cat-file`.
- **CLI end-to-end**: tests `verify`, `inspect`, and `cat` against real packed repositories.

## Benchmark

Measured locally on Apple M1 Pro (16 GB, `rustc 1.98.1`, `cargo run --release -- --bench`), verifying a real `git gc --aggressive` packfile from a 150-commit repository (parsing `.idx` + `.pack`, decompressing all streams, reconstructing all delta chains, verifying pack/idx SHA-1, per-object Git SHA-1, and per-entry CRC32):

```text
commits:     150
objects:     605 (commits: 150, trees: 300, blobs: 155, tags: 0)
deltas:      289 (ofs: 289, ref: 0, max depth: 16)
size:        57395 bytes packed -> 3015312 bytes unpacked (52.54x)
iterations:  34 (median: 14.83 ms, best: 14.64 ms)
throughput:  40806 objs/sec | 193.96 MiB/sec (unpacked + SHA-1 + CRC32)
```

## Architecture

```text
src/
├── lib.rs      # Oid, ObjectKind, Object, PackError
├── sha1.rs     # FIPS 180-4 streaming SHA-1 + Git object hashing
├── inflate.rs  # RFC 1950 zlib + RFC 1951 DEFLATE decompressor + Adler-32
├── delta.rs    # Git binary delta patch applicator
├── idx.rs      # Pack Index v2 parser, 64-bit offsets, CRC32, O(log N) lookup
├── pack.rs     # Packfile v2 parser, iterative delta resolver, full verifier
└── main.rs     # CLI (verify, cat, inspect, --bench)
```

## Scope & Limits

- **Read/verify only**: does not write packfiles, generate deltas, or repack repositories.
- **SHA-1 v2 format**: supports Git Packfile v2 and Pack Index v2 (SHA-1 object format). SHA-256 repositories, multi-pack indexes (`multi-pack-index`), and bitmap indexes (`.bitmap`) are out of scope.
- **Self-contained packs**: thin packs whose `REF_DELTA` bases live outside the packfile are rejected with `ObjectNotFound`.
- **In-memory buffering**: reads the packfile into memory with a 256 MiB per-object safety cap and a 128 MiB delta cache budget; memory-mapping multi-gigabyte monorepo packs is not implemented.

## License

MIT — see [LICENSE](LICENSE).
