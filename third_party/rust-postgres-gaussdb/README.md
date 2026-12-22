# GaussDB / openGauss `sha256` authentication for rust-postgres

The storage controller, pageserver and `compute_ctl` talk to PostgreSQL through the
`tokio-postgres` fork. That fork cannot log in to GaussDB: with the default
`password_encryption_type = 2` the server stores `sha256<hex>` hashes and answers the
startup packet with a GaussDB-specific challenge carried inside the standard
`AuthenticationSASL` message (code 10). The stock driver only knows SCRAM, so the
handshake fails with a protocol error and every SQL connection is rejected.

`0001-gaussdb-sha256-auth.patch` adds the missing client half (+289/−2, 6 files):

| crate | change |
| --- | --- |
| `postgres-protocol` | new `authentication/gauss_sha256.rs` (PBKDF2-HMAC-SHA1 → HMAC-SHA256 client proof), `Message::AuthenticationGaussSha256` |
| `tokio-postgres` | handshake branch in `connect_raw.rs` that answers the GaussDB challenge |

It is generated against the fork's pinned base commit `f3cf448f` and touches nothing
else, so SCRAM/MD5 and the fork-only replication API (`CopyBothDuplex`,
`zenith_status_update`) keep working unchanged.

## How it is applied

The four driver crates stay on the approved fork (`branch = "neon"`); the patch is only
ever applied to a throw-away copy of that tree, and the two extra `[patch]` tables that
point cargo at that copy live in `Cargo.patch.toml` **next to this README**, not in the
committed workspace manifest:

1. materialize and patch the tree (same one-liner as every other in-repo patch):

   ```sh
   mkdir -p .deps && rm -rf .deps/rust-postgres \
     && cp -R /opt/neon-git-deps/rust-postgres .deps/rust-postgres \
     && patch -p1 -d .deps/rust-postgres < third_party/rust-postgres-gaussdb/0001-gaussdb-sha256-auth.patch
   ```

2. append `Cargo.patch.toml` to `Cargo.toml` and rewrite the single `[patch.crates-io]`
   `tokio-postgres` entry from the git source to the same path:

   ```sh
   cat third_party/rust-postgres-gaussdb/Cargo.patch.toml >> Cargo.toml
   sed -i '/^\[patch.crates-io\]$/,/^\[/ s|^tokio-postgres = { git = [^}]*}$|tokio-postgres = { path = ".deps/rust-postgres/tokio-postgres" }|' Cargo.toml
   ```

| table | entries |
| --- | --- |
| `[patch."https://codehub-g.huawei.com/opensourcecenter/neondatabase/rust-postgres.git"]` | `postgres`, `postgres-protocol`, `postgres-types`, `tokio-postgres` → `.deps/rust-postgres/<crate>` |
| `[patch.crates-io]` | `tokio-postgres` — path form in the build, git form in the repository, so `tokio-postgres-rustls` resolves to the same single copy |

Why a copy and not the mirror itself: cargo resolves a git dependency from the
**committed objects** named in `Cargo.lock`, so edits in the mirror's working tree are
never compiled. A path dependency (`.deps/rust-postgres`) is the only way to feed a
patched tree in without pushing a modified fork.

Why the tables are not committed: `.deps/` is git-ignored and only exists inside a build.
A clean checkout has to stay resolvable as-is, because `tools/clippy` (the CodeCheck gate)
and every other lint/CI job runs `cargo` on the bare repository — with a committed
`.deps` path entry those jobs die on `failed to read .../.deps/rust-postgres/Cargo.toml`
before a single lint runs. Keeping the manifest upstream-shaped also keeps `Cargo.lock`
minimal (the four `git+...?branch=neon` sources, nothing else).

Call sites (all one-liners, no helper script):

| file | stages |
| --- | --- |
| `.build_config/lakebase-neon/neon-storage.Dockerfile` | `plan` (before `cargo chef prepare`), `build` (before `cargo chef cook`, and again after `COPY . .` because cook dummies local packages and `COPY` restores the committed manifest) |
| `.build_config/lakebase-neon/compute-node.Dockerfile` | `neon-ext-build`, `compute-tools` |
| `build_codecov.sh` | UT build node — uses `git apply -p1` there, because that host is not guaranteed to ship GNU `patch` |

`patch`/`git apply` fail loudly (non-zero exit) if the pin moves and a hunk stops
matching, which is the desired behaviour: silently building an unpatched driver would
only show up as an authentication error at runtime.

## Local development

`.deps/` is git-ignored, so a fresh checkout builds the *unpatched* driver: `cargo check`,
`cargo metadata`, rust-analyzer and clippy all work without any setup, they just do not
contain the GaussDB handshake. To run against GaussDB locally, apply the two steps above
first; from the repo root, with the mirror available (the UT workspace downloads it to
`code/rust-postgres`), replace the `cp -R` source accordingly:

```sh
mkdir -p .deps && rm -rf .deps/rust-postgres \
  && cp -R code/rust-postgres .deps/rust-postgres \
  && patch -p1 -d .deps/rust-postgres < third_party/rust-postgres-gaussdb/0001-gaussdb-sha256-auth.patch
```

`git checkout Cargo.toml` afterwards restores the committed manifest.

Keep the patch LF-normalised (see `.gitattributes`); it is consumed by a POSIX `patch`.
