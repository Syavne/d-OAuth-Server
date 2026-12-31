# Contributing

How to build, test, and change the d-OAuth-Server authorization server. The rules here
are enforced by CI, so a change that skips them will not merge.

## Purpose

This guide is for anyone editing the Rust source. It covers prerequisites, the
quality gates, module conventions, the test-driven workflow, commit style, and
the documentation contract. Operators looking to run the server should start
with [QUICKSTART.md](QUICKSTART.md) and [OPERATIONS.md](OPERATIONS.md), and
find any other guide through [the documentation index](README.md).

## Prerequisites

- The Rust toolchain pinned in `rust-toolchain.toml` (an exact version, 1.100.0,
  with `rustfmt`, `clippy`, and `llvm-tools-preview`). `rustup` installs it
  automatically on first build.
- [`cargo-nextest`](https://nexte.st/) for the test suite:
  `cargo install cargo-nextest --locked`.
- Docker, to run the shared test Postgres and Redis from
  `compose.test.yaml` (`docker compose -f compose.test.yaml up -d`), and for
  the handful of suites that still use `testcontainers` (see
  [Database-backed tests](#database-backed-tests)).
- `sqlx-cli` only when you add or change a SQL query or a migration:
  `cargo install sqlx-cli --locked --features runtime-tokio,tls-rustls-ring`.

The crate uses edition 2024 and the rustfmt settings in `rustfmt.toml`
(2-space indent, `StdExternalCrate` import grouping). Import grouping is an
unstable rustfmt option, so check formatting with the dated nightly rustfmt
that CI's `fmt` leg installs: `cargo +nightly-2026-10-01 fmt --check`
(`rustup component add rustfmt --toolchain nightly-2026-10-01` once).

## Build

```bash
cargo build --locked            # debug
cargo build --locked --release  # release (thin LTO, stripped)
```

The build is offline-safe for SQL: with `SQLX_OFFLINE=true` the `query!` macros
compile against the committed `.sqlx/` cache, so no database is needed at build
time. The Docker build relies on exactly this. When a query or a migration
changes, regenerate and commit the cache. CI runs the check form and fails if
the committed cache is stale:

```bash
cargo sqlx prepare --check --workspace   # CI gate
cargo sqlx prepare --workspace           # regenerate the cache
```

### Keeping `target/` from growing without bound

The dev profile builds with `debug = "line-tables-only"` (`Cargo.toml`). Stock
dev debuginfo made every artifact of this crate about 390 MB, roughly 90% of it
`.debug_*` sections, and Cargo never garbage-collects superseded build units:
every dependency bump and every clippy, nextest, `llvm-cov`, or `cargo mutants`
flavour leaves another full set behind, which is how `target/` reached 161 GB.
For a debugging session that needs local variables, ask for full debuginfo per
invocation instead of editing the profile:
`RUSTFLAGS='-C debuginfo=2' cargo build`.

Nothing prunes the build directory, so expect tens of gigabytes between cleans.
The surgical prune keeps the live fingerprints and rebuilds only what is
missing (about half a minute here); `cargo clean` also works and costs a full
rebuild of the dependency graph. Everything under these directories is derived,
and the committed `.sqlx/` cache means a clean build still needs no database.
Do not delete `fuzz/corpus/`: those are seed inputs, not build output.

```bash
find target/debug/build -mindepth 1 -maxdepth 2 -type d ! -newermt '-14 days' \
  -prune -print0 | xargs -0 rm -rf      # unit directories Cargo left behind
rm -rf target/debug/incremental            # costs only a slower first rebuild
rm -rf target/llvm-cov-target              # the coverage target dir
rm -rf fuzz/target                         # the fuzz workspace target dir
```

## Quality gates

Run all of these before opening a change. CI runs this set plus additional
gates: `cargo sqlx prepare --check --workspace` (only when `migrations/`,
`src/db/`, or `.sqlx/` changed), the fuzz targets (`cargo fuzz build`, only when
`fuzz/` or `src/` changed), the ClusterFuzzLite PR leg (path-scoped the same
way, see [Fuzzing](#fuzzing)), coverage on `master` only (see
[Coverage gate](#coverage-gate)), `cargo mutants`, `miri`, and the separate
`.github/workflows/docs.yml` link check — the only link gate, because `ci.yml`
ignores docs-only paths. In CI the suite runs as four
`cargo nextest run --all-targets --partition slice:<k>/4` shards plus a job of
its own for `tests/topology.rs`, so a red shard is a subset of the same suite,
not a different suite. Nothing in the set below compiles `fuzz/`, so build the
targets yourself when a change reshapes a type or function one of them uses
(see [Fuzzing](#fuzzing)).

```bash
cargo +nightly-2026-10-01 fmt --check
cargo clippy --all-targets -- -D warnings
cargo nextest run --all-targets
cargo test --doc
cargo audit
cargo deny check
python3 scripts/check_doc_links.py
python3 scripts/test_release_notes.py
```

The measured coverage baseline, the per-module floors, the flow-by-level
matrix, and the exact reproduction commands are in
[TEST-COVERAGE.md](TEST-COVERAGE.md).

### Coverage gate

The coverage job runs every target (lib, integration, and end-to-end) under
`cargo llvm-cov nextest` and checks the recorded floors. There are two
aggregate floors: global 89.0 and the security aggregate at 90.0 (the ten core
modules: crypto, jose, protocol, db, store, state, middleware, keys, error,
routes). Each module also carries its own floor in
`scripts/coverage_floors.json`: crypto 93.0, admin 93.0, jose 89.0, protocol
91.0, db 91.0, store 87.0, state 75.0, middleware 92.0, ui 87.0, config 94.0,
keys 88.0, error 89.0, routes 92.0, and tls 94.0. `ui`, `config`, `tls`, and
`admin` are outside the security aggregate. Instrumented line counts follow the compiler's source
attribution, so the floors are keyed to the toolchain pinned in
`rust-toolchain.toml`: when the pin moves, re-measure the baseline and reset the
floors in the same commit (see [TEST-COVERAGE.md](TEST-COVERAGE.md)).

The CI job runs on `master` only (push, schedule, `workflow_dispatch`), and it
passes `--band 1.0`, a measurement allowance on the per-module rows: a module is
1000-1100 instrumented lines, so a few lines of different attribution is a whole
percentage point. Two runs of one commit put `jose` above and below a 91.0 floor
with 1052/1052 tests passing in both, which is what a floor inside that drift
does. The global and security aggregates — 24k and 18.5k lines — are checked
with no band, and a recalibrated floor must never sit above the lowest
measurement observed for a single commit on a single toolchain.

```bash
docker compose -f compose.test.yaml up -d
cargo llvm-cov nextest --all-targets --lcov --output-path lcov.info --ignore-filename-regex '(^|/)tests/|(^|/)tests\.rs$|(^|/)tests_[^/]*\.rs$|test_support\.rs$|test_guard\.rs$'
python3 scripts/check_coverage.py lcov.info --floors scripts/coverage_floors.json
docker compose -f compose.test.yaml down -v
```

The local form above is stricter than CI, which appends `--band 1.0`; run the
strict form locally when you are moving a floor.

`scripts/check_coverage.py` reads the lcov report, normalizes the source paths,
and exits non-zero when the global, security, or any per-module floor is
missed. It fails closed when a listed module is missing from the report.

Start the shared test services before `cargo nextest run --all-targets`:
`docker compose -f compose.test.yaml up -d`, then tear them down with
`docker compose -f compose.test.yaml down -v`. `cargo nextest run` is the
authoritative test entry point. It runs unit, integration, and end-to-end tests;
they all use the shared services except the keep-list under
[Database-backed tests](#database-backed-tests), which needs `testcontainers`.
`cargo test --doc` runs the doc examples separately because nextest does not
cover doctests.

### Narrow scope while developing

While iterating on one area, filter to just that area:

```bash
cargo nextest run -E 'test(refresh_rotation)'
cargo nextest run -E 'test(admin_bootstrap)'
```

A delegated or subagent change runs only the narrowest filter that covers the
touched code. The full suite runs once, at integration time.

### Database-backed tests

Integration tests connect to the shared Postgres and Redis started from
`compose.test.yaml`:

```bash
docker compose -f compose.test.yaml up -d
cargo nextest run --all-targets
docker compose -f compose.test.yaml down -v
```

The defaults are Postgres on `127.0.0.1:5433` and Redis on `127.0.0.1:6380`,
overridable through `D_OAUTH_TEST_POSTGRES_URL` and `D_OAUTH_TEST_REDIS_URL`.
Each test isolates itself with a freshly created database and unique Redis key
prefixes, so parallel tests never share state and nothing is flushed.
Migrations are never run by the test process against the shared `postgres`
database; a test that asserts on a migration applies it to its own fresh
database.

The suites that need their own Redis nodes are the exception. Only these use
`testcontainers`:

- `src/test_guard.rs` and `src/state/test_support.rs`: the shared container
  helpers the rest of this list is built on.
- `tests/resilience.rs`: stops and restarts containers; the guards synchronously
  `rm` them on drop, so killing the suite mid-run no longer orphans containers.
- `src/state/tests_topology.rs`: Sentinel, Cluster, and `requirepass` topology.
- The `--appendfsync always` refresh-token suite:
  `src/protocol/token/grants/refresh_token/tests.rs` and its `tests/failover.rs`.
- The two Redis durability tests in `src/store/tests_store.rs`.
- `dcr_manage_token_survives_redis_flush` in
  `src/protocol/dcr/manage/tests_delete.rs`.

Every other unit and integration suite uses the shared services.
`tests/topology.rs` is separate: it spawns in-process `redis-test`
Sentinel/Cluster fixtures, which need a real `redis-server` binary. Docker must
be running, and the in-process topology fixtures additionally need that binary.

### Fuzzing

Fuzz targets live in `fuzz/fuzz_targets/` (a standalone workspace under
`fuzz/`, built only by the nightly leg — the root stable pin is untouched):

| Target | Real entry point fuzzed |
| --- | --- |
| `token_form` | `crypto::tokens::TokenHash::parse_storage_string` |
| `dcr_json` | `protocol::dcr::RegisterRequest` deserialization |
| `jar_claims` | JWT-claims envelope shape + `jose::jar::require_par_or_jar` |
| `dpop_proof` | `jose::jwk::{decoding_key, thumbprint}` (embedded-JWK gate) |
| `jar_verify` | `protocol::client_auth::assertion::{unverified_iss, validate_assertion}` |
| `redirect_uri` | `protocol::redirect_repo::match_redirect_uri` |
| `scope_parse` | `protocol::scope::ScopeSet::{parse, render}` |
| `cimd_document` | `protocol::cimd::{CimdDocument, validate_document}` |
| `jwt_access_verify` | `jose::jwt_access::JwtAccessSigner::verify` |
| `mtls_cert` | `protocol::mtls::{subject_dn, ensure_within_validity, thumbprint_b64url}` |
| `params_form` | `protocol::params::{parse_pairs, single_valued_map, values_of, has_duplicate_field}` |
| `pkce` | `crypto::pkce::{challenge_from_verifier, verify_s256}` |
| `ssrf_url` | `protocol::ssrf::{validate_fetch_url, is_blocked_ip}` |
| `totp_input` | `crypto::totp::{build_totp, verify_window, normalize_recovery_code}` |

Every target is small and hermetic (no network, Postgres, or Redis): keyed
signature verification with crafted tokens is fuzzed by `jwt_access_verify`,
while replay and claims-state checks still need the store and stay under
unit/proptest cover. Targets contain no `unwrap`/`expect`/`panic`/`unsafe`, so
arbitrary input can only surface a genuine parser panic.

```bash
cd fuzz
cargo fuzz build                       # every target must compile
cargo fuzz run <target> -- -max_total_time=60 -rss_limit_mb=2048
```

The containerized (ClusterFuzzLite/OSS-Fuzz) build runs inside the Rust base
image, which prepends `-fsanitize=address …` to `CFLAGS`/`CXXFLAGS` and exports
`CXX=clang++` with a `CXXFLAGS` selecting libc++. `.clusterfuzzlite/build.sh`
drops `CFLAGS`/`CXXFLAGS`/`RUSTFLAGS` for the build:

- The sanitizer C flags instrument the `cc`-compiled C/asm in a dependency
  (`ring`, pulled by sqlx's `tls-rustls-ring-webpki` feature). Those objects
  reach the host proc-macro `sqlx-macros` through its dependency graph, and
  rustc does not link the ASan runtime into a proc-macro cdylib, so that `.so`
  fails at `dlopen` with undefined `__asan_*`/`__sancov_lowest_stack`.
- Dropping `CXXFLAGS` also removes `-stdlib=libc++`; libfuzzer-sys compiles
  libFuzzer's C++ runtime with `$CXX` while rustc/`cc` links `-lstdc++`, so the
  runtime's libc++ (`std::__1::`) symbols would otherwise go undefined. clang++
  then defaults to libstdc++.

The Rust code keeps full ASan + libFuzzer coverage: `cargo fuzz` supplies those
Rust flags itself (the same scoped flags as the `ci.yml fuzz-build` leg, which
runs with no sanitizer env). The image pins `cargo-fuzz` so the tool cannot
drift.

Corpora persist across runs: `cargo fuzz run` reads and writes
`fuzz/corpus/<target>/` (gitignored, but cached across CI runs by the
`fuzz-run` leg), and crashes land in `fuzz/artifacts/<target>/`. To grow a
local seed, drop an input in `fuzz/corpus/<target>/` and confirm the
target still passes; keep seeds tiny and non-secret (never a real token, key,
or password). Seeds stay local: `fuzz/.gitignore` excludes `corpus/`, so a
seed is only shared by committing it with `git add -f` deliberately.

Continuous coverage is ClusterFuzzLite (`.clusterfuzzlite/` plus
`.github/workflows/cflite_pr.yml` for PRs and `cflite_batch.yml` for the
daily batch run). One-time owner setup for Efren:

1. Merge the `cflite_*.yml` workflows (PR fuzzing needs only the default
   `GITHUB_TOKEN`).
2. For batch fuzzing, follow the ClusterFuzzLite batch setup (Cloud Project +
   filestore) at <https://google.github.io/clusterfuzzlite/> and point it at
   this repository; no code change is needed — `.clusterfuzzlite/build.sh`
   already builds every target.
3. OSS-Fuzz enrollment (optional, stronger): propose the project at
   <https://github.com/google/oss-fuzz> reusing the same `Dockerfile` and
   `build.sh` layout.

## Module conventions

The crate is one library (`src/lib.rs`) plus a thin binary (`src/main.rs`).
Every module has a single responsibility:

| Area | Path | Owns |
| --- | --- | --- |
| Configuration | `src/config.rs`, `src/config/` | Layered env/file load and fail-fast validation. |
| Keys | `src/keys.rs` | Versioned `KeyRing` for the token pepper, TOTP encryption key, and PII field-encryption key. |
| Crypto primitives | `src/crypto/` | Constant-time compare, PKCE, token mint/hash, TOTP, secret hashing. |
| Field encryption | `src/crypto/field.rs` | AES-256-GCM PII field codec and keyed-HMAC blind index. |
| JOSE | `src/jose/` | DPoP, JAR, `private_key_jwt` verification, JWK parsing. |
| Postgres repositories | `src/db/` | The seven domain tables. |
| Redis store | `src/store/` | Ephemeral state: codes, tokens, grants, sessions, PAR, device, DCR, rate limits. |
| Protocol handlers | `src/protocol/` | OAuth endpoints and grants. |
| Server-rendered UI | `src/ui/` | Login, consent, and device pages. |
| Middleware | `src/middleware/` | Request id, tracing/redaction, rate limit, security headers, audit. |
| Resilience | `src/resilience.rs` | Load-shed, timeout, and concurrency-limit guard. |
| Routing and serving | `src/routes.rs`, `src/serve.rs`, `src/tls.rs` | Router assembly and the two listeners. |
| Application state | `src/state.rs`, `src/state/` | `AppState`, the topology-aware Redis connection, health endpoints (health/pg/redis/sentinel). |
| Operator CLI | `src/cli.rs`, `src/cli/` | Every administrative command. |
| Errors | `src/error.rs` | `AppError`: the client-safe OAuth error type and its HTTP mapping. |

Rules that apply everywhere:

- Plain, idiomatic Rust. `#![forbid(unsafe_code)]` is on the crate.
- No `unwrap`, `expect`, or `panic` in request paths. They are denied by the
  clippy lints in `Cargo.toml`.
- Errors are typed with `thiserror`; map dependency failures to the correct
  client-safe error rather than stringifying them.
- Secrets use `secrecy` and `zeroize`. A type that holds a secret must not have
  a `Debug` impl that prints it.
- Constant-time comparison (`subtle`) for any secret or token comparison.
- Keep `main.rs` free of business logic.
- No file grows past roughly 250 pure lines without a good reason; split by
  responsibility instead.

## Test-driven workflow

Every behavior change follows red, green, refactor:

1. Red: write a failing test that names the behavior and run it. Confirm it
   fails for the reason you expect, not because of a typo or a missing import.
2. Green: write the smallest change that makes the test pass.
3. Refactor: restructure with the test green as the safety net.

Write the test against the shared Postgres and Redis from
`compose.test.yaml` (defaults `127.0.0.1:5433` and `127.0.0.1:6380`, override
with `D_OAUTH_TEST_POSTGRES_URL` / `D_OAUTH_TEST_REDIS_URL`), with a fresh
database and unique Redis prefixes per test. Reach for `testcontainers` only
when the test needs Redis nodes of its own (the keep-list under
[Database-backed tests](#database-backed-tests)); stop/start lifecycle cases are
the common reason. Prefer a real object or an in-memory fake over a mock. Assert
the observable contract, not an implementation dump.

## Commit style

One commit per logical change, in conventional-commit form:

```
feat(token): add token-exchange grant
fix(store): fail closed when the durability barrier is missed
docs(agents): document the module map
test(resilience): cover Redis restart recovery
```

The subject is imperative and lowercase after the type. The body explains why,
and links the evidence file when the task process requires one. Never commit a
secret, a real token, or key material.

## Documentation contract

The docs are part of the code, not an afterthought. Any behavior change updates
the relevant guide in the same commit:

- OAuth flow, grants, or error codes: `docs/OAUTH.md`.
- Threat model, tokens, sender constraints, or the admin runbook:
  `docs/SECURITY.md`.
- Module layout or request lifecycle: `docs/ARCHITECTURE.md`.
- A config key or default: `docs/CONFIGURATION.md`.
- Schema or migration behavior: `docs/DATABASE.md`.
- Redis keys, TTLs, or topology: `docs/REDIS.md`.
- Image, manifests, or probes: `docs/DEPLOYMENT.md`.
- A CLI command or runbook step: `docs/OPERATIONS.md`.
- The first-run path (development environment, bootstrap order, PKCE
  walkthrough): `docs/QUICKSTART.md`.
- A support claim, a specification baseline change, or a newly watched draft:
  `docs/CONFORMANCE.md`. Row ids (`C-nn`, `X-nn`, `M-nn`, `W-nn`) are permanent
  and never renumbered, and a row's evidence is `path::symbol`, never a line
  number. The open half of a claim stays in [TODO.md](TODO.md) as `TODO-nn` and
  must be named by that row's `Open:` cell.
- A new, renamed, or removed guide, or a change to an audience: the
  `docs/README.md` index and the table in the root `README.md`.
- Anything at all: the module map in [AGENTS.md](../AGENTS.md).

Then run the link checker, which CI also runs:

```bash
python3 scripts/check_doc_links.py
```

A command in a doc must match the real CLI. If you change a flag, change the doc
in the same commit.
