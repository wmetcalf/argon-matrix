# pg_argon_matrix

The [argon-matrix](..) detection engine as a **native PostgreSQL extension**
([pgrx](https://github.com/pgcentralfoundation/pgrx)). This is the *native
methodology* for the store-pushdown layer's Postgres backend (see
[`adrs/001`](../adrs/001_store_pushdown_capability_profile.md) and
`argon_matrix::store::Methodology`).

Instead of translating a rule into an approximate candidacy query and confirming
centrally (the **generic** methodology — `PostgresEmitter`), the unchanged engine
runs **inside the PostgreSQL backend process** as SQL functions. A
`WHERE am_match(doc, rules)` predicate therefore returns *exactly* the rows the
engine matches — sound by construction, with no document egress and no candidacy
over-approximation.

## Functions

| function | returns | use |
|----------|---------|-----|
| `am_match(doc jsonb, rules text)` | `bool`  | row-level predicate: does any rule fire on `doc`? |
| `am_scan(doc jsonb, rules text)`  | `jsonb` | the full `Detection[]` array (`[]` when nothing fires) |
| `am_version()`                    | `text`  | the engine version the extension was built against |

`rules` is an argon-matrix ruleset (the same JSON the engine takes). The compiled
`RuleSet` is cached per backend process, keyed by the rules text, so a corpus scan
compiles each ruleset once. (PostgreSQL backends are single-threaded and parallel
workers are separate processes, so the cache is a plain `thread_local` holding
`Rc<RuleSet>` — no `unsafe`, unlike the SQLite UDF which borrows a ruleset across
an FFI boundary.)

```sql
CREATE EXTENSION pg_argon_matrix;

-- the rules, once:
\set rules '[{"id":"c:evil","name":"n","category":"c","severity":50,"strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]'

-- push the authoritative match into Postgres:
SELECT id FROM corpus WHERE am_match(doc, :'rules');

-- or get the detections directly:
SELECT id, am_scan(doc, :'rules') AS detections FROM corpus WHERE am_match(doc, :'rules');
```

## Build & test (Docker — no host changes)

From the **argon-matrix repo root** (the crate depends on the parent via
`path = ".."`, so the whole repo is mounted):

```sh
docker build -t pg-argon-matrix -f pg_argon_matrix/Dockerfile .
docker run --rm -v "$PWD":/work pg-argon-matrix                 # cargo pgrx test pg16
docker run --rm -v "$PWD":/work pg-argon-matrix cargo pgrx install   # build the artifact
```

The test suite (`src/lib.rs`, `#[pg_test]`) includes the load-bearing check
`where_predicate_equals_in_process_scan`: a `WHERE am_match` scan over a corpus
table returns exactly the ids a full in-process `RuleSet::scan` matches.

## Build & test (host pgrx)

Needs `cargo-pgrx 0.18.1`, `postgresql-server-dev-16`, and clang:

```sh
cargo install cargo-pgrx --version 0.18.1 --locked
cargo pgrx init --pg16 "$(which pg_config)"
cargo pgrx test pg16          # run the suite
cargo pgrx install            # install into the pg_config-reported cluster
```

## Native backend + recall net

`argon_matrix::PostgresNativeBackend` (the `pg-live` feature) wires this extension
into `StoreScanner`'s `Methodology::Native`: its `detections()` runs
`SELECT am_scan(doc, $rules) FROM t WHERE am_match(doc, $rules)`, so a corpus scan
is answered entirely in-database. The live recall net
(`tests/pg_native_soundness.rs`) asserts that set is *identical* to a full
in-process scan over the same rows (it must be — `am_scan` is the same engine).
Run the whole thing — install, throwaway PG, `CREATE EXTENSION`, test — in Docker:

```sh
docker build -t pg-argon-matrix -f pg_argon_matrix/Dockerfile .
docker run --rm -v "$PWD":/work pg-argon-matrix bash /work/pg_argon_matrix/run-native-net.sh
```

## Status

Experimental. The `#[pg_test]` suite (`cargo pgrx test pg16`) and the live native
recall net (`run-native-net.sh`) are green.
