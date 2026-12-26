# Argon Matrix

An embeddable, multi-modal **detection-rule engine** in Rust: *one* rule
language that matches over **raw binary buffers**, **structured data** (the
flattened JSON an analysis engine emits), and **perceptual image hashes** — with
a two-stage atom-prefilter → full-eval pipeline.

It's a deliberate "YARA-X × Suricata" hybrid built fresh on mature Rust crates
(see [`DESIGN.md`](./DESIGN.md) for the full design and the prior-art survey that
found this combination doesn't exist in any single shipping engine).

## What works today

- **Generic document model** — any input (raw bytes, or a `serde_json::Value`
  from an analysis tool) is flattened to addressable nodes (`path`, `depth`,
  `name`). "Match buffer `ocr` at any level" = select every node named `ocr`,
  depth-agnostic.
- **Matchers**: `content` (literal, `nocase`/`wide`/`ascii`/`fullword`/`xor`/`base64`),
  `regex` (linear-time, ReDoS-safe), `hex` strings (wildcards/jumps/alternation),
  `compare` (`eq/ne/gt/ge/lt/le`), `in` set-membership, `exists`,
  `byte_test`/`byte_jump`/`isdataat`, `balanced` pairs, **`entropy`** (Shannon
  bits/byte gate — packed/encrypted/compressed detection), and **`hamming`** —
  perceptual image-hash similarity as a first-class predicate, via
  [`rosetta-squint-hash`](https://crates.io/crates/rosetta-squint-hash)
  (byte-exact with the phash/colorhash upstream engines emit).
- **Quantifiers**: `any` / `all` / `none` / `count>=N`, all short-circuiting.
- **Boolean conditions** with a real expression parser (`and`/`or`/`not`/parens),
  plus `N of (...)` and the YARA positional/count operators — occurrence count
  `#a <op> N`, match offset `@a[i] <op> N`, match length `!a[i] <op> N`,
  `a at N`, and `a in (lo..hi)`.
- **Two-stage scan**: an Aho-Corasick MPM prefilter seeded by per-rule **DNF
  anchor analysis** (negated and non-literal branches are correctly excluded);
  regex predicates contribute required-prefix literals. Stage 2 confirms.
- **Negation done right**: `not` is first-class; negated literals never seed the
  prefilter; **purely-negative rules are rejected at compile** (every DNF clause
  must have a positive anchor).
- **Cross-run correlation**: accumulate findings per subject across engine runs
  and match over findings from multiple analysis tools for the same sample — findings are just
  another document.
- **JSON/JSONC rule DSL**, a runnable **CLI**, and structured `Detection` output.
- **Contract inference** (`contract::Contract::infer`, `cargo run --example
  contract_infer -- <json|ndjson>`) — point it at a sample corpus and it reports the
  matchable fields (selector name, store paths, types, doc-frequency, examples) by
  flattening through the matcher's *own* walker, so the catalog can't drift from the
  selectors rules write. Auto-generates a recall-safe store `FieldMapping` (a name →
  *every* path it occupies). Purely additive — the engine still matches
  structurelessly (depth-agnostic) with no contract at all.
- **YARA importer** — `argon_matrix::import_yara` (and `argon-matrix <rules.yar> <input>`) lowers a
  large subset of YARA onto argon-matrix by emitting rule-JSON through the normal parser:
  named/anonymous strings (text/hex/`\xNN`-byte-regex + modifiers), `and`/`or`/
  `not`, `any|all|N of them|($set)`, the count/offset/length operators
  (`#a`/`@a[i]`/`!a[i]`), `$a at N` / `$a in (lo..hi)`, `uintN(off)==v` magic gates,
  and `filesize <op> N[KB|MB]`. **82.8% of a real CAPE rule corpus imports cleanly**
  (vs 8.7% string-only); the rest (PE/struct modules, `for` loops, nested
  accessors, external vars) error clearly instead of miscompiling.

221 tests on the default build (277 with `--features store`), all green.

## Quick start

```bash
cargo test
cargo run --bin argon-matrix -- scan examples/sample_rules.json examples/sample_doc.json
```

The example fires all four modalities (content, regex-over-QR, structured PE
detection, perceptual brand-lookalike). A rule looks like:

```json
{
  "id": "img:brand_lookalike",
  "name": "Rendered page visually similar to a known brand login",
  "category": "phishing_visual",
  "severity": 80,
  "confidence": 0.9,
  "strings": {
    "brand": { "buffer": "phash", "hamming": "f0f0f0f0f0f0f0f0", "max_distance": 6 }
  },
  "condition": "brand"
}
```

A ruleset file is either a bare array of such rules, or an object wrapper that
references the JSON Schema (`schemas/rule.schema.json`, draft 2020-12) so editors
validate and autocomplete rules. The `$schema` key is accepted and ignored by the
parser:

```json
{
  "$schema": "https://github.com/wmetcalf/argon-matrix/schemas/rule.schema.json",
  "rules": [
    { "id": "img:brand_lookalike", "strings": { "brand": { "buffer": "phash", "hamming": "f0f0f0f0f0f0f0f0", "max_distance": 6 } }, "condition": "brand" }
  ]
}
```

## Embedding

```rust
let rules = argon_matrix::parse_ruleset(rules_json)?;
let ruleset = argon_matrix::RuleSet::compile(rules)?;
let doc = argon_matrix::Document::from_json(&value);   // or Document::from_bytes(...)
for det in ruleset.scan(&doc) {
    println!("{} (risk {})", det.rule_id, det.risk_score);
}
```

For callers that already own byte buffers, [`include/argon_match.h`](include/argon_match.h)
provides reusable literal and byte-regex matchers. Build with
`cargo build --locked --release --features capi` for the C ABI. Add `re2`
and install the native RE2 development package and `pkg-config` to use RE2.
The compiled handles may be shared across scans. Keep the handle alive until
all calls using it finish.

With the `vectorscan` feature, use `RuleSet::from_json_grouped`,
`from_yara_grouped` or `from_sigma_grouped` when
loading JSON, YARA, or Sigma, or pass
`argon-matrix scan --grouped-regex-prefilter <rules> <input>`. It tests eligible
rules with weak or absent literal atoms. The existing matcher verifies
candidates with its normal capture, count, and offset semantics. Unsupported
expressions, failed prefilters, and externally constructed regexes run
through exact evaluation.

## Benchmarks

Criterion benchmarks (ruleset compile cost + scan throughput) live in
`benches/scan.rs`:

```sh
cargo bench                        # MPM = aho-corasick (default)
cargo bench --features vectorscan  # MPM = vectorscan, for comparison
```

The active MPM backend is encoded into the `scan_bytes` benchmark ids, so the two
runs are directly comparable.

**vs YARA (same machine, same ruleset both engines, 1.5 GB of real PE samples,
detections identical at every density):** a controlled density sweep (MB/s,
best-of-3) — argon-matrix wins until the ruleset is pathologically dense:

```
  regime (% match)   yara   aho-gate   aho-windowed   vectorscan
  no-match  (0%)      954       2060          2036         1948
  sparse    (16%)     937        800          1079         1394
  dense     (67%)     839        211           390          456
```

The default (pure-Rust aho-corasick) backend has a selectable Stage-1 strategy
(`Config::mpm_strategy`): `Windowed` (SIMD position-finder → overlapping verify in
margined windows) dominates the `Gate` default — it ties on no-match and wins
1.35×/1.85× on sparse/dense, with no measured regime where it loses. yara's
purpose-built short-atom SIMD matcher still leads the extreme-dense case.
`examples/scan_files` (`--backend=`, `--strategy=full|gate|windowed`, `--profile`,
`--cutoff=N`) is the throughput/experimentation harness. See `DESIGN.md` §11.1 for
the full table and the three-strategy design.

## Roadmap

Shipped: content modifiers (`wide`/`ascii`/`xor`/`base64`/`base64wide`/`fullword`),
YARA-style **hex string patterns** (`{ 4D 5A ?? 90 [2-4] ( C3 | CC ) }` — wildcards,
jumps, **alternation**), `byte_test`/`isdataat`/`byte_jump`, the BK-tree
perceptual-hash prefilter, **per-target MPMs** + **`fast_pattern`**, balanced-pair
extraction, named captures → derived buffers (topological eval), rule-level
multiplicity (`iterate`), same-object correlation binding, cross-run correlation
with a pluggable `CorrelationStore` + completeness barrier, the JSON DSL +
`schemas/rule.schema.json`, the condition-level **`N of (...)` count quantifier**,
a **YARA→argon-matrix importer** (`uintN(off)==`/`filesize`/`N of`/anonymous-`$`/byte-
regex; **82.8%** of a real CAPE corpus imports cleanly), fail-safe scan limits
(`ScanLimits`) and a reusable `ScanScratch`, **content-gated detection-as-code**
(`enrich`: gate on a cheap match → run an external tool via the `Enricher` trait →
match its output, the matcher never executing anything itself), the C ABI (`capi`)
with Go/Java/Swift wrappers, PyO3 bindings (`python`) packaged as an **abi3 maturin
wheel** —
`RuleSet.scan_json`/`scan_bytes`/**`scan_obj`** (the last walks a native Python
`dict`/`list` and preserves `bytes`/`memoryview` as binary nodes, no JSON
round-trip, with dict keys as buffers), a
store-pushdown layer (Postgres + Mongo + OpenSearch query emitters) with
**live backends** over them (`mongo-live`/`pg-live`/`os-live`), a
**methodology dispatch seam** (`Methodology { Auto, Native, Generic }`) with
**native backends** that run the unchanged engine *inside* the database instead of
approximating it with a candidacy query — `SqliteBackend` (`sqlite-live`, embedded
SQLite UDF) and **`pg_argon_matrix/`**, a pgrx PostgreSQL extension
(`am_match`/`am_scan`; build/test via its `Dockerfile`) — and criterion
benchmarks.

> **Live store pushdown — recall nets.** Translating rules into native DB queries
> is a complex layer an adversarial review found several recall bugs in (all fixed).
> The in-process engine and in-memory backend are the verified-sound core; the live
> backends are recall-complete *given a faithful `FieldMapping`*, and each is now
> backed by a real-datastore recall net that asserts no true match is dropped,
> cross-checked against an independent driver query — Postgres
> (`tests/pg_live_soundness.rs`, `ARGON_MATRIX_PG_TEST=<conn> cargo test --features pg-live`),
> Mongo (`tests/mongo_live_soundness.rs`, `ARGON_MATRIX_MONGO_URL=<uri> cargo test --features mongo-live`),
> and OpenSearch (`tests/os_live_soundness.rs`, `ARGON_MATRIX_OS_TEST=<base> cargo test --features os-live`).
> Each skips silently when its env var is unset.

For SQLite corpus scans that surface query, row and JSON decoding errors, use
`SqliteBackend::scan_checked` with the desired `Methodology`. The existing
`StoreScanner` interface is best-effort.

For a complete stateless OpenSearch scan, use `OpenSearchBackend::scan_bounded`
(`os-live`). It reads a point-in-time snapshot over a half-open timestamp range
and returns an error if a page, shard, source document, or matcher is incomplete.
Stateful rules and rules requiring external enrichment are rejected before opening
the snapshot.
Set `with_pit_tiebreaker` to a sortable keyword field that is always present and
unique within its index. The `os_live` example reads this field from
`ARGON_MATRIX_OS_PIT_TIEBREAKER` and the bounds from `ARGON_MATRIX_OS_START_MS`
and `ARGON_MATRIX_OS_END_MS` in epoch milliseconds. Declare `FieldKind::Keyword` for
fields that faithfully index each whole source value, without normalization or
omission, and are visible to queries on the parent document. Leave nested-only
fields at the default `Text` capability so matching runs against `_source`.
For PostgreSQL cursor scans, use `RuleSet::try_scan_stream` with
`PostgresEventStream` to distinguish a failed fetch from the end of the stream.

**Content-gated detection-as-code** (the "performance gate") is shipped at the
engine layer: a rule's `enrich` step gates on a cheap match, and `scan_enriched` /
`scan_with_enricher` hand the buffer to an external tool (via the `Enricher` trait;
reference `CommandEnricher` under `command-enricher`) and re-scan its output — the
expensive tool runs only on the gated fraction, and the matcher itself never
executes anything. See `src/enrich.rs` and `tests/enrich.rs`.

The PyO3 surface drives it too: `RuleSet.scan_enriched_json` / `scan_enriched_obj`
return a `ScanOutcome` (`detections` JSON + pending `EnrichmentRequest`s) and accept
an `extra` dict of fulfilled buffers for rescanning.
Merge `EnrichmentRequest.project(output)` into `extra` to scan projected JSON
fields as native Python values. Hosts that need the previous byte representation
can pass `native=False` when exporting projections.

For structured input that exceeds the flatten depth cap, Python raises
`argon_matrix.IncompleteScanError`, a `ValueError` subclass. Read
`partial_detections_json` and `flatten_truncations` from the exception.
The JSON attribute is `None` if the partial results could not be serialized.
Treat the partial detections as provisional. Fields beyond the depth cap can
change rule outcomes, including exclusions.
Handle it before a general `ValueError` handler to distinguish partial scans
from JSON parse errors. JSON text that exceeds the parser's nesting limit
raises `ValueError` during parsing.

Stateful scans reject truncated input before writing state and report an empty
partial-detections list. For enrichment, retry with shallower input to obtain
the pending requests.

Rust callers can check structured coverage with `RuleSet::scan_checked`,
`scan_enriched_checked`, or `scan_stateful_checked`. Use
`scan_with_diagnostics` to inspect other scan limits.

Still open (see `DESIGN.md` §11.2): a
Postgres-backed `CorrelationStore`; `schemas/detection.schema.json`;
corpus/campaign scope; and validating `pg-live` against a argon-matrix-shaped corpus
(CAPE's Postgres is relational, so it has no doc-store table to push down to).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

### BSON documents

Enable the optional `bson` feature to call `Document::from_bson(&bytes)`.
It preserves binary payloads and strings containing NUL. The
[PostgreSQL extension](pg_argon_matrix/README.md#native-bson) exposes this
adapter for in-database matching.
