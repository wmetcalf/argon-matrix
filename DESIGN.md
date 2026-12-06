# argon-matrix — Design Document

> **Working name.** `argon-matrix` is a placeholder. The crate, repo, and public symbols
> may be renamed before 1.0. This document is the authoritative design; the code
> in `src/` is an early foundation that implements a slice of it.

## 1. What it is

`argon-matrix` is an **embeddable, multi-modal detection-rule engine**: a single rule
language and matching core that runs over **both raw binary buffers** *and*
**structured data** (the flattened JSON that document-analysis engines like
the image analyzer and the document analyzer emit), with **perceptual-hash (Hamming-distance)
matching** as a first-class rule predicate.

The short pitch is a **"YARA-X × Suricata hybrid"**: YARA-class binary string
matching and arbitrary boolean rule conditions, fused with Suricata's
two-stage prefilter architecture, sticky/named buffers, and stateful
relative/cross-buffer matching — and then extended into a dimension neither
covers: matching over structured documents and over the *findings of other
engines*.

It ships as a library, not a daemon:

- a **Rust crate** (the core);
- a **C ABI** (`capi` feature) for embedding in non-Rust hosts, with Go / Java /
  Swift wrappers in `bindings/`;
- **PyO3 bindings** (`python` feature) for Python hosts.

Hosts can adapt raw bytes and analysis records to the generic document model (Section 5). Output is a list of structured `Detection` objects.

## 2. Verdict & decision history

A four-agent prior-art survey and a four-agent grounded technical-feasibility
study were run before any code was written. The conclusions that govern this
design:

### 2.1 The union is genuinely novel

No shipping system delivers this capability set as **one embeddable engine**.
The field is siloed into three camps that nobody fuses:

- **Binary** — YARA / YARA-X, ClamAV, Suricata.
- **Structured / log** — Sigma, Chronicle YARA-L, STIX patterning,
  Velociraptor VQL, Panther.
- **Perceptual-hash** — Meta PDQ/HMA, PhotoDNA, pHash.

The closest single system is **YARA-X** (an embeddable Rust base, ~2.5/9 on the
capability rubric). The closest *architecture* is **rspamd** (symbols-as-findings,
composites for cross-rule logic, a Hyperscan prefilter, selectors as keypaths,
Lua-gated slow checks) — but rspamd is an email daemon, not embeddable, and is
exact-image-only. **No system is "adopt whole."** Only building-block crates and
the perceptual-hash libraries are adopt-as-libraries.

Net-new pieces no one ships: one rule language over binary + JSON; named
captures as derived buffers + PCRE-on-demand; balanced/nested recursive
extraction; **perceptual-hash Hamming + BK-tree as a rule predicate** (literally
absent everywhere — ClamAV 1.5 forbids `hamming > 0`, i.e. exact pHash only;
rspamd uses exact blake2b); and declarative content-gated sandboxed
detection-as-code.

### 2.2 Decision: BUILD FRESH on adopted Rust crates — do **not** extend YARA-X

The feasibility study first landed on a *hybrid* (build on YARA-X + a thin fresh
orchestration layer). On review that collapsed to **one coherent fresh engine.**
Clinching reasons:

1. **We chose a JSON/JSONC DSL, not YARA syntax.** YARA-X's biggest asset is its
   language + parser + compiler + condition grammar — all of which would go
   *unused*. Driving its byte-VM would mean generating YARA text (lossy, can't
   express our extensions) or forking it.
2. **The distinctive capabilities cut against YARA-X's core.** Binary+JSON,
   captures-as-derived-buffers + PCRE-on-demand, balanced/nested recursion,
   multi-match → multiple Detections, and Suricata stateful matching are exactly
   the features YARA-X's design resists (no captures, boolean-per-rule,
   module-only structured access, single-scan/no cross-run state). Owning the
   language and the match model is what *makes* these features possible.
3. **"From scratch" ≠ "from zero."** We compose the same mature crates YARA-X is
   itself built on, under our own `Vec<Match>` model and JSON DSL.

**Accepted costs:** we rebuild the YARA-class binary string matcher (hex
strings; `wide`/`ascii`/`nocase`/`xor`/`base64`; the MPM) — real but
well-understood on `aho-corasick` + `regex-automata`; no free ingestion of
existing YARA rules (we never wanted YARA syntax — a YARA→JSON-IR importer can be
added later); and no VirusTotal-scale hardening on day one (earned over time).
YARA-X remains a **BSD-3 reference to study** (its hex-string compilation and its
dual PikeVM/FastVM design are worth borrowing as ideas).

### 2.3 Adopted crates (the build-fresh stack)

| Concern | Crate(s) | Role |
|---|---|---|
| Linear regex + **native atom extraction** | `regex`, `regex-automata`, `regex-syntax` | Default regex engine (linear-time, ReDoS-safe). `regex-syntax::hir::literal::{Extractor, Seq}` is the native FilteredRE2-equivalent — this **retires** the earlier `pyre2`/FilteredRE2 fork work. |
| Literal MPM (multi-pattern matcher) | `aho-corasick` | Stage-1 prefilter automaton. Optional `vectorscan-rs` behind a cargo feature later (pre-1.0, heavy CMake build). |
| PCRE-on-demand escalation | `pcre2` (BurntSushi, JIT) and/or `fancy-regex` | Lookaround / backreference / capture-bearing patterns that the linear engine can't express. Dispatched by HIR feature classification. |
| Perceptual hashing | `rosetta-squint-hash` | Byte-exact `imagehash` 4.3.2 port; `Hash.subtract()` = Hamming distance. The capability-7 primitive. |
| Hash prefilter index | a BK-tree | Prefilters Hamming predicates against the ruleset's reference hashes. |

### 2.4 Why the perceptual-hash predicate is de-risked

The standout net-new capability is the most de-risked, because both halves are
already built and tested in Will's ecosystem:

- **Hash half** — `rosetta-squint-hash` (Rust crate; a 6-language byte-exact port
  of Python `imagehash` 4.3.2: `phash`/`dhash`/`whash`/`colorhash`/
  `crop_resistant`). `Hash.subtract() -> usize` is Hamming distance. Because it
  is byte-exact with `imagehash`, argon-matrix's Rust-computed hashes are **directly
  comparable** to the `phash`/`colorhash` that the document analyzer and the image analyzer already
  emit per entry/page (linchpin to confirm: those engines compute via
  `imagehash`/`rosetta-squint` — very likely, since that is exactly why
  rosetta-squint exists). `colorhash` is non-square (14×binbits → Hamming over
  `14*binbits` bits; restore via `hex_to_flathash`, not `hex_to_hash`).
- **Index half** — an optional persistent store can use a BK-tree.

So capability-7 = adopt `rosetta-squint-hash` + a BK-tree + a thin `hamming()`
predicate.

### 2.5 Borrow list

| Source | What we borrow |
|---|---|
| **Suricata** | Keyword syntax verbatim (`byte_test`, `byte_jump`, `isdataat`, `distance`/`within`, `offset`/`depth`); sticky/named buffers + `fast_pattern` MPM; flowbits set/isset/noalert → our cross-rule firing bitset; the two-stage prefilter model. |
| **rspamd** | The *architecture* — symbols-as-findings, composites = cross-rule logic, prefilter-gating, selectors-as-keypaths, Lua-gated slow checks. |
| **Velociraptor (VQL)** | Rows-as-findings; a cheap anchor gating an expensive plugin. |
| **Sublime (MQL)** | A fusion DSL combining structured + content + image predicates. |
| **NOVA** | Cheap anchor gates expensive check (same gating principle). |
| **Chronicle (YARA-L)** | `outcome` variable → `risk_score`; maps onto `detection.schema` severity/confidence/risk. |
| **ClamAV** | Bytecode-as-code triggered by logical conditions; the `fuzzy_img` concept — **but fixed**: exact → Hamming + BK-tree; LDB subsig logic `0&(1|2)&!3` (boolean over named subsigs). |
| **YARA / YARA-X** | Arbitrary boolean `condition:` over named predicates (+counts/offsets/`N of`); private rules; rule references; hex strings + jumps; `wide`/`ascii`/`nocase`/`fullword`/`xor`/`base64`; "iterate matches + match inside." |
| **Spicy** | Recursive parsing (feeds the derived-buffer / recursion model). |
| **Sigma / EQL** | Correlation *semantics* — temporal / temporal_ordered / value_count; `sequence … by <key> maxspan`; chain-by-rule-id. |

## 3. Architecture overview

```
                      host input (any source)
                              │
          ┌───────────────────────────────────────┐
          │  input adapter  (host-supplied trait)  │   knows the engine schema
          └───────────────────────────────────────┘
                              │  generic document
                              ▼
                   ┌──────────────────────┐
                   │  Document model      │  flat addressable Nodes
                   │  (path/depth/name/   │  (Section 5)
                   │   value/provenance)  │
                   └──────────────────────┘
                              │
            ┌─────────────────────────────────────┐
            │  Stage 1 — MPM atom prefilter        │  aho-corasick, DNF anchors
            │  (per-buffer scan → candidate rules) │  (Section 6.1)
            └─────────────────────────────────────┘
                              │  candidate rules
                              ▼
            ┌─────────────────────────────────────┐
            │  Stage 2 — full eval                 │  selectors → matchers →
            │  predicates + boolean condition      │  quantifiers → condition
            │  + derived buffers + cursor          │  (Section 6.2–6.6)
            └─────────────────────────────────────┘
                              │  Vec<Match>
                              ▼
                   ┌──────────────────────┐
                   │  Detection emission   │  → detection.schema.json
                   └──────────────────────┘
                              │
              (correlation scope writes/reads findings via the State-Store trait)
```

The four **scopes** (Section 7) layer over this loop: buffer → document/run →
subject/correlation → corpus. The unifying idea throughout is **"findings are
data too"**: a Detection is itself a structured record, so it re-enters the same
matcher at a higher, keyed scope. There is no separate correlation engine.

## 4. Rule identity, the Match model, and the Detection model

### 4.1 Identity

Every rule has a stable, author-facing unique id: a **namespaced string**
`namespace:name` (e.g. `phish:branded_cred`). Rules come from many authors (a
marketplace context), so namespacing avoids collisions without a central SID
registry. Optional Suricata `sid` + `rev` are carried for interop.

The **compiler interns** name/sid into a **dense `u32` index** per compile. That
index is the cross-rule bitset bit-position, the MPM/atom rule id, and the
candidacy-array index — all in one.

### 4.2 Match — the per-instance result

A rule yields **`Vec<Match>`, not a `bool`.** A `Match` is:

```
Match {
    rule index,
    target / buffer,
    span / offsets,                 // position + length are FIRST-CLASS
    per-instance captures + derived-buffer bindings,
    evidence_refs,
}
```

`fired = !matches.is_empty()` (this is the bit set in the cross-rule bitset).
Position and length are first-class so relative/positional predicates
(Section 6.3) can anchor to a prior match's end.

### 4.3 Detection — the emitted finding

**Each `Match` becomes its own `Detection`** (id = rule-id + match-key, for
dedup). A `Detection` maps onto the host application's structured results:
`rule_id`, `name`, `category`, `severity`, `confidence`, `risk_score`,
`source_tool`, `evidence`. `risk_score` is `round(severity × confidence)`,
clamped to `[0, 100]` — the Chronicle YARA-L `outcome → risk_score` borrow.

**Multiplicity** is explicit per rule: the default is *one aggregate Match*; a
rule can declare `iterate: per-match` to emit a `Match` (→ a `Detection`) **per**
`cap:url`, per balanced span, per `entries[]` element, etc. This is the
impedance mismatch that ruled out building on YARA-X (whose rules are
boolean-per-rule; multiplicity there lives only in string `#count`/`@offset`).

## 5. The generic document model

Input from any source is normalized into a **flat set of addressable nodes**.
This resolves the flat-vs-recursive selector question decisively: instead of a
recursive-descent query over a nested tree, *every node carries its own
coordinates*, so "match buffer `ocr` at any level" is just a depth-agnostic
filter over node names.

Each `Node` carries:

- **`path`** — full address, e.g. `extraction.entries[3].ocr`;
- **`depth`** — nesting depth from the root;
- **`name`** — the leaf/buffer name, e.g. `ocr` (array elements inherit their
  container's key as `name`, so `entries[*].ocr` all share name `ocr`);
- **`value`** — a scalar: bytes, string, int, float, bool, or null;
- **provenance** (planned, first-class) — engine/run id + layer/depth + path +
  subject key, so a correlation finding's `evidence_refs` can point *across*
  runs.

Flattening rules (as implemented): object keys become a node `name`; array
elements recurse with the container's `name`; scalars become leaf nodes. The raw
serialized JSON (keys + structure) is a **separate, explicitly-named buffer**
(`raw`) — never the default — so a rule can match against document structure when
it wants to, but ordinary rules match values.

This flat model is what makes the engine **generic**: it knows nothing about
"ocr" or "qr" — those are just buffer names a host's input adapter produced.

## 6. The match loop

### 6.1 Stage 1 — MPM atom prefilter

The goal is to evaluate Stage 2 only on the ~1% of rules that *could* match.

- The compiler derives, for each rule, a set of literal **atoms** via **DNF
  anchor analysis** (Section 8). All atoms from all rules go into a shared MPM
  (`aho-corasick` today; `vectorscan` optional later).
- **One MPM per named match target** (`ocr.text`, `qr.data`, `url`, `doc.text`,
  …), plus a shared **`any` MPM** for patterns meant to match in *any* buffer
  (`buffer: "*"`). A rule carries one `fast_pattern` in its most-specific target
  with a usable literal; an unscoped rule is just `buffer: *` → the `any` MPM.
- **Critical correctness rule:** the `any` MPM is scanned against **every buffer
  individually, NOT a concatenated blob.** A blob loses which-buffer provenance,
  breaks per-buffer typing (`wide`/`nocase`), and creates phantom matches across
  the seam between concatenated buffers. Per-buffer scanning costs the same
  total (each byte scanned once) without those bugs. Each present buffer is
  scanned by (its specific MPM) + (the `any` MPM); hits union per rule, with
  provenance kept. *Specific is evaluated before `any`* (selective-first
  scheduling/pruning — **not** verdict precedence; each rule lives in exactly one
  MPM, so there is no double-eval).
- **Hash buffers** (`image.phash`) use a **BK-tree** index in the same
  per-target slot instead of a literal MPM.
- **No-usable-literal rules** (hash-only; lookaround/backref PCRE fallbacks;
  negation-only branches — see Section 8) fall into a **global always-eval set**,
  which needs a **size cap + match-time budget** (the non-linear fallbacks lose
  the linear-time/ReDoS guarantee on untrusted input).

### 6.2 Stage 2 — full eval

Per candidate rule: evaluate every predicate, then the boolean `condition` over
the named predicate results, then emit `Match`/`Detection` on a true condition.
A predicate is `selector → matcher → quantifier`.

#### Selectors

Pick which nodes a predicate applies to:

- **`name`** — every node whose leaf name equals X, **depth-agnostic** (this *is*
  the deep / recurse-through-all selector).
- **`deep`** — surface sugar (`**.ocr` / `..ocr` / `recursive: true`) that
  compiles to the same flat name filter.
- **`keypath`** — one exact location (`extraction.entries[3].ocr`).
- **`any` (`*`)** — the catch-all buffer.

Iteration order is **stable document / pre-order**, so "first" is deterministic
(matters for short-circuit quantifiers and the moving cursor).

#### Matchers

- **`content`** — literal byte/substring, with modifiers (`nocase`, `wide`,
  `ascii`, `fullword`, `xor`, `base64`); hex strings with `[n-m]` jumps and
  alternation.
- **`regex`** — linear-time `regex` by default; **PCRE-escalation** (`pcre2` /
  `fancy-regex`) when the parsed pattern needs lookaround/backreferences/
  captures, classified by HIR feature set.
- **`byte_test` / `byte_jump` / `isdataat`** — Suricata numeric/positional
  primitives (`uintN`/`intN`, big/little-endian).
- **`balanced`** — balanced-pair span extraction (Lua `%b`) with a sub-matcher.
- **`entropy`** — Shannon-entropy gate (bits/byte, 0–8) over a node's bytes; a
  high `min` flags packed/encrypted/compressed payloads. No atom → Stage-2-only.
- **`hamming`** — perceptual-hash distance via `rosetta-squint-hash`:
  `hamming(buffer, ref, max)` over `Hash.subtract()`.
- **`compare`** — scalar comparison on a node value (numeric/string); `in` set.
- **`exists`** — node-presence test.

Condition-level YARA operators over a predicate's matches: occurrence count
`#a <op> N`, match offset `@a[i] <op> N`, match length `!a[i] <op> N`, `a at N`,
and `a in (lo..hi)`. Each anchors Stage-1 only when it requires the string present
(recall-complete); the scanner precomputes counts/spans only for referenced names.

#### Quantifiers (short-circuiting)

A predicate quantifies over the node set its selector returns. All variants
**short-circuit**:

- **`any`** — bails on first match;
- **`all`** — bails on first miss (and requires ≥1 node);
- **`none`** — bails on first match (= `not any`);
- **`count >= N`** — stops at N.

There are **two axes** of quantification at the buffer level: across-buffers
(any/all/count of buffers) × within-buffer (occurrence count); default any/any.

#### Multiplicity mode

Short-circuit vs collect-all are two **modes on the same predicate**, chosen by
intent:

- used as a **boolean** in a condition → it **short-circuits** (`any`/`all`/
  `none`);
- used as a **multiplicity driver** (`iterate: per-match`) → it **collects all**
  hits → **N Detections**.

So "bail on first" and "multiple matches per rule" coexist without conflict.

### 6.3 Relative / positional matching

`offset`/`depth` are absolute; `distance`/`within` are relative to the **end of
the previous match** in the same buffer; plus YARA `@a`/`!a`/`in (x..y)`
arithmetic and Suricata `isdataat`/`byte_jump`'s relative cursor. Per-buffer eval
keeps an ordered **moving cursor**, and a predicate may anchor relative to a
prior predicate's match end — positional dependencies layered on top of the
capture-dependency DAG (Section 6.4). Atoms still prefilter via the MPM; the
relative-position check is Stage 2.

Suricata gotchas banked for the byte primitives: bitmask = `(v & m) >>
trailing_zeros(m)`; `byte_jump` order is extract → bitmask → multiply → align(4)
→ base → post_offset; `isdataat` absolute `<` vs relative `<=`; Suricata `^` is
bitwise **OR** (not XOR).

### 6.4 Derived buffers & extractors

Buffers are either **static** (from the document) or **derived at eval time** by
an extractor applied to a parent buffer. Derived buffers feed the **same engine
recursively**.

- **Named captures.** Regex named groups `(?P<name>…)` are stored as derived
  buffers (`cap:name`); later predicates match *inside* them. Predicates
  therefore form a **dependency DAG** → topological eval (capture-producers
  before consumers). A capture may match many times → the derived buffer is a
  *set* + a quantifier applies. Capture-bearing patterns run on the **PCRE
  stack** (the linear `regex` engine has no captures/backref/lookaround for this
  purpose).
- **Balanced-pair extraction.** A separate **linear scanner, NOT regex** (Lua
  `%b`, `<script>…</script>`, nested delimiters). Lua's `%b`
  (`matchbalance` in `lstrlib.c`) uses a **single integer depth counter**, not a
  stack, because one fixed delimiter pair only needs depth tracking; we
  generalize that counter from single-byte to string/regex tokens for
  `<script>`. A **real stack** is needed only for (a) multiple distinct
  delimiter kinds that must nest correctly (`([)]` invalid) or (b) named/tag
  matching (`<a><b></b></a>`, closer must match the most-recent opener's name).
  Variants: fixed-delimiter and named-delimiter (open captures a name, close must
  match it). Yields balanced/nested spans as derived child buffers; iterate over
  pairs and recurse the engine inside each.
- **Recursion.** Derived buffers re-enter the matcher, enabling
  match-at-every-layer within one document (Section 7).

**Architecture decision: extractors are a bolt-on, not folded into the regex
engine.** Balanced/nested matching is context-free (needs a pushdown/stack);
the regex engine's entire value is being *regular* (linear-time / ReDoS-safe).
Arbitrary-depth recursion would destroy that. Captures stay in regex (already
linear); the store-and-reuse machinery and the balanced scanner live in the
engine layer above. **Safety:** balanced extraction over untrusted input is
capped (`max_depth`, `max_spans`, `max_size`).

**Prefilter interaction:** derived-buffer predicates aren't directly
MPM-prefilterable, but they are **gated by a cheap literal prefilter on the
parent** (e.g. require the literal `<script` before running the scanner).

### 6.5 Boolean condition

`condition` is an arbitrary boolean expression (`and`/`or`/`not`) over named
predicate results — the YARA `condition:` / ClamAV LDB-subsig borrow. It is
evaluated against a lookup of each predicate's boolean result.

### 6.6 Detection-as-code, gated by content (the performance gate)

A code-based detector runs **only when a cheap content anchor (MPM atoms)
fires** — the expensive parser runs on the ~1% that match, not the whole corpus.
Two modes:

1. **In-process code predicate** — sync, trusted, lightweight (first-party
   detection code).
2. **Host-dispatched parser or engine**. The host can run expensive parsing in a separate worker and return its output as derived buffers.

**Status (shipped, `src/enrich.rs`):** a rule `enrich` step (`when` gate, `tool`,
`input`, `as`, `contract`); a pure `RuleSet::scan_enriched` that returns detections
**plus** `EnrichmentRequest`s and *executes nothing*; the `Enricher` trait the host
implements; the `scan_with_enricher` fixpoint driver (gate → fulfil → re-scan); and
a reference in-process `CommandEnricher` (feature `command-enricher`: allow-listed,
no-shell, capped). The PyO3 surface drives it from Python
(`RuleSet.scan_enriched_json`/`scan_enriched_obj` → `ScanOutcome` + an `extra` dict
to re-scan). Hosts can supply their own isolated enrichment workers.

## 7. The four scopes

The engine matches at **every layer** (recursively within one document: raw →
derived buffers → nested entries) **and correlates across engine runs** (a rule
spanning, e.g., a the image analyzer run and a the document analyzer run on the *same* sample), as a
generic reusable library that knows no engine schema. The unifying model is
**"findings are data too"**: a finding is itself a structured record, so a
correlation rule is the *same* recursive matcher applied to a higher, keyed
scope. No special-case correlation engine.

1. **Buffer scope** — content / regex / byte / hamming over a single buffer.
2. **Document / run scope** — a rule over one engine's output, recursing all
   layers; emits findings tagged with a subject key.
3. **Subject / correlation scope** — rules over accumulated findings + values
   from **multiple runs sharing a key**. This is where "X in the image analyzer **AND**
   Y in the document analyzer" lives. The intra-scan "has rule X fired" bitset generalizes to a
   **keyed cross-run bitset**, backed by a pluggable state store ("findings are
   data too").
4. **Corpus / campaign scope** *(future)* — across subjects.

Correlation semantics borrow Sigma (temporal / temporal_ordered / value_count +
chain-by-rule-id), EQL (`sequence … by <key> maxspan`), and YARA-L outcome
aggregation. Provenance is first-class at every node so a correlation finding's
`evidence_refs` point across runs.

## 8. Negation

Negation is **first-class and threaded through every dimension**:
predicate-level (`not content:"x"` / `content:!"x"`), condition-level
(`A and not B`), Suricata `isdataat:!N` / `content:!`.

**De Morgan / scope binding** is the key subtlety. With a quantifier over a set
(e.g. deep `**.ocr`), negation binds at two *different* levels and the DSL must
express both unambiguously:

- `none of (**.ocr) contains X` — "**NO** ocr anywhere contains X" (negate the
  existential);
- `any of (**.ocr): not contains X` — "**SOME** ocr **lacks** X" (per-element
  negation).

`none` is the clean primitive (= `not any`). Short-circuit **inverts** under
negation: `none` bails on first **match**; `not all` bails on first **miss**.

**Prefilter rule (correctness-critical): negation is never prefilterable** — an
MPM finds *presence*, not *absence* — so **negated predicates contribute no
atoms**, and negated literals are **never** used as anchors. A rule needs ≥1
positive prefilterable anchor to be MPM-gated; negation is confirmed in Stage 2
on the candidates.

**Purely-negative rules are REJECTED at compile time** — not allowed-with-warning
("what's the point"). The precise, non-over-rejecting criterion: convert the
condition to **DNF**; reject if **any** satisfying conjunctive clause lacks a
positive prefilterable anchor.

- Rejected: `not A`, `A or not B`, `not A or not B`.
- Fine: `A and not B`, `(A and not B) or (C and not D)` — negation as a
  sub-clause of a positively-anchored rule is fully supported.

The same criterion applies at correlation scope (each clause needs a positive
finding-presence anchor; "no run produced X" → rejected). Legitimate
"match-absence" detections always have a positive side (e.g. "present in the
the image analyzer render **but absent** in the the document analyzer text" = an evasion/mismatch
signal), so they pass. Asserting benign / allowlisting is a **separate
suppression/disposition mechanism**, not a negative detection rule.

Consequences:
- Every rule is positively anchored, so the always-eval set holds only
  *positive-but-non-literal* predicates (hash → BK-tree, lookaround/backref
  fallback) — never near-universal negatives.
- Negation predicates are **boolean-only**: no captures, no multiplicity (you
  can't fan out Detections or capture from an absence).
- **Correlation-scope negation** ("X happened in NO run for this subject")
  requires a **completeness / finalization barrier**: absence is only valid once
  the subject's expected runs are done, else incomplete data yields false
  positives (the cross-run analog of Suricata `flowbits` isnotset timing).

## 9. The JSON / JSONC DSL

The rule language is **structured JSON**, hand-edited as **normal pretty-printed
multi-line JSON** (not JSONL / one-rule-per-line — rules must be easy for a human
to edit). Recommended authoring:

- **JSONC / JSON5** for comments + trailing commas during authoring;
- **strict JSON** as the canonical IR;
- a `schemas/rule.schema.json` + a `$schema` reference so editors give inline
  validation/autocomplete.

The language is validatable and machine/AI-generatable.

Predicate shape:

```jsonc
{
  "select": "<keypath | name | deep | *>",
  "match":  { /* one of: content | re | byte_test | byte_jump | isdataat | hamming | compare | exists */ },
  "quantify": "any | all | none | count>=N"
}
```

with named-buffer sugar (`"buffer": "ocr.text"`), and a `condition` that is a
boolean expression (`and`/`or`/`not`) over named predicates.

### 9.1 Example rule (target DSL)

```jsonc
{
  "$schema": "https://.../schemas/rule.schema.json",
  "id": "phish:credential_language",
  "name": "Credential-harvest language",
  "category": "social_engineering",
  "severity": 60,
  "confidence": 0.8,
  "predicates": [
    {
      "name": "verify",
      "buffer": "ocr",          // deep / depth-agnostic: every `ocr` node
      "match":  { "content": "verify your account", "nocase": true },
      "quantify": "any"
    },
    {
      "name": "password",
      "buffer": "ocr",
      "match":  { "content": "password", "nocase": true },
      "quantify": "any"
    },
    {
      "name": "tmpl",
      "buffer": "ocr",
      "match":  { "content": "INTERNAL-TEMPLATE-7731" },
      "quantify": "any"
    }
  ],
  // positively anchored (`verify`, `password`), negation as a sub-clause:
  "condition": "verify and password and not tmpl"
}
```

This rule passes the negation/DNF check (its single DNF clause has positive
anchors `verify` and `password`); the `not tmpl` branch is confirmed in Stage 2.
It is the DSL form of the `negation_subclause_with_positive_anchor` integration
test (Section 11).

## 10. Generic-library parameterization

The core scanner is **pure and stateless**; the host supplies three things, and
nothing else couples the engine to any schema:

1. **Input adapter** — maps any source (the image analyzer envelope, the document analyzer `rmeta`,
   raw bytes) → the generic document `{ bytes + structured values + subject key }`.
   The library knows **no** engine schemas.
2. **Correlation-key extractor** — default = sample sha256 / host run ID.
3. **State-store trait** — `get`/`put` findings + bits by key. In-memory for a
   single pipeline, with a pluggable persistent store for cross-time correlation.

Correlation/state is an **optional tier behind the store trait** — single-buffer
embedders don't pay for it. The stateless scanner core stays pure.

## 11. Implementation status

### 11.1 Built today (in this crate, `v0.0.1`)

Everything below is implemented and tested — **181 tests on the default build**
(184 `--features pcre2`, 183 `--features vectorscan`, 185 `--features capi`, 183
`--features python`, 237 `--features store`, 241 `--features sqlite-live`),
clippy-clean and `cargo fmt`'d. The crate is
`crate-type = ["lib", "cdylib", "staticlib"]`.

**Core engine.**
- **`model.rs`** — generic document model. `Value` (Bytes/Str/Int/Float/Bool/
  Null), `Node { path, depth, name, value }`, `Document`. The one flattening
  algorithm is generic over a **`TreeSource`** trait (`from_tree`): `from_json`
  flattens `serde_json::Value` (array elements inherit the container key, so
  `entries[*].ocr` share name `ocr`) and the Python binding flattens a native
  `dict`/`list` through the SAME walker, so binary survives and the two paths can't
  diverge. `from_bytes` wraps a raw buffer. `Selector::{Name, Path, Any}` —
  **`Name` is the depth-agnostic deep selector**.
- **`matcher.rs`** — per-value matchers: `Content` (nocase + `ascii`/`wide`/`xor`/
  `base64`/`base64wide`/`fullword` variants); `Hex` (YARA-style hex strings —
  fixed bytes, `??`/nibble wildcards, bounded `[n-m]` jumps, `(a|b)` alternation
  → a byte-mode linear regex; longest top-level fixed-run atom); `ContentChain` of `Content | ByteJump` steps
  (Suricata offset/depth/distance/within + a `byte_jump` cursor); 3-tier `Regex`
  (linear `regex` → `fancy-regex` → PCRE2) with a per-rule engine override and
  atom extraction for all three (via a sound over-approximation of unparsable
  patterns); `ByteTest`/`IsDataAt`; `Balanced` (Lua `%b` / tag-pair extraction
  with a recursive inner matcher); `Compare`; `InSet` (`in [..]` set membership —
  string/numeric equality against any list member, element-wise over arrays);
  `Exists`; `Hamming` (perceptual distance via rosetta-squint). Named regex groups
  become `cap:<name>` derived buffers.
- **`rule.rs`** — rules, short-circuiting quantifiers `Any/All/None/AtLeast`,
  boolean conditions, the DNF negation/anchor analysis (`prefilter_anchors`,
  which also resolves same-group names to their bound predicates and applies
  `fast_pattern` — seeding only the most selective atom per clause), rule-level
  `iterate` multiplicity, `same`-object binding groups, the field-aware
  `prefilter_ir` (store pushdown — literal/`exists`/hash anchors plus `equals`
  (from `Compare{Eq,Str}`/`in`) and numeric `ranges` (from `Compare`/`in`) so
  equality and range predicates push as index seeks, not just substrings), and
  `Detection`
  (`risk_score = round(severity × confidence).clamp(0,100)`, `source_tool =
  "argon-matrix"`). Purely-negative rules are rejected at compile.
- **`scanner.rs`** — the two-stage loop: Stage 1 = **per-target** MPM atom
  prefilters (one per named buffer + a shared one for `*`/path atoms; `cap:`
  derived buffers route to the shared MPM) **plus** the BK-tree hash prefilter;
  Stage 2 = topological per-predicate eval (cap producers before consumers; cycle
  → compile error), same-object instance scoping, and Detection emission. Each
  present buffer is scanned individually, never a concatenated blob. A reusable
  `ScanScratch` (`scan_with`) amortizes the candidacy allocation across documents.
- **`mpm.rs` / `config.rs`** — pluggable MPM backend (aho-corasick default,
  optional `vectorscan`) with a selectable aho Stage-1 `MpmStrategy`
  (`Full`/`Gate`/`Windowed` — see §11 perf) + engine `Config` (stage toggles +
  per-engine knobs: regex default engine, PCRE2 jit / stack size; fail-safe
  `ScanLimits` `{max_node_bytes, max_derived_nodes}` for adversarial input, default
  unlimited).
- **`hashindex.rs`** — per-shape BK-tree over `hamming` references; turns
  perceptual-similarity rules from always-eval into prefiltered candidates
  (radius = the tree's max acceptance distance, so no near match is missed).
- **`correlation.rs`** — cross-run / cross-engine correlation ("findings are data
  too"): the `CorrelationStore` trait (`MemoryStore` default; Postgres /
  a persistent store can implement the same trait) plus the completeness barrier
  (`expect` / `is_complete` / `correlate_complete`).

**DSL, schema, CLI.** The JSON/JSONC rule DSL (`parse_ruleset`; bare array or a
`{ "$schema", "rules" }` wrapper); `schemas/rule.schema.json` (draft 2020-12); the
runnable `argon-matrix` CLI with `examples/` exercising all modalities.

**YARA importer.** `src/yara.rs` (`yara::import`, re-exported as `import_yara`;
pure, no feature; also wired into the `argon-matrix` CLI for `.yar`/`.yara` rule files)
lowers a large subset of YARA onto argon-matrix by **emitting argon-matrix rule-JSON and running
it through `parse_ruleset`** — reusing every matcher, atom extraction and
validation, so the prefilter stays sound by construction (no new matching path).
Supports: named **and anonymous** `$` strings — text
(`nocase`/`wide`/`ascii`/`fullword`/`xor`/`base64`/`base64wide`), hex (`??`,
nibbles, `[n-m]` jumps, `(a|b)`), and `/regex/is` incl. **`\xNN` byte patterns**
(byte-mode regex) — each with trailing modifiers; conditions with
`and`/`or`/`not`/parens, `$id` refs, `any|all of them | of ($set, $pre*)`,
**`N of (...)` counts**, **`uintN(off) <cmp> val`** (→ a synthesized `byte_test`),
and **`filesize <cmp> N[KB|MB|GB]`** (→ `isdataat`). Unsupported features —
`pe.`/`math.` modules, `#count`/`@offset`/`!len`, `for` loops, positional
`$s at N`, nested `uint32(uint32(..))`, external vars — return a clear `Err`.

Measured against a real CAPE rule corpus (1,059 rules in 654 files, read-only),
**82.8% (877) import cleanly**, up from a string/hex-only baseline of 8.7% — the
levers, in order of impact: `N of (...)` counts (+609, by far the biggest YARA
idiom), `uintN(off)==` magic gates (+135), `filesize`/units (+22), then anonymous
`$` and regex/hex trailing modifiers. The remaining ~17% genuinely need PE/struct
module semantics, positional `at`, `for` loops, or `#/@/!` — out of scope for a
string/hex/regex/count matcher. End-to-end on real samples: a verbatim-imported
`AutoIT_Compiled` fires 8/8 (47/47 corpus-wide, identical to YARA), and a byte-
regex `shellcode_stack_strings` fires 5/5 once `\xNN` byte mode landed.

**Store pushdown.** `src/store.rs` (`store` feature) runs a `RuleSet` over an
external corpus by lowering Stage-1 candidacy into a store query and confirming
with the unchanged `RuleSet::scan`: a `CorpusBackend` trait + `MemoryCorpusBackend`
reference impl + `StoreScanner`, a Sigma-style `FieldMapping` + `CompileReport`,
and pure `PostgresEmitter` (`IR → WHERE`) / `MongoEmitter` (`IR → find` filter) /
`OpenSearchEmitter` (`IR → query DSL`) emitters. The organizing principle (the
inversion of Sigma) and the per-backend **capability profile** are
[ADR 001](adrs/001_store_pushdown_capability_profile.md): each emitter pushes the
tightest *sound* construct its backend supports — substring `wildcard`/`$regex`/
`ILIKE` for content literals, but exact `term`/`$eq`/jsonb-`@>` for equality
(`Compare{Eq}`/`in`) on keyword fields and `range`/`$gt`/`::numeric` for numeric
predicates (index seeks, not scans). Within a clause the per-predicate anchor
**groups are AND-ed** (a clause is a pure conjunction — `to_dnf` splits every
`or`/`N of` into separate clauses), drastically narrowing multi-condition rules;
within a group its alternatives are OR-ed.

The pushdown is recall-complete (negation never a store filter; `any_field`/nocase/
short literals confirm-only; `term`/range emitted ONLY where narrower-but-sound —
equality/numeric semantics, never a substring; range fan-out is all-or-nothing;
`cap:` derived buffers route to `Any`; `Quant::None` never anchors). Because the
AND removes the old OR's robustness to an incomplete per-group probe, two
invariants are load-bearing and were hardened after an **adversarial soundness
review** (four rounds; it found and we fixed: PG `=` on array nodes → jsonb `@>`;
range partial fan-out; `cap:` consumer via Name **and** Path; `Quant::None`
anchored on presence; and a partial-alternative group):

1. **A group is AND-ed only if FULLY expressible.** If any alternative of a
   predicate (a NUL-bearing `wide` variant, a numeric `in` member on a text field,
   a sub-trigram literal) can't be emitted, the whole group is dropped (→
   over-select), never AND-ed as a partial mandatory conjunct.
2. **Faithful `FieldMapping` contract.** `Selector::Name` is depth-agnostic
   (matches a leaf at any nesting), but a mapped flat-field probe checks one path.
   So a buffer must be mapped to *every* store path its nodes occupy (or left to
   the `any_field` catch-all, which covers everything). With the AND, an incomplete
   mapping drops matches where the old OR would merely over-select — so
   recall-completeness for the live backends is **conditional on a faithful
   mapping** (the `MemoryCorpusBackend` reference is depth-agnostic and so models
   the in-process semantics, not a flat-mapped store).

**Live store backends.** `src/store_live.rs` runs those emitters against a real
store and hands candidates to `StoreScanner` (Stage 2 stays the verdict authority),
each behind its own feature so the default build pulls in no DB client:
`MongoBackend` (`mongo-live`, mongodb 3 sync), `PostgresBackend` (`pg-live`,
postgres sync), `OpenSearchBackend` (`os-live`, `reqwest` blocking HTTP). A failed
candidate query falls back to the full id window (over-select) rather than an
under-selecting empty set; result sizes are capped.

Two backends are validated end-to-end live, read-only, and independently
re-verified (native-client ground truth + false-negative hunts): the **Mongo**
backend against a CAPE report store (`cuckoo.analysis`, ≈11,775 docs — emitted
`find` → 226 candidates == an independent `mongosh` count, all confirmed, store
scan == in-memory scan), and the **OpenSearch** backend against an arkime cluster
(emitted `wildcard` → 14 candidates == an independent `curl _count`, all
confirmed). These prove the end-to-end wiring (driver + `_source`/bson →
`Document` + Stage 2); the *general* emitter soundness — negation never pushed,
`nocase`/short literals confirm-only, affix/compound predicates — is covered by
the `store_*_emit` / soundness unit suites. `pg-live` is unit- and
clippy-validated but not run against a live corpus (CAPE's Postgres is relational,
not the emitter's `corpus(doc jsonb)` doc-store shape).

The OpenSearch backend expands an index *pattern* (`arkime_sessions3-*`) to
concrete indices and queries per-index (arkime's per-shard resource-usage response
headers on a many-shard pattern otherwise exceed the HTTP client's header limit, a
silent fallback to a full scan). Live re-validated: the `*` pattern returns
candidates again (was 0), and the capability tier's eq/`term` seek runs ~2.5×
faster than the equivalent substring `wildcard` on the same arkime data.

**Two methodologies + the dispatch seam.** The emitter backends above use the
*generic* methodology: approximate Stage-1 candidacy in the store, fetch, confirm
centrally in `RuleSet::scan`. A backend can instead offer a *native* methodology —
the optional `CorpusBackend::detections(&self, rs) -> Option<Vec<Detection>>`, which
runs the **unchanged engine inside the datastore** and returns the authoritative
detection set directly (no approximation, no per-non-match egress). `Methodology
{ Auto, Native, Generic }` selects between them (`StoreScanner::scan_with`); `Auto`
(the default) uses native when present and falls back to generic otherwise. Both
are recall-identical to a full in-process scan — the choice is performance/egress,
never correctness. The first native backend is **`SqliteBackend`** (`sqlite-live`,
embedded `rusqlite`/`bundled` — no server, no install): it registers a scalar UDF
(`am_match`) that calls `RuleSet::scan` per row and runs it as the `WHERE`
predicate, so SQLite returns *exactly* the matching rows (sound by construction);
per-rule detections are then built in Rust over that (small) matching set. Because
`RuleSet` is neither `Clone` nor cheaply ownable, the UDF closure captures a raw
pointer to the borrowed ruleset behind a `Send` wrapper, removed by an RAII guard
before `detections` returns (the pointer is only dereferenced synchronously during
the same `SELECT`, while the borrow is live) — the only `unsafe` in the layer, with
the soundness proof in the source. `tests/sqlite_native.rs` asserts native ==
generic == full in-process scan over the same rows; `tests/store_methodology.rs`
covers the dispatch itself DB-free with a stub native backend.

A second native backend exists for PostgreSQL: **`pg_argon_matrix/`** is a pgrx
extension that compiles the engine into a `.so` loaded by Postgres and exposes
`am_match(doc jsonb, rules text) -> bool` and `am_scan(...) -> jsonb` — so
`WHERE am_match(doc, rules)` runs the authoritative match *inside the Postgres
backend process*. The compiled `RuleSet` is cached per process in a `thread_local`
(`Rc<RuleSet>`), so unlike the SQLite UDF it needs no `unsafe` (a long-lived PG
backend owns the ruleset; it never borrows one across the FFI boundary). Its
`#[pg_test]` suite — including `where_predicate_equals_in_process_scan` — is green
under `cargo pgrx test pg16`, reproduced by `pg_argon_matrix/Dockerfile` (no host
changes). It is wired into `StoreScanner` by `PostgresNativeBackend` (`pg-live`),
whose `detections()` runs `SELECT am_scan(doc, $rules) FROM t WHERE am_match(...)`;
the live recall net `tests/pg_native_soundness.rs` (run in-container via
`pg_argon_matrix/run-native-net.sh`) asserts that in-DB detection set is identical
to a full in-process scan over the same rows.

**Python bindings.** `src/python.rs` (PyO3, `python`/`python-extension`) exposes a
`RuleSet` with `scan_json` (JSON string), `scan_bytes` (one raw buffer), and
**`scan_obj`** — which flattens a native Python `dict`/`list` through the shared
`TreeSource` walker, preserving `bytes`/`bytearray`/`memoryview` as binary nodes
(no JSON round-trip), with dict keys as buffers. One rule thus matches structured
fields and a binary blob in the same object. Packaged as an abi3 maturin wheel.

**Bindings & benches.** C ABI (`capi` feature → `src/ffi.rs` + `include/argon_matrix.h`,
panic-safe and null-guarded); PyO3 (`python` feature → `src/python.rs`), packaged
as an abi3 wheel via maturin (`pyproject.toml` + the `python` auto-initialize vs
`python-extension` extension-module feature split); and Go (cgo) / Java (FFM) /
Swift (C-interop) wrappers in `bindings/`, each verified end-to-end against the
built library. Criterion benchmarks in `benches/scan.rs`
(`cargo bench [--features vectorscan]`); `examples/scan_files` (reusing one
`ScanScratch` across files) for whole-corpus throughput.

**Performance vs YARA (measured same-machine).** The Stage-1 MPM separates a
sound **enumerator** (aho-corasick `Standard` overlapping, or — feature
`vectorscan` — Hyperscan/Vectorscan with `SINGLEMATCH`) from *how it is fed*. For
the aho backend the `Config::mpm_strategy` knob ([`MpmStrategy`]) selects one of
three sound feeders — all keep candidacy recall-complete (see
`tests/mpm_soundness.rs` for the duplicate/overlap/containment counterexamples a
naive leftmost path would drop, and the randomized "windowed == gate == full"
golden in `src/mpm.rs`):

```text
  Full      whole-buffer Standard overlapping scan, every buffer (no prefilter)
  Gate      SIMD LeftmostFirst is_match skips the overlapping scan on no-atom
            buffers — wins when most buffers match nothing; redundant when most
            match (default)
  Windowed  SIMD LeftmostFirst find_iter locates candidate positions, then the
            overlapping scan runs only inside margined windows (margin Lmax-1)
            around them — gives the dense/match-heavy case a SIMD fast path the
            gate can't (the gate still pays a full un-prefiltered pass on admit)
```

The aho `Standard` enumerator has no SIMD prefilter, so `LeftmostFirst` (which the
crate *does* prefilter with Teddy/memchr) is borrowed as a fast existence check
(Gate) or position-finder (Windowed). Vectorscan self-prefilters and ignores the
strategy.

Benchmarked on **identical hardware** (the CAPE sandbox, yara 4.5.5 vs argon-matrix),
**same ruleset both engines** (one `.yar` run by yara directly and imported by
argon-matrix, so the atom set and `any of them` semantics are identical), over a 1.5 GB
cache-resident subset of real PE samples (202 files), best-of-3, **detections
identical** at every density. The three regimes vary how many files match (a
no-match marker ruleset, 8 selective packer/toolchain strings, and 29 ubiquitous
PE substrings):

```text
  regime (% files match)   yara   aho-gate   aho-windowed   aho-full   vectorscan
  no-match   (0%)           954       2060          2036        1969         1948   MB/s
  sparse     (16%)          937        800          1079         328         1394
  dense      (67%)          839        211           390         217          456
```

Reading it:

* **`Windowed` dominates `Gate` on the pure-Rust backend** — it ties on no-match
  (`find_iter` is as cheap as `is_match` when nothing matches), and wins **1.35×
  on sparse** (1079 vs 800) and **1.85× on dense** (390 vs 211). There is no
  measured regime where it loses to the gate, so it is the better pure-Rust
  strategy across the board (the gate's full un-prefiltered pass on every admitted
  buffer is the thing it removes). `Full` is the floor on matching workloads.
* **argon-matrix beats yara on no-match (2.1×) and sparse (1.15× windowed, 1.5×
  vectorscan)**, where its SIMD prefilters skip or window the work.
* **yara leads the extreme-dense case** (839 vs 456 vectorscan / 390 windowed):
  29 ubiquitous atoms matching most files many times is the regime its
  purpose-built short-atom SIMD matcher is built for. This refines an earlier,
  less-dense single "dense/mixed" data point that had vectorscan nosing ahead;
  with a controlled density sweep, the honest statement is **argon-matrix wins until the
  ruleset is pathologically dense, where yara's bespoke matcher still wins.**

Caveat: `examples/scan_files` uses `fs::read` (a full copy per file) where yara
`mmap`s; for cache-resident data this modestly favors yara. Both argon-matrix strategies
share it, so the gate-vs-windowed comparison is unaffected. (An earlier doc claim
that "yara is ~9× faster" was an INVALID cross-hardware comparison — argon-matrix on a
fast dev box vs yara on the sandbox — now corrected.)

### 11.2 Roadmap (remaining)

The single-document matcher, the capability differentiators (perceptual `hamming`
+ BK-tree prefilter, named captures → derived buffers + topological eval,
balanced-pair extraction, the linear→fancy→PCRE2 escalation), hex strings
(`[n-m]` jumps + `(a|b)` alternation) and `fullword`, per-target MPMs +
`fast_pattern`, the JSON DSL + `rule.schema.json`, the YARA→argon-matrix importer, store
pushdown (Postgres/Mongo/OpenSearch emitters) **and** live backends over them,
cross-run correlation with a pluggable store + completeness barrier, the C /
Python / Go / Java / Swift bindings, and the maturin wheel build are all
**shipped** (§11.1). What is still open:

- **Tighter pushdown narrowing** (the main egress lever) — the emitters currently
  OR every anchor within a clause (recall-safe over-select). Since `to_dnf` makes a
  clause a pure conjunction, the per-predicate anchor groups can be **AND**-ed
  (`bool.must` / SQL `AND` / `$and`), keeping OR only within a predicate's variants
  — far fewer candidates for multi-condition rules. Also: exact `N of` count
  pushdown via OpenSearch `minimum_should_match: N`, and collapsing per-member
  equality into native `terms`/`$in`/`IN`. All soundness-critical (they change
  candidacy), so they warrant an adversarial-soundness pass before shipping.
- **Detection-as-code, content-gated** — *engine half shipped* (`src/enrich.rs`):
  a rule `enrich` step, the pure two-channel `scan_enriched` (detections +
  `EnrichmentRequest`s, executing nothing), the `scan_with_enricher` fixpoint
  driver, the `Enricher` trait, a reference `CommandEnricher` (`command-enricher`),
  and the PyO3 surface (`RuleSet.scan_enriched_json`/`scan_enriched_obj` →
  `ScanOutcome`, with an `extra` dict to inject fulfilled buffers and re-scan).

- **Persistence & scope** — a real Postgres `CorrelationStore`
  impl behind the trait; a `schemas/detection.schema.json`; corpus / campaign
  scope across subjects; `pg-live` validated against a argon-matrix-shaped corpus (the
  Mongo *and* OpenSearch backends are validated end-to-end live today).
- **Hardening** — match-time budget / always-eval size caps under adversarial
  input, and VirusTotal-scale tuning earned over time; the open decisions in §12.

## 12. Open decisions

- **Selector engine details** — JMESPath vs JSONPath flavor for the keypath
  surface; whether the keypath does scalar filtering or that folds entirely into
  the `compare` matcher.
- **Packaging** — standalone library with a host-agnostic document model.
- **MPM engine** — `aho-corasick` (in use) vs `vectorscan` (optional feature).
- **Hash tagging** — perceptual-hash bit-width / algorithm tagging so
  `colorhash` (non-square) and the square hashes compare correctly.
