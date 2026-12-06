# ADR 001 — Store pushdown as a capability-profiled prefilter, not query translation

Status: Accepted (2026-06-15)

## Context

argon-matrix can run rules two ways:

- **In-process** (`RuleSet::scan`): argon-matrix holds the data and runs its own two-stage
  pipeline (MPM literal prefilter → full eval).
- **Store pushdown** (`store` feature + live backends): argon-matrix compiles a rule's
  prefilter IR into a *native store query* (Mongo `find`, OpenSearch query DSL,
  Postgres `WHERE`); the store runs Stage-1 candidacy, argon-matrix pulls the candidates
  and runs Stage-2 confirmation in-process.

The question this ADR settles is the *organizing principle* of store pushdown,
and it is a deliberate inversion of the Sigma model.

**Sigma's model:** the rule is compiled *down into each backend's query language*,
and the backend performs the whole detection. Portability means maintaining
field mappings + per-backend pipelines, and **correctness depends on each backend
faithfully implementing the rule.** Backend regex/operator dialects diverge
(`re:` in Splunk, Lucene `regexp`, Postgres `~` are three different languages with
three different semantics), so the "same" rule can mean different things across
backends, and anything a backend cannot express silently drops or mistranslates.

**The inversion:** demote the backend to a *coarse, sound pre-filter* — meet it
where it is strong, using whatever native primitive it actually has — and run the
*real detection in one engine, uniformly, on top* (argon-matrix Stage-2). A rule means
exactly one thing everywhere because exactly one engine decides it. **Backend
variance stops being a correctness problem and becomes a pruning-efficiency
problem.**

This is already how the current emitters work (they push literal-substring probes
and confirm in Stage-2), but it has not been written down as the principle, and
the emitters only exploit the weakest construct (substring) — leaving large,
sound, index-servable speedups on the table and one known robustness gap (the
OpenSearch multi-shard response-header limit).

## Decision

1. **The backend is a coarse, sound pre-filter; argon-matrix Stage-2 is the single
   authoritative matcher.** The store query is a *recall-complete
   over-approximation* — it returns a superset of true matches; false positives
   are fine. argon-matrix's engine (the real regex via the RE2/fancy/PCRE2 cascade,
   `nocase`, hamming, `N of`, same-object / cross-run correlation) decides the
   verdict. **Correctness never depends on the backend reproducing argon-matrix's
   semantics.** Backend variance only changes *how much it prunes*, never the
   result.

2. **The prefilter IR is the backend-agnostic seam, and the existing literal atom
   extraction is its foundation — reused wholesale.** `RulePrefilterIr` carries
   field-aware literal anchors (`AnchorLiteral{field, bytes, nocase}`), `exists`,
   and hash anchors, produced by the same DNF soundness gate as the in-process
   prefilter (`Some` only if every clause has a positive anchor). Regexes enter it
   only via `extract_regex_atoms` (required-prefix literals, with a sound
   superset rewrite for lookaround/backreferences). No new literal-extraction
   machinery is needed.

3. **Each backend gets a capability profile, and the emitter pushes the tightest
   *sound* construct that backend supports**, degrading to looser constructs and
   finally to a full-window scan. "Meet the backend where it is" means: use its
   real index-servable primitives, not a lowest-common-denominator mapping.

4. **Soundness rule for tightening (the critical caveat).** A tighter construct is
   permitted only when it is *recall-complete* — i.e. returns a superset of what a
   substring-contains probe would. The default literal atom is a *required
   substring*, so:

   - `*atom*` / `$regex:atom` / `ILIKE '%atom%'` (substring-contains) is always
     sound for a content/regex literal. This is the floor.
   - `term` / `match` / `match_phrase` are **narrower** than substring-contains
     (they require whole-value or whole-token equality). They are sound **only**
     when the predicate's semantics are themselves equality/whole-token — i.e. a
     `compare`/`eq` predicate, or a content match on a field declared exact whose
     atom is the whole value. **Blindly re-emitting a substring atom as `term`
     would drop matches and is forbidden.**
   - Numeric **range** queries are sound for numeric predicates (`compare`,
     `byte_test`, `filesize`/`isdataat`). These do not produce literal atoms today,
     so a **numeric range anchor is added to the IR** to make them pushable
     (currently confirm-only).

   In short: the literal layer reuses existing atoms unchanged; the tighter tiers
   are gated by *matcher kind* (`Content` substring vs `Compare`/`eq` vs numeric)
   and *field kind* (`FieldKind::Exact` vs `Text`), not by the atom alone.

5. **Per-backend capability matrix** (tightest → loosest; pick the tightest sound
   one, else fall to the next):

   | predicate / field                         | OpenSearch        | Mongo                    | Postgres                          |
   |-------------------------------------------|-------------------|--------------------------|-----------------------------------|
   | equality (`compare eq`) / exact keyword   | `term`            | exact `$eq`              | jsonb `@>` containment            |
   | analyzed text                             | confirm source       | `$text` (if text index)  | `to_tsvector @@` (if FTS)         |
   | numeric / `byte_test` / `filesize`        | `range`           | `$gt/$lt`                | `<`/`>` on cast                   |
   | substring literal (default content/regex) | `wildcard *x*` on keywords    | `$regex` (anchorless)    | `ILIKE '%x%'` (`pg_trgm` if present)|
   | presence (`exists`)                       | `exists`          | `$exists`                | `IS NOT NULL`                     |
   | nocase / non-UTF-8 / NUL / sub-2-byte     | confirm-only      | confirm-only             | confirm-only                      |
   | no extractable anchor (pure regex, hash)  | full-window       | full-window              | full-window                       |

6. **Robustness: pattern/multi-shard fallback.** Querying a multi-index/shard
   pattern (e.g. arkime `arkime_sessions3-*`) can exceed the HTTP client's
   response-header limit (one resource-usage header per shard), causing a silent
   fallback to a slow `match_all`. The OpenSearch backend must expand a pattern to
   concrete indices and union per-index candidate IDs (the HTTP client exposes no
   max-header knob), so the `*` form works without the operator having to pin a
   single index.

7. **Two methodologies, one authoritative engine; the choice is never a
   correctness one.** Points 1–6 describe the *generic* methodology: the backend
   is a coarse pre-filter and Stage-2 runs centrally. A backend that can *embed
   the engine itself* (not translate it) may instead run the **native**
   methodology: execute the unchanged `RuleSet::scan` **inside** the datastore and
   return the authoritative detections directly. This is exposed as one optional
   trait method — `CorpusBackend::detections(&self, rs) -> Option<Vec<Detection>>`
   (`None` ⇒ no native engine ⇒ use generic) — and selected by `Methodology
   { Auto, Native, Generic }` (`Auto` = native-if-present-else-generic). Crucially
   this does **not** violate the inversion: native execution still runs *exactly
   one engine* (the real one, shipped into the store as code), so a rule still
   means one thing everywhere. The native result is authoritative, not an
   over-approximation — it must be recall-*identical* to a full in-process scan,
   not merely recall-complete. The first native backend is `SqliteBackend`
   (embedded SQLite via a scalar UDF whose `WHERE` predicate *is* `RuleSet::scan`,
   so the store returns exactly the matching rows). Native eliminates the
   generic methodology's central-egress cost (its only real ceiling, below) for
   stores that can host the engine; generic remains the portable default for
   stores that cannot.

## Consequences

**Gains**

- **One semantics, everywhere** — a rule is portable by construction, not by
  per-backend mapping QA.
- **Super-set expressiveness** — operators no backend has (hamming, `N of`,
  correlation) still *work*; the backend simply can't help prune them. Sigma can
  only express the intersection of what backends support.
- **A soundness gate** — every emitter is recall-complete-or-`None`. The failure
  mode is "slower," never "wrong." Pushing *more* down (tighter tiers) only ever
  changes egress/speed, because Stage-2 is authoritative.
- **Opportunistic per-backend acceleration** — index seeks (`term`, `range`,
  trigram `ILIKE`, `match_phrase`) where the backend supports them.

**Costs (the thing to design around)**

- **Egress + centralized Stage-2 compute scale with how *weak* the prefilter is.**
  Sigma runs entirely server-side (no egress, rides the cluster); this model pulls
  candidates and confirms centrally. A pure-regex / no-literal rule
  (`/\d{3,}/`, broad alternation) gives the backend nothing to prune on → it pulls
  the full window and confirms locally. That is the real ceiling of store
  pushdown, identical in spirit to the in-process "no anchor → always-evaluate"
  rule. The capability tiers exist precisely to keep egress bounded by pushing the
  tightest sound narrowing per backend.
- **A capability profile per backend to maintain** — but it is additive and each
  entry is a *pruning* choice, so a missing/incorrect entry degrades to a looser
  sound tier, never to a wrong answer.

**Soundness subtleties (found by adversarial review, encoded in the emitters)**

- *Array/object nodes vs whole-value equality.* argon-matrix's `Compare { Eq }` matches a
  node by leaf name, and `Document::from_json` flattens each array element into its
  own node, so equality holds if ANY element equals the value. OpenSearch `term`
  and Mongo `$eq` are element-wise on array fields (sound). Postgres `(doc #>>
  path) = v` is NOT — on an array/object node `#>>` yields the *serialized* text, so
  it drops the match; PG equality therefore emits element-aware **jsonb `@>`**
  containment instead.
- *Range fan-out is all-or-nothing.* A range is sound only on a numeric field. When
  a buffer fans out to several store fields and any one is non-numeric, the range
  anchor must be emitted for NONE of them (→ confirm-only / full-window) — emitting
  only the numeric sibling would drop a doc that matches via a skipped field.
- *`FieldKind::Keyword` asserts a losslessly-indexed field.* `term`/`$eq` match the
  *indexed* term, so a keyword field with `ignore_above` truncation or a
  `normalizer` (lowercasing, etc.) can miss a value that Stage-2 matches over
  `_source`. Declaring a field `Keyword` is the operator's assertion that its index
  is lossless. Leave analyzed fields as `Text` so OpenSearch substring and
  equality predicates are confirmed against the source. OpenSearch correlation
  topologies declare lossless indexed paths in `keyword_fields`.

**Non-goals**

- Translating argon-matrix's matching semantics into backend query languages (the Sigma
  approach). The backend never sees a argon-matrix regex or operator — only sound literal /
  equality / range / presence probes. (The native methodology side-steps this not
  by translating but by running the real engine in the store as code.)
- Server-side Stage-2 *via translation*. In the generic methodology, confirmation
  always runs in argon-matrix; in the native methodology it runs server-side only as the
  *same* engine (a UDF/plugin), never as a re-implementation in the store's query
  language.
