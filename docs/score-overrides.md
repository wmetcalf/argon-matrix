# Scoring overrides

Put `score_overrides` next to `rules` in a JSON ruleset. The first matching
override for each rule wins. Scoring happens after matching. It cannot remove
a detection, alter its evidence, disable a rule dependency or change severity.

```json
{
  "rules": [
    {
      "id": "inventory",
      "severity": 15,
      "confidence": 0.5,
      "strings": {"s": {"buffer": "event", "content": "inventory"}},
      "condition": "s"
    }
  ],
  "score_overrides": [
    {
      "id": "routine-inventory",
      "rule_id": "inventory",
      "when": {"package": "maintenance"},
      "evidence": [{"path": "event"}],
      "action": {"type": "cap_score", "value": 0.125}
    }
  ]
}
```

For input `{"package":"maintenance","event":"inventory"}` this detection's
`score_adjustment` contains `original: 7.5`, `score: 0.125` and the override ID.
The compatibility field `risk_score` rounds to 0. Use `ScoredDetection::precise_score()`
or `score_adjustment.score` for aggregation. Without an override the serialized
detection is unchanged. Rust callers opt in with `RuleSet::scan_scored(&doc)`. Each
`scoring::ScoredDetection` exposes the result in `.detection` and an optional
`.score_adjustment`. The original `Detection` type and plain Rust scan APIs
retain their existing shape and unadjusted scores. Use `rs.parse_input_json`
for untrusted JSON so the scorer can detect repeated keys. The CLI scan
command and the standard C and Python JSON scan methods apply the policy.
Enrichment and correlation outputs retain their original scores.

## Conditions and scale

* `when` requires all named fields. A native scan reads exact top-level
  scalar names. Duplicate paths, missing values and nested names cannot
  satisfy a field. A depth-truncated document gets no native discount.
* `evidence` requires a nonempty list of events. Every event must match at
  least one pattern. All fields in a pattern must match that same event.
  Native events use `path` for every matching input node across the rule,
  including additional witnesses omitted by short-circuit evaluation.
  All iterations share the same eligibility check. Scoped rules, same-object
  groups, derived evidence and incomplete scans can retain the original
  score when complete evidence cannot be established. A host can supply richer event objects. `max_events` optionally
  bounds the number of events. A rule needs `when`, `evidence`, or both.
* Values match case-sensitive strings, booleans or signed 64-bit integers.
  `{"range":[1,20]}` is inclusive. `{"subset_of":["a","b"]}` accepts a
  nonempty string list containing only allowed values. No regexes, implicit
  path normalization or text coercion are applied to these fields.
* `{"type":"exclude"}` sets the contribution to zero. `cap_score` caps it
  at a nonnegative value. `multiply_score` takes a factor from 0 to 1.
  `divide_score` takes a divisor of at least 1. `subtract_score` subtracts
  a nonnegative amount and floors the result at zero. `set_score` takes a
  nonnegative target. Under the discount-only policy it has the same effect
  as `cap_score`. A target above the input leaves the score unchanged.
  All three support fractions, for example
  `{"type":"divide_score","value":2.5}`. A matching action still ends
  evaluation for that finding even if the score stays unchanged.
  Values use binary64 floating point. Native scores start at severity times
  confidence, clamped to 0–100 before legacy rounding. External scores stay
  in the host's units. The host owns the final sum, ceiling and verdict.

Use trusted context for scoring. A package name or path supplied by an
untrusted file is insufficient evidence to discount its score.

## External signatures

Set `"score_batch_mode": "require_all"` beside `score_overrides` to apply an
external batch atomically. If any finding lacks a matching override, all
scores stay at their input values and all override IDs are null. Submit
one subject per batch. The default mode is `independent`. Native scans
always score each rule separately. Repeated JSON keys are rejected in
policy definitions and external batches. Documents with duplicate keys retain
normal last-value detection semantics but receive no discounts. When converting
a document to a map yourself, validate duplicate keys before conversion.

Use `RuleSet::from_json` to retain the policy. The lower-level
`parse_ruleset` returns only rules and rejects nonempty policies. For
policy-only use, set `rules` to an empty array. The Rust `score_findings`
method, Python `RuleSet.score_json` method and C `argon_matrix_score_json` function accept findings in order.
For the example above, the JSON input to the C function can be

```json
[{"rule_id":"inventory","score":0.75,"context":{"package":"maintenance"},"evidence":[{"path":"event"}]}]
```

The result is
`[{"original":0.75,"score":0.125,"override_id":"routine-inventory"}]`.
An unmatched finding keeps its input score and receives a null override ID.
An invalid batch returns an error (NULL in C). Free returned strings with
`argon_matrix_string_free`. Keep the original score on any scoring error.
