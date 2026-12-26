//! Sigma rule importer (feature `sigma`) — the log/event half of detection
//! engineering, complementing the YARA (bytes) importer. A Sigma YAML detection is
//! translated to an argon-matrix rule over the flattened-JSON document model: each
//! `field: value` becomes a predicate on a buffer named for the field, and the Sigma
//! `condition` becomes an argon boolean condition.
//!
//! Covered core (the common case):
//!   * search-identifiers as a field map (AND) or a list of maps (OR)
//!   * value modifiers: `contains`, `startswith`, `endswith`, `re`, `cased`, `all`
//!     (case-insensitive default, like Sigma; `*`/`?` wildcards → regex)
//!   * scalar / list values (list = OR, or AND under `|all`)
//!   * conditions: `and`/`or`/`not`/parens, `all of them` / `1 of them` /
//!     `all of <prefix>*` / `1 of <prefix>*`
//!   * `level` → severity, `title` → name, `id`/`description` carried
//!
//! Not yet covered (rules using these are rejected with a clear message, never
//! silently mis-imported): numeric `N of` (N≥2), `|base64`/`|cidr`/`|utf16` modifiers,
//! field references in conditions, correlation/aggregation (`| count() by`).

use serde::Deserialize;
use serde_norway::Value as Yaml;

use crate::rule::Rule;

/// Import one or more Sigma YAML rules (a single rule, a YAML list, or `---`-separated
/// documents) into compiled argon-matrix rules.
pub fn import(yaml: &str) -> Result<Vec<Rule>, String> {
    import_with(yaml, &crate::Config::default())
}

pub(crate) fn import_with(yaml: &str, config: &crate::Config) -> Result<Vec<Rule>, String> {
    let mut rules = Vec::new();
    for doc in serde_norway::Deserializer::from_str(yaml) {
        let v = Yaml::deserialize(doc).map_err(|e| format!("sigma: YAML parse error: {e}"))?;
        match v {
            Yaml::Sequence(seq) => {
                for item in seq {
                    rules.push(one_rule(&item)?);
                }
            }
            Yaml::Null => {} // empty document between `---`
            other => rules.push(one_rule(&other)?),
        }
    }
    if rules.is_empty() {
        return Err("sigma: no rules found".into());
    }
    // Compile via the DSL — the argon JSON we emit is the single source of truth.
    let json = serde_json::Value::Array(rules);
    crate::dsl::parse_ruleset_with(&json.to_string(), config).map_err(|e| format!("sigma: {e}"))
}

/// Translate one Sigma rule (YAML mapping) into an argon DSL rule (JSON value).
fn one_rule(v: &Yaml) -> Result<serde_json::Value, String> {
    let map = v.as_mapping().ok_or("sigma: rule is not a mapping")?;
    let get = |k: &str| map.get(Yaml::String(k.to_string()));

    let title = get("title")
        .and_then(|t| t.as_str())
        .unwrap_or("untitled sigma rule")
        .to_string();
    let id = get("id")
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("sigma:{}", slug(&title)));
    let severity = get("level")
        .and_then(|l| l.as_str())
        .map(level_to_severity)
        .unwrap_or(50);

    let detection = get("detection")
        .and_then(|d| d.as_mapping())
        .ok_or("sigma: missing/invalid `detection`")?;
    let condition = detection
        .get(Yaml::String("condition".into()))
        .and_then(|c| c.as_str())
        .ok_or("sigma: missing `detection.condition`")?
        .to_string();

    // Compile each search-identifier into predicates + a boolean sub-expression.
    let mut strings = serde_json::Map::new();
    let mut subexprs: Vec<(String, String)> = Vec::new();
    let mut counter = 0usize;
    for (k, val) in detection {
        let name = k.as_str().unwrap_or("");
        if name == "condition" || name.is_empty() {
            continue;
        }
        let sub = compile_search_id(val, &mut strings, &mut counter)?;
        subexprs.push((name.to_string(), sub));
    }

    let final_condition = compile_condition(&condition, &subexprs)?;

    Ok(serde_json::json!({
        "id": id,
        "name": title,
        "category": "sigma",
        "severity": severity,
        "strings": strings,
        "condition": final_condition,
    }))
}

/// A search-identifier: a field map (AND) or a list of field maps (OR).
fn compile_search_id(
    v: &Yaml,
    strings: &mut serde_json::Map<String, serde_json::Value>,
    counter: &mut usize,
) -> Result<String, String> {
    match v {
        Yaml::Mapping(_) => compile_field_map(v, strings, counter),
        Yaml::Sequence(seq) => {
            let mut parts = Vec::new();
            for item in seq {
                parts.push(compile_field_map(item, strings, counter)?);
            }
            Ok(format!("({})", parts.join(" or ")))
        }
        _ => Err("sigma: a search-identifier must be a map or a list of maps".into()),
    }
}

/// One field map — AND of its `field|mods: value` entries.
fn compile_field_map(
    v: &Yaml,
    strings: &mut serde_json::Map<String, serde_json::Value>,
    counter: &mut usize,
) -> Result<String, String> {
    let map = v
        .as_mapping()
        .ok_or("sigma: expected a field map in the detection")?;
    let mut ands = Vec::new();
    for (fk, fv) in map {
        let spec = fk.as_str().ok_or("sigma: non-string field name")?;
        ands.push(compile_field(spec, fv, strings, counter)?);
    }
    Ok(format!("({})", ands.join(" and ")))
}

/// One `field|mod1|mod2: value|list` entry → predicates + a sub-expression.
fn compile_field(
    spec: &str,
    value: &Yaml,
    strings: &mut serde_json::Map<String, serde_json::Value>,
    counter: &mut usize,
) -> Result<String, String> {
    let mut parts = spec.split('|');
    let field = parts.next().unwrap_or("").to_string();
    let mods: Vec<&str> = parts.collect();
    let all = mods.contains(&"all");
    let cased = mods.contains(&"cased");
    let shape = mods
        .iter()
        .copied()
        .find(|m| matches!(*m, "contains" | "startswith" | "endswith" | "re"));
    for m in &mods {
        if !matches!(
            *m,
            "all" | "contains" | "startswith" | "endswith" | "re" | "cased"
        ) {
            return Err(format!(
                "sigma: unsupported field modifier `{m}` on `{field}`"
            ));
        }
    }

    let values: Vec<&Yaml> = match value {
        Yaml::Sequence(seq) => seq.iter().collect(),
        single => vec![single],
    };

    let mut names = Vec::new();
    for val in values {
        let pred = value_to_predicate(&field, shape, cased, val)?;
        *counter += 1;
        let name = format!("p{counter}");
        strings.insert(name.clone(), pred);
        names.push(name);
    }
    let joiner = if all { " and " } else { " or " };
    Ok(format!("({})", names.join(joiner)))
}

/// A single value + shaping modifier → an argon predicate JSON on `buffer=field`.
fn value_to_predicate(
    field: &str,
    shape: Option<&str>,
    cased: bool,
    val: &Yaml,
) -> Result<serde_json::Value, String> {
    // Numbers/bools compare by equality; strings honour the modifier.
    if let Some(n) = val.as_i64() {
        return Ok(serde_json::json!({ "buffer": field, "eq": n }));
    }
    if let Some(b) = val.as_bool() {
        return Ok(serde_json::json!({ "buffer": field, "eq": b }));
    }
    let s = val
        .as_str()
        .ok_or_else(|| format!("sigma: unsupported value type for `{field}`"))?;

    if shape == Some("re") {
        return Ok(serde_json::json!({ "buffer": field, "re": s }));
    }

    let mut chars = s.chars().peekable();
    let pattern = std::iter::from_fn(move || {
        let c = chars.next()?;
        if c == '\\' && matches!(chars.peek(), Some('\\' | '*' | '?')) {
            return chars.next().map(|escaped| (escaped, false));
        }
        Some((c, matches!(c, '*' | '?')))
    });
    // Atom-friendly literal contains, including patterns with escaped wildcards.
    if shape == Some("contains") && !pattern.clone().any(|(_, wildcard)| wildcard) {
        let literal: String = pattern.map(|(c, _)| c).collect();
        return Ok(serde_json::json!({ "buffer": field, "content": literal, "nocase": !cased }));
    }

    let (prefix, suffix) = match shape {
        Some("contains") => ("", ""),
        Some("startswith") => ("^", ""),
        Some("endswith") => ("", "$"),
        _ => ("^", "$"),
    };
    let mut re = String::with_capacity(s.len() + 6);
    if !cased {
        re.push_str("(?i)");
    }
    re.push_str(prefix);
    for (c, wildcard) in pattern {
        match c {
            '*' if wildcard => re.push_str(".*"),
            '?' if wildcard => re.push('.'),
            '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' | '*' | '?' => {
                re.push('\\');
                re.push(c);
            }
            _ => re.push(c),
        }
    }
    re.push_str(suffix);
    Ok(serde_json::json!({ "buffer": field, "re": re }))
}

/// Rewrite the Sigma `condition` into an argon boolean condition by substituting each
/// search-identifier with its sub-expression and expanding the `of them`/`of prefix*`
/// quantifiers to boolean and/or.
fn compile_condition(cond: &str, subs: &[(String, String)]) -> Result<String, String> {
    // Tokenize, keeping parens as their own tokens.
    let spaced = cond.replace('(', " ( ").replace(')', " ) ");
    let toks: Vec<&str> = spaced.split_whitespace().collect();
    let lookup = |name: &str| subs.iter().find(|(n, _)| n == name).map(|(_, s)| s.clone());
    let names_with_prefix = |prefix: &str| -> Vec<String> {
        subs.iter()
            .filter(|(n, _)| n.starts_with(prefix))
            .map(|(_, s)| s.clone())
            .collect()
    };

    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let t = toks[i];
        // `<quant> of <target>`
        if (t == "all" || t == "1" || t == "any")
            && toks.get(i + 1) == Some(&"of")
            && i + 2 < toks.len()
        {
            let target = toks[i + 2];
            let group = if target == "them" {
                subs.iter().map(|(_, s)| s.clone()).collect::<Vec<_>>()
            } else if let Some(prefix) = target.strip_suffix('*') {
                names_with_prefix(prefix)
            } else {
                lookup(target).into_iter().collect()
            };
            if group.is_empty() {
                return Err(format!("sigma: condition references unknown `{target}`"));
            }
            let joiner = if t == "all" { " and " } else { " or " };
            out.push(format!("({})", group.join(joiner)));
            i += 3;
            continue;
        }
        match t {
            "and" | "or" | "not" | "(" | ")" => out.push(t.to_string()),
            _ => match lookup(t) {
                Some(sub) => out.push(sub),
                None => {
                    // A bare number as a quantifier count (e.g. `2 of them`) is the one
                    // common unsupported form — flag it precisely.
                    if t.chars().all(|c| c.is_ascii_digit()) {
                        return Err(format!("sigma: unsupported quantifier `{t} of ...`"));
                    }
                    return Err(format!("sigma: unknown token `{t}` in condition"));
                }
            },
        }
        i += 1;
    }
    Ok(out.join(" "))
}

fn level_to_severity(level: &str) -> u32 {
    match level.to_ascii_lowercase().as_str() {
        "informational" => 10,
        "low" => 25,
        "medium" => 50,
        "high" => 75,
        "critical" => 90,
        _ => 50,
    }
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}
