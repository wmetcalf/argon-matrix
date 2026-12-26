//! A YARA → argon-matrix importer for a practical **subset** of YARA.
//!
//! [`import`] parses YARA source and lowers each rule onto existing argon-matrix
//! constructs by emitting argon-matrix rule-JSON and running it through
//! [`crate::parse_ruleset`] — so all matchers, atom extraction, and validation
//! are reused and the prefilter stays sound automatically. Unsupported YARA
//! features return a clear `Err` rather than silently miscompiling: other modules,
//! `math.*` beyond `math.entropy(0, filesize)`, `pe.` function-calls with args
//! (`pe.imports(..)`), bitwise ops, `pe.version_info[..]` map access, and `global`
//! rules. Private rules participate in cross-rule references without emitting detections.
//!
//! Supported (≈95% of a real CAPE rule corpus imports cleanly): multiple rules;
//! optional `meta:`; `strings:` with text (`"..."` +
//! `nocase`/`wide`/`ascii`/`fullword`/`xor`/`base64`/`base64wide`, named and
//! anonymous `$`), hex (`{ 4D 5A ?? [2-4] ( 5A | 5B ) }`), and regex (`/re/is`,
//! incl. `\xNN` byte patterns), each with trailing modifiers; `condition:` with
//! `and`/`or`/`not`/parens, `$id` refs, `any|all of them | of ($a, $b*)`,
//! **`N of (...)` counts**, **`#id <cmp> N`** (occurrence counts), **`@id[i] <cmp>
//! N`** (match offset), **`!id[i] <cmp> N`** (match length), **`$id at N`**,
//! **`$id in (lo..hi)`** (byte range), **`for <quant> <binding> : (...)`** iterators
//! (integer-range and string-set, nestable, with the loop var / `$` in scope),
//! **`uintN(off)` / signed `intN(off)`** (and `…be`, plus negative literals)
//! `<cmp> val` (→ `byte_test`) including nested accessors like
//! `uint32(uint32(0x3C))`, and **`filesize <cmp> N[KB|MB|GB]`** (→ `isdataat`).
//! YARA string identifiers that would collide or fail to lex in the native condition
//! grammar receive distinct predicate names.
//!
//! Two module-style surfaces lower onto existing constructs rather than into the
//! matcher: the **`pe.` module** → an `MZ`-gated `pe` enrichment callout whose
//! injected artifact the synthesized `path:"pe.…"` predicates select (scalar fields,
//! literal-index fields, `pe.imphash()`, and `for <q> i in (..) : (pe.<arr>[i].<f>
//! <cmp> v)` collapsed to a quantified `[*]` wildcard path); and allowlisted
//! **external variables** (CAPE `isLNK`, `filename`, `extension`, …) → predicates
//! over a host-injected `ext` artifact (bare = boolean, plus `<cmp>` / `contains`).
//!
//! YARA strings match the whole input, so every imported predicate targets buffer `*`.

use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

use crate::rule::Rule;

/// Import a YARA ruleset (subset) into compiled argon-matrix [`Rule`]s.
pub fn import(src: &str) -> Result<Vec<Rule>, String> {
    import_with(src, &crate::Config::default())
}

pub(crate) fn import_with(src: &str, config: &crate::Config) -> Result<Vec<Rule>, String> {
    let clean = strip_comments(src)?;
    let chars: Vec<char> = clean.chars().collect();
    // Pre-pass: collect every rule name so a bare rule-name in a condition is
    // recognized as a CROSS-RULE reference (passed through bare → the engine's
    // compile step resolves it) rather than rejected as an unknown identifier.
    let rule_names = collect_rule_names(&chars);
    let mut rules: Vec<Value> = Vec::new();
    let mut i = 0;
    while let Some(start) = find_keyword(&chars, i, "rule") {
        let modifiers = chars[i..start].iter().collect::<String>();
        let (rule_json, next) = parse_rule(&chars, start, &modifiers, &rule_names)?;
        rules.push(rule_json);
        i = next;
    }
    if rules.is_empty() {
        return Err("no `rule` definitions found".into());
    }
    let json = serde_json::to_string(&Value::Array(rules)).map_err(|e| e.to_string())?;
    crate::parse_ruleset_with(&json, config).map_err(|e| e.to_string())
}

/// Names of every `rule <name>` in the source (bodies skipped via brace matching),
/// so cross-rule references resolve. Tolerant: malformed input just yields fewer
/// names (parse_rule reports the real error).
fn collect_rule_names(chars: &[char]) -> HashSet<String> {
    let mut names = HashSet::new();
    let mut i = 0;
    while let Some(start) = find_keyword(chars, i, "rule") {
        let after = skip_ws(chars, start + 4);
        let (name, ni) = read_ident(chars, after);
        // Skip to and over the rule body so `rule` inside it isn't re-matched.
        let mut j = ni;
        while j < chars.len() && chars[j] != '{' {
            j += 1;
        }
        let body_end = match_brace(chars, j).unwrap_or(chars.len().saturating_sub(1));
        if !name.is_empty() {
            names.insert(name);
        }
        i = (body_end + 1).max(start + 4);
    }
    names
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Find a standalone word outside quoted text or regex literals.
fn find_keyword(s: &[char], mut i: usize, kw: &str) -> Option<usize> {
    let k: Vec<char> = kw.chars().collect();
    while i + k.len() <= s.len() {
        if matches!(s[i], '"' | '/') {
            i = literal_end(s, i)?;
        } else if s[i..i + k.len()] == k[..]
            && (i == 0 || !is_ident(s[i - 1]))
            && (i + k.len() == s.len() || !is_ident(s[i + k.len()]))
        {
            return Some(i);
        } else {
            i += 1;
        }
    }
    None
}

/// Find the position after a quoted text or regex literal's closing delimiter.
fn literal_end(s: &[char], start: usize) -> Option<usize> {
    let delimiter = s[start];
    let mut i = start + 1;
    while i < s.len() {
        match s[i] {
            '\\' => i += 2,
            c if c == delimiter => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Strip comments without interpreting literal contents or joining adjacent tokens.
fn strip_comments(src: &str) -> Result<String, String> {
    let s: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < s.len() {
        match (s[i], s.get(i + 1)) {
            ('/', Some('/')) => {
                while i < s.len() && s[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i + 1 < s.len() && !(s[i] == '*' && s[i + 1] == '/') {
                    i += 1;
                }
                if i + 1 >= s.len() {
                    return Err("unterminated block comment".into());
                }
                i += 2;
                out.push(' ');
            }
            ('"' | '/', _) => {
                let end = literal_end(&s, i)
                    .ok_or_else(|| format!("unterminated literal starting with {:?}", s[i]))?;
                out.extend(s[i..end].iter());
                i = end;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn skip_ws(s: &[char], mut i: usize) -> usize {
    while i < s.len() && s[i].is_whitespace() {
        i += 1;
    }
    i
}

fn read_ident(s: &[char], mut i: usize) -> (String, usize) {
    let start = i;
    while i < s.len() && is_ident(s[i]) {
        i += 1;
    }
    (s[start..i].iter().collect(), i)
}

/// Parse one `rule NAME [: tags] { ... }` starting at the `rule` keyword.
/// Returns the rule JSON and the index just past the closing brace.
fn parse_rule(
    s: &[char],
    kw_at: usize,
    prefix: &str,
    rule_names: &HashSet<String>,
) -> Result<(Value, usize), String> {
    let mut i = skip_ws(s, kw_at + 4); // past "rule"
    let (name, ni) = read_ident(s, i);
    if name.is_empty() {
        return Err("expected a rule name after `rule`".into());
    }
    let mut private = false;
    for modifier in prefix.split_whitespace().rev() {
        match modifier {
            "private" => private = true,
            "global" => return Err(format!("rule '{name}': global rules are unsupported")),
            _ => break,
        }
    }
    i = skip_ws(s, ni);
    let mut category = "yara".to_string();
    if i < s.len() && s[i] == ':' {
        // tags until `{`
        i += 1;
        let tstart = i;
        while i < s.len() && s[i] != '{' {
            i += 1;
        }
        let tags: String = s[tstart..i].iter().collect();
        if let Some(first) = tags.split_whitespace().next() {
            category = first.to_string();
        }
    }
    if i >= s.len() || s[i] != '{' {
        return Err(format!("rule '{name}': expected '{{'"));
    }
    let body_start = i + 1;
    let body_end = match_brace(s, i)?;
    let body = &s[body_start..body_end];

    let strings = section(body, "strings");
    let condition =
        section(body, "condition").ok_or_else(|| format!("rule '{name}': missing condition"))?;

    let preds = match strings {
        Some(sec) => parse_strings(sec)?,
        None => Vec::new(),
    };
    let mut names = LocalNames {
        rule_names,
        used: HashSet::new(),
        next_alias: 0,
    };
    let strings = assign_string_aliases(preds, &mut names)?;
    let lowered = translate_condition(condition, &strings, &mut names)
        .map_err(|e| format!("rule '{name}': condition: {e}"))?;

    let mut strings_map = Map::new();
    for string in strings {
        strings_map.insert(string.alias, string.predicate);
    }
    // Predicates synthesized from `uintN(off) <cmp> val` / `pe.<field>` comparisons
    // (incl. the bound predicates of any same-object group).
    for (id, pred) in lowered.synth {
        strings_map.insert(id, pred);
    }
    // A `pe.` rule gains an MZ gate + a `pe` enrichment callout: the matcher never
    // parses PE itself — a PE-parser enricher injects the `pe` artifact that the
    // synthesized `path:"pe.…"` predicates select.
    let pe_gate = lowered
        .uses_pe
        .then(|| names.allocate("__pe_mz".to_owned()));
    if let Some(gate) = &pe_gate {
        strings_map.insert(gate.clone(), json!({"buffer": "*", "content": "MZ"}));
    }

    let mut rule = Map::new();
    rule.insert("id".into(), json!(name));
    rule.insert("name".into(), json!(name));
    if private {
        rule.insert("silent".into(), json!(true));
    }
    rule.insert("category".into(), json!(category));
    rule.insert("severity".into(), json!(50));
    rule.insert("strings".into(), Value::Object(strings_map));
    rule.insert("condition".into(), json!(lowered.cond));
    // YARA `meta:` → analyst metadata (description, author, references, MITRE, …).
    if let Some(meta_sec) = section(body, "meta") {
        let meta = parse_meta(meta_sec);
        if !meta.is_empty() {
            rule.insert("meta".into(), Value::Object(meta));
        }
    }
    // Same-object groups (correlated pe.imports(dll,fn) / and-over-section-fields).
    if !lowered.same.is_empty() {
        rule.insert("same".into(), Value::Array(lowered.same));
    }
    if let Some(gate) = pe_gate {
        rule.insert(
            "enrich".into(),
            json!({"when": gate, "tool": "pe", "input": "*", "as": "pe", "contract": "json"}),
        );
    }
    Ok((Value::Object(rule), body_end + 1))
}

/// Index of the `}` matching the `{` at `open`, skipping `"..."` and `/.../`.
fn match_brace(s: &[char], open: usize) -> Result<usize, String> {
    let mut depth = 0i32;
    let mut i = open;
    while i < s.len() {
        match s[i] {
            '"' | '/' => {
                i = literal_end(s, i).ok_or("unterminated literal in rule body")?;
                continue;
            }
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err("unbalanced braces in rule body".into())
}

/// Return a section's content up to the next header or the end of the rule body.
fn section<'a>(body: &'a [char], name: &str) -> Option<&'a [char]> {
    let (_, start) = find_header(body, 0, name)?;
    let end = ["meta", "strings", "condition"]
        .iter()
        .filter_map(|other| find_header(body, start, other).map(|(at, _)| at))
        .min()
        .unwrap_or(body.len());
    Some(&body[start..end])
}

/// Return the positions of a section keyword and the character after its colon.
fn find_header(s: &[char], mut i: usize, name: &str) -> Option<(usize, usize)> {
    while let Some(at) = find_keyword(s, i, name) {
        i = at + name.len();
        let colon = skip_ws(s, i);
        if s.get(colon) == Some(&':') {
            return Some((at, colon + 1));
        }
    }
    None
}

/// Parse the `strings:` section into `(id, predicate-json)` pairs.
fn parse_strings(sec: &[char]) -> Result<Vec<(String, Value)>, String> {
    let mut out = Vec::new();
    let mut i = skip_ws(sec, 0);
    while i < sec.len() {
        if sec[i] != '$' {
            return Err(format!(
                "expected a string definition ('$'), found {:?}",
                sec[i]
            ));
        }
        let (id, ni) = read_ident(sec, i + 1);
        i = skip_ws(sec, ni);
        if i >= sec.len() || sec[i] != '=' {
            return Err(format!("string '${id}': expected '='"));
        }
        i = skip_ws(sec, i + 1);
        let (pred, ni) = parse_string_value(sec, i, &id)?;
        out.push((id, pred));
        i = skip_ws(sec, ni);
    }
    Ok(out)
}

struct ImportedString {
    raw: String,
    alias: String,
    predicate: Value,
}

fn reserved_alias(name: &str) -> bool {
    name == "for"
        || ["and", "or", "not", "of", "at", "in"]
            .iter()
            .any(|word| name.eq_ignore_ascii_case(word))
}

/// One namespace for user strings, generated predicates, groups, and rule references.
struct LocalNames<'a> {
    rule_names: &'a HashSet<String>,
    used: HashSet<String>,
    next_alias: usize,
}

impl LocalNames<'_> {
    fn allocate(&mut self, preferred: String) -> String {
        if !preferred.is_empty()
            && !self.rule_names.contains(&preferred)
            && self.used.insert(preferred.clone())
        {
            return preferred;
        }
        loop {
            let candidate = format!("__yara{}", self.next_alias);
            self.next_alias += 1;
            if !self.rule_names.contains(&candidate) && self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

/// Reserve raw identifiers before assigning aliases so a digit-leading or anonymous
/// string cannot overwrite a named one. Reserve rule names for bare rule references.
fn assign_string_aliases(
    predicates: Vec<(String, Value)>,
    names: &mut LocalNames<'_>,
) -> Result<Vec<ImportedString>, String> {
    for (raw, _) in &predicates {
        if !raw.is_empty() && !names.used.insert(raw.clone()) {
            return Err(format!("duplicate string definition `${raw}`"));
        }
    }
    Ok(predicates
        .into_iter()
        .enumerate()
        .map(|(index, (raw, predicate))| {
            let alias = match raw.as_bytes().first() {
                None => format!("__anon{index}"),
                Some(first) if first.is_ascii_digit() => format!("_{raw}"),
                Some(_) if !names.rule_names.contains(&raw) && !reserved_alias(&raw) => {
                    return ImportedString {
                        alias: raw.clone(),
                        raw,
                        predicate,
                    };
                }
                Some(_) => String::new(),
            };
            let alias = names.allocate(alias);
            ImportedString {
                raw,
                alias,
                predicate,
            }
        })
        .collect())
}

fn string_alias<'a>(
    aliases: &HashMap<&str, &'a str>,
    raw: &str,
    sigil: char,
) -> Result<&'a str, String> {
    aliases
        .get(raw)
        .copied()
        .ok_or_else(|| format!("`{sigil}{raw}` references an undefined string"))
}

/// Rewrite string references inside a numeric match index while preserving its
/// native expression text and loop variable names.
fn alias_match_index(index: &str, aliases: &HashMap<&str, &str>) -> Result<String, String> {
    let chars: Vec<char> = index.chars().collect();
    let mut out = String::with_capacity(index.len());
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        out.push(c);
        i += 1;
        if matches!(c, '#' | '@' | '!') {
            let start = skip_ws(&chars, i);
            let (raw, end) = read_ident(&chars, start);
            if !raw.is_empty() {
                out.push_str(string_alias(aliases, &raw, c)?);
                i = end;
            }
        }
    }
    Ok(out)
}

/// Parse a YARA `meta:` section into a metadata map (`key = "str" | int | true/false`).
/// Tolerant — stops at the first line it can't parse. Duplicate keys collapse (last
/// wins): the JSON intermediary can't carry YARA's repeated-key meta (rare).
fn parse_meta(sec: &[char]) -> Map<String, Value> {
    let mut out = Map::new();
    let mut i = skip_ws(sec, 0);
    while i < sec.len() {
        let (key, ni) = read_ident(sec, i);
        if key.is_empty() {
            break;
        }
        let j = skip_ws(sec, ni);
        if sec.get(j) != Some(&'=') {
            break;
        }
        let j = skip_ws(sec, j + 1);
        let next = match sec.get(j) {
            Some('"') => match read_cond_string(sec, j) {
                Ok((s, nj)) => {
                    out.insert(key, Value::String(s));
                    nj
                }
                Err(_) => break,
            },
            Some(c) if c.is_ascii_digit() || *c == '-' => {
                let neg = sec[j] == '-';
                let num_at = if neg { skip_ws(sec, j + 1) } else { j };
                match read_int(sec, num_at) {
                    Ok((v, nj)) => {
                        let v = v as i64;
                        out.insert(key, Value::from(if neg { -v } else { v }));
                        nj
                    }
                    Err(_) => break,
                }
            }
            Some('t') | Some('f') => {
                let (w, nj) = read_ident(sec, j);
                match w.as_str() {
                    "true" => out.insert(key, Value::Bool(true)),
                    "false" => out.insert(key, Value::Bool(false)),
                    _ => break,
                };
                nj
            }
            _ => break,
        };
        i = skip_ws(sec, next);
    }
    out
}

/// Parse one string value (text/hex/regex) + trailing modifiers; returns the
/// predicate JSON and the index after the value+modifiers.
fn parse_string_value(s: &[char], i: usize, id: &str) -> Result<(Value, usize), String> {
    match s.get(i) {
        Some('"') => {
            let (text, ni) = read_text(s, i, id)?;
            let (mods, ni) = read_modifiers(s, ni, id)?;
            let mut p = Map::new();
            p.insert("buffer".into(), json!("*"));
            p.insert("content".into(), json!(text));
            apply_mods(&mut p, &mods, id)?;
            Ok((Value::Object(p), ni))
        }
        Some('{') => {
            let end = match_brace(s, i)?;
            let inner: String = s[i + 1..end].iter().collect();
            let (mods, ni) = read_modifiers(s, end + 1, id)?;
            for m in &mods {
                if m != "private" {
                    return Err(format!("string '${id}': unsupported hex modifier `{m}`"));
                }
            }
            let mut p = Map::new();
            p.insert("buffer".into(), json!("*"));
            p.insert("hex".into(), json!(inner.trim()));
            Ok((Value::Object(p), ni))
        }
        Some('/') => {
            let (pat, ni) = read_regex(s, i, id)?;
            let (mods, ni) = read_modifiers(s, ni, id)?;
            let mut p = Map::new();
            p.insert("buffer".into(), json!("*"));
            // Emit the RAW pattern + modifier flags; the DSL layer does the widening
            // (so the wide-stride `fullword` boundary applies) and `nocase`/`ascii`.
            p.insert("re".into(), json!(pat));
            apply_regex_mods(&mut p, &mods, id)?;
            Ok((Value::Object(p), ni))
        }
        _ => Err(format!(
            "string '${id}': expected \"text\", {{hex}} or /regex/"
        )),
    }
}

/// Read a `"..."` text literal, unescaping the common YARA escapes.
fn read_text(s: &[char], i: usize, id: &str) -> Result<(String, usize), String> {
    let mut j = i + 1;
    let mut out = String::new();
    while j < s.len() {
        let c = s[j];
        if c == '\\' {
            let e = *s.get(j + 1).ok_or("dangling escape")?;
            match e {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'x' => {
                    let h: String = s.get(j + 2..j + 4).ok_or("bad \\x")?.iter().collect();
                    let b = u8::from_str_radix(&h, 16).map_err(|_| "bad \\xHH")?;
                    if b >= 0x80 {
                        return Err(format!(
                            "string '${id}': \\x{h} >= 0x80 — use a hex string for non-ASCII bytes"
                        ));
                    }
                    out.push(b as char);
                    j += 4;
                    continue;
                }
                other => return Err(format!("string '${id}': unsupported escape \\{other}")),
            }
            j += 2;
            continue;
        }
        if c == '"' {
            return Ok((out, j + 1));
        }
        out.push(c);
        j += 1;
    }
    Err(format!("string '${id}': unterminated text literal"))
}

/// Read a `/regex/flags` literal → a argon-matrix regex pattern (flags as `(?is)`).
fn read_regex(s: &[char], i: usize, id: &str) -> Result<(String, usize), String> {
    let mut j = i + 1;
    let mut pat = String::new();
    while j < s.len() {
        let c = s[j];
        if c == '\\' {
            match s.get(j + 1) {
                // YARA escapes the `/` delimiter as `\/`; the regex crate rejects
                // `\/`, so unescape it. Every other escape passes through verbatim.
                Some('/') => pat.push('/'),
                Some(&n) => {
                    pat.push('\\');
                    pat.push(n);
                }
                None => return Err(format!("string '${id}': dangling escape in /regex/")),
            }
            j += 2;
            continue;
        }
        if c == '/' {
            j += 1;
            let mut flags = String::new();
            while j < s.len() && (s[j] == 'i' || s[j] == 's') {
                if !flags.contains(s[j]) {
                    flags.push(s[j]);
                }
                j += 1;
            }
            let out = if flags.is_empty() {
                pat
            } else {
                format!("(?{flags}){pat}")
            };
            return Ok((out, j));
        }
        pat.push(c);
        j += 1;
    }
    Err(format!("string '${id}': unterminated /regex/"))
}

/// Read trailing modifier words (`nocase wide ascii fullword xor[...] base64...`)
/// up to the next `$` or end of section.
fn read_modifiers(s: &[char], i: usize, id: &str) -> Result<(Vec<String>, usize), String> {
    let mut mods = Vec::new();
    let mut j = skip_ws(s, i);
    while j < s.len() && s[j] != '$' {
        if !is_ident(s[j]) {
            return Err(format!("string '${id}': unexpected {:?} after value", s[j]));
        }
        let (w, nj) = read_ident(s, j);
        let mut word = w;
        j = nj;
        // capture an xor(...) / base64(...) argument list verbatim
        if j < s.len() && s[j] == '(' {
            let mut depth = 0;
            let start = j;
            while j < s.len() {
                if s[j] == '(' {
                    depth += 1;
                }
                if s[j] == ')' {
                    depth -= 1;
                    j += 1;
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                j += 1;
            }
            word.extend(s[start..j].iter());
        }
        mods.push(word);
        j = skip_ws(s, j);
    }
    Ok((mods, j))
}

/// Apply YARA text modifiers onto a content predicate's JSON.
fn apply_mods(p: &mut Map<String, Value>, mods: &[String], id: &str) -> Result<(), String> {
    for m in mods {
        match m.as_str() {
            "nocase" => {
                p.insert("nocase".into(), json!(true));
            }
            "wide" => {
                p.insert("wide".into(), json!(true));
            }
            "ascii" => {
                p.insert("ascii".into(), json!(true));
            }
            "fullword" => {
                p.insert("fullword".into(), json!(true));
            }
            "base64" => {
                p.insert("base64".into(), json!(true));
            }
            "base64wide" => {
                p.insert("base64wide".into(), json!(true));
            }
            "xor" => {
                p.insert("xor".into(), json!(true));
            }
            other if other.starts_with("xor(") => {
                p.insert("xor".into(), parse_xor_arg(other, id)?);
            }
            other if other.starts_with("base64wide(") => {
                p.insert("base64wide".into(), json!(true));
                p.insert("base64_alphabet".into(), parse_b64_alphabet(other, id)?);
            }
            other if other.starts_with("base64(") => {
                p.insert("base64".into(), json!(true));
                p.insert("base64_alphabet".into(), parse_b64_alphabet(other, id)?);
            }
            // Detection evidence contains buffer paths, without per-string match details.
            "private" => {}
            other => {
                return Err(format!("string '${id}': unsupported modifier `{other}`"));
            }
        }
    }
    Ok(())
}

/// Apply modifiers to a `/regex/` value by inserting the corresponding DSL flags
/// (`nocase`/`wide`/`ascii`/`fullword`) — the DSL layer does the actual widening,
/// `ascii wide` alternation, `(?i:…)` folding, and the wide-stride `fullword`
/// boundary, so widening lives in ONE place.
/// An unsupported modifier (e.g. `xor`/`base64` — not valid on a YARA regex) errors.
fn apply_regex_mods(p: &mut Map<String, Value>, mods: &[String], id: &str) -> Result<(), String> {
    for m in mods {
        match m.as_str() {
            "nocase" => {
                p.insert("nocase".into(), json!(true));
            }
            "wide" => {
                p.insert("wide".into(), json!(true));
            }
            "ascii" => {
                p.insert("ascii".into(), json!(true));
            }
            "fullword" => {
                p.insert("fullword".into(), json!(true));
            }
            "private" => {}
            other => {
                return Err(format!(
                    "string '${id}': unsupported regex modifier `{other}`"
                ))
            }
        }
    }
    Ok(())
}

/// Parse `base64("ALPHABET")` / `base64wide("ALPHABET")` → the 64-char alphabet.
fn parse_b64_alphabet(m: &str, id: &str) -> Result<Value, String> {
    let open = m
        .find('(')
        .ok_or_else(|| format!("string '${id}': bad base64(..)"))?;
    let close = m
        .rfind(')')
        .ok_or_else(|| format!("string '${id}': bad base64(..)"))?;
    let inner = m[open + 1..close].trim();
    let alpha = inner
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or_else(|| format!("string '${id}': base64 alphabet must be a quoted string"))?;
    if alpha.chars().count() != 64 {
        return Err(format!(
            "string '${id}': base64 alphabet must be 64 chars, got {}",
            alpha.chars().count()
        ));
    }
    Ok(json!(alpha))
}

/// Parse `xor(0x01)` / `xor(0x01-0xff)` → a argon-matrix `xor` JSON value.
fn parse_xor_arg(m: &str, id: &str) -> Result<Value, String> {
    let inner = m
        .strip_prefix("xor(")
        .and_then(|x| x.strip_suffix(')'))
        .ok_or_else(|| format!("string '${id}': bad xor(..)"))?;
    let num = |x: &str| -> Result<u64, String> {
        let x = x.trim();
        let r = x
            .strip_prefix("0x")
            .or_else(|| x.strip_prefix("0X"))
            .map(|h| u64::from_str_radix(h, 16))
            .unwrap_or_else(|| x.parse::<u64>());
        r.map_err(|_| format!("string '${id}': bad xor bound {x:?}"))
    };
    if let Some((a, b)) = inner.split_once('-') {
        Ok(json!([num(a)?, num(b)?]))
    } else {
        Ok(json!(num(inner)?))
    }
}

/// Translate a YARA condition into a argon-matrix condition string over predicate names,
/// plus any predicates synthesized from `uintN(off) <cmp> val` comparisons (each
/// lowered to a `byte_test` predicate the engine already supports).
/// Reconstruct a YARA integer expression (from condition tokens) as argon-matrix
/// condition text — argon's numeric grammar mirrors YARA's (`uintN(...)`, `@id[i]`,
/// `!id[i]`, `#id`, `filesize`, `+ - *`, parens), so it round-trips structurally.
/// Max numeric-expression nesting the importer reconstructs — bounds stack use
/// against adversarial nesting (deep unary `-`, `uint32(uint32(...))`, parens).
/// Conservative for small-stack safety (mirrors the DSL condition cap).
const MAX_IMPORT_EXPR_DEPTH: usize = 64;

// Numeric reconstruction mirrors YARA's operator precedence (lowest→highest):
// `|` < `^` < `&` < `<< >>` < `+ -` < `* \ %` < unary (`- ~`). argon's DSL re-parses
// with the same precedence, so emitting the operators in order round-trips faithfully.
fn emit_int_expr(toks: &[CTok], k: usize, depth: usize) -> Result<(String, usize), String> {
    let (mut s, mut k) = emit_bitxor(toks, k, depth)?;
    while matches!(toks.get(k), Some(CTok::Pipe)) {
        let (t, nk) = emit_bitxor(toks, k + 1, depth)?;
        s.push_str(" | ");
        s.push_str(&t);
        k = nk;
    }
    Ok((s, k))
}

fn emit_bitxor(toks: &[CTok], k: usize, depth: usize) -> Result<(String, usize), String> {
    let (mut s, mut k) = emit_bitand(toks, k, depth)?;
    while matches!(toks.get(k), Some(CTok::Caret)) {
        let (t, nk) = emit_bitand(toks, k + 1, depth)?;
        s.push_str(" ^ ");
        s.push_str(&t);
        k = nk;
    }
    Ok((s, k))
}

fn emit_bitand(toks: &[CTok], k: usize, depth: usize) -> Result<(String, usize), String> {
    let (mut s, mut k) = emit_shift(toks, k, depth)?;
    while matches!(toks.get(k), Some(CTok::Amp)) {
        let (t, nk) = emit_shift(toks, k + 1, depth)?;
        s.push_str(" & ");
        s.push_str(&t);
        k = nk;
    }
    Ok((s, k))
}

fn emit_shift(toks: &[CTok], k: usize, depth: usize) -> Result<(String, usize), String> {
    let (mut s, mut k) = emit_addsub(toks, k, depth)?;
    loop {
        let op = match toks.get(k) {
            Some(CTok::Shl) => " << ",
            Some(CTok::Shr) => " >> ",
            _ => return Ok((s, k)),
        };
        let (t, nk) = emit_addsub(toks, k + 1, depth)?;
        s.push_str(op);
        s.push_str(&t);
        k = nk;
    }
}

fn emit_addsub(toks: &[CTok], k: usize, depth: usize) -> Result<(String, usize), String> {
    let (mut s, mut k) = emit_int_term(toks, k, depth)?;
    loop {
        let op = match toks.get(k) {
            Some(CTok::Plus) => " + ",
            Some(CTok::Minus) => " - ",
            _ => return Ok((s, k)),
        };
        let (t, nk) = emit_int_term(toks, k + 1, depth)?;
        s.push_str(op);
        s.push_str(&t);
        k = nk;
    }
}

fn emit_int_term(toks: &[CTok], k: usize, depth: usize) -> Result<(String, usize), String> {
    let (mut s, mut k) = emit_int_atom(toks, k, depth)?;
    loop {
        // `\` is YARA integer division; argon's DSL uses the same `\` token.
        let op = match toks.get(k) {
            Some(CTok::Star) => " * ",
            Some(CTok::Backslash) => " \\ ",
            Some(CTok::Percent) => " % ",
            _ => return Ok((s, k)),
        };
        let (t, nk) = emit_int_atom(toks, k + 1, depth)?;
        s.push_str(op);
        s.push_str(&t);
        k = nk;
    }
}

fn emit_int_atom(toks: &[CTok], k: usize, depth: usize) -> Result<(String, usize), String> {
    if depth > MAX_IMPORT_EXPR_DEPTH {
        return Err("numeric expression nested too deeply".into());
    }
    match toks.get(k) {
        Some(CTok::Int(v)) => Ok((v.to_string(), k + 1)),
        // Unary minus on an atom (negative literals: `int8(0) == -1`).
        Some(CTok::Minus) => {
            let (inner, nk) = emit_int_atom(toks, k + 1, depth + 1)?;
            Ok((format!("-{inner}"), nk))
        }
        // Unary bitwise-not (`~expr`).
        Some(CTok::Tilde) => {
            let (inner, nk) = emit_int_atom(toks, k + 1, depth + 1)?;
            Ok((format!("~{inner}"), nk))
        }
        Some(CTok::Count(id)) => Ok((format!("#{id}"), k + 1)),
        Some(CTok::Offset(id, idx)) => Ok((format!("@{id}[{idx}]"), k + 1)),
        Some(CTok::Length(id, idx)) => Ok((format!("!{id}[{idx}]"), k + 1)),
        Some(CTok::LParen) => {
            let (inner, nk) = emit_int_expr(toks, k + 1, depth + 1)?;
            if !matches!(toks.get(nk), Some(CTok::RParen)) {
                return Err("missing `)` in numeric expression".into());
            }
            Ok((format!("({inner})"), nk + 1))
        }
        Some(CTok::Word(w)) if uint_spec(w).is_some() => {
            if !matches!(toks.get(k + 1), Some(CTok::LParen)) {
                return Err(format!("expected `(` after `{w}`"));
            }
            let (inner, nk) = emit_int_expr(toks, k + 2, depth + 1)?;
            if !matches!(toks.get(nk), Some(CTok::RParen)) {
                return Err(format!("missing `)` after `{w}(`"));
            }
            Ok((format!("{w}({inner})"), nk + 1))
        }
        Some(CTok::Word(w)) if w == "filesize" => Ok(("filesize".into(), k + 1)),
        _ => Err("unsupported term in a numeric (uintN) expression".into()),
    }
}

/// Attempt to read a full numeric comparison `<numexpr> <cmp> <numexpr>` starting at
/// `k`. Returns `None` (not an error) if the position doesn't parse as one — used to
/// disambiguate a parenthesized numeric LHS (`(#b1 + #b2) > (filesize \ 200)`) from a
/// boolean group (`($a or $b)`), which can't parse as a numeric expression. On the
/// `None` path the caller falls back to treating `(` as a boolean group opener.
fn try_numeric_comparison(toks: &[CTok], k: usize) -> Option<(String, usize)> {
    let (lhs, k1) = emit_int_expr(toks, k, 0).ok()?;
    let op = match toks.get(k1) {
        Some(CTok::Cmp(op)) => op.clone(),
        _ => return None,
    };
    let (rhs, k2) = emit_int_expr(toks, k1 + 1, 0).ok()?;
    Some((format!("{lhs} {op} {rhs}"), k2))
}

/// Synthesize a `path:` predicate for a module-field comparison (`pe.<field> <op>
/// <value>`), push it to `synth`, and return its generated name. String values
/// only accept equality (`==`/`!=`); numeric values accept the full comparison set.
/// Map a comparison operator to the argon predicate key; string values only accept
/// equality (`==`/`!=`).
fn cmp_key(op: &str, is_str: bool) -> Result<&'static str, String> {
    Ok(match op {
        "==" | "=" => "eq",
        "!=" => "ne",
        ">" if !is_str => "gt",
        ">=" if !is_str => "ge",
        "<" if !is_str => "lt",
        "<=" if !is_str => "le",
        _ => {
            return Err(format!(
                "operator `{op}` is not supported on a module field"
            ))
        }
    })
}

fn synth_field_pred(
    names: &mut LocalNames<'_>,
    synth: &mut Vec<(String, Value)>,
    path: &str,
    op: &str,
    value: Value,
) -> Result<String, String> {
    let key = cmp_key(op, value.is_string())?;
    let name = names.allocate(format!("__pe{}", synth.len()));
    let mut m = Map::new();
    m.insert("path".into(), json!(path));
    m.insert(key.into(), value);
    synth.push((name.clone(), Value::Object(m)));
    Ok(name)
}

/// Index of the `)` matching a `(` whose contents begin at `j` (so `j` is the token
/// just after the open paren). `None` if unbalanced.
fn match_rparen(toks: &[CTok], mut j: usize) -> Option<usize> {
    let mut depth = 1i32;
    while j < toks.len() {
        match &toks[j] {
            CTok::LParen => depth += 1,
            CTok::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// The leaf field name of a wildcard path (`pe.sections[*].name` → `name`).
fn leaf_of(path: &str) -> &str {
    path.rsplit('.').next().unwrap_or(path)
}

/// The container of a wildcard path — everything before the first `[*]`
/// (`pe.sections[*].name` → `pe.sections`).
fn wild_container(path: &str) -> &str {
    path.split("[*]").next().unwrap_or(path)
}

/// Map a `for`-body field to its `pe.<array>[*].<field>` wildcard path, if it belongs
/// to this loop. Two `for` forms: the integer-range form (`for i in (0..N)`, body
/// `pe.<arr>[i].<field>` — index rendered `[*]`), and the iterable form (`for v in
/// pe.<arr>`, body `v.<field>` — `array_path` is `pe.<arr>`). `None` if the field
/// isn't part of this iteration (so the body isn't a pe-array body).
fn body_field_wild(fa: &Field, var: &str, array_path: Option<&str>) -> Option<String> {
    match array_path {
        // Iterable form: `v.<rest>` → `<array_path>[*].<rest>`.
        Some(ap) => {
            if fa.var_index.is_some() {
                return None;
            }
            let rest = fa.path.strip_prefix(var)?.strip_prefix('.')?;
            Some(format!("{ap}[*].{rest}"))
        }
        // Range form: the body field is already `pe.<arr>[*].<field>`.
        None => (fa.var_index.as_deref() == Some(var) && module_root(&fa.path) == "pe")
            .then(|| fa.path.clone()),
    }
}

/// One `for`-body comparison term, normalized.
struct ForTerm {
    wild: String, // pe.<arr>[*].<field>
    leaf: String, // <field>
    key: String,  // eq / ne / gt / … / content
    val: Value,
}

/// Lower a `for` over a pe array. Two header forms — integer-range
/// (`for q i in (0..N) : (…)`) and iterable (`for q v in pe.<arr> : (…)`) — both
/// iterate a pe array. A body that's a disjunction of one-field comparisons
/// distributes to an OR of quantify-any wildcard-path predicates (sound for
/// `for any`); an `and` across fields of the SAME element becomes a same-object
/// group over the array. Returns the name to reference + the index past the body.
///
/// `Ok(None)` = not a pe-array `for` (a native integer/string-set `for`). `Err` =
/// a pe-array `for` in an unsupported shape (rejected rather than miscompiled).
fn try_pe_for(
    names: &mut LocalNames<'_>,
    toks: &[CTok],
    k: usize,
    synth: &mut Vec<(String, Value)>,
    same: &mut Vec<Value>,
) -> Result<Option<(String, usize)>, String> {
    if !matches!(&toks[k], CTok::Word(w) if w == "for") {
        return Ok(None);
    }
    let quant = match toks.get(k + 1) {
        Some(CTok::Quant(Quant::Any)) => "any".to_string(),
        Some(CTok::Quant(Quant::All)) => "all".to_string(),
        Some(CTok::Int(n)) => format!("count>={n}"),
        _ => return Ok(None),
    };
    let var = match toks.get(k + 2) {
        Some(CTok::Word(v)) => v.clone(),
        _ => return Ok(None),
    };
    if !matches!(toks.get(k + 3), Some(CTok::Word(w)) if w == "in") {
        return Ok(None);
    }
    // Iterable: `( <range> )` (range form) OR a `pe.<array>` field (iterable form).
    let (colon_at, array_path): (usize, Option<String>) = match toks.get(k + 4) {
        Some(CTok::LParen) => {
            let end = match_rparen(toks, k + 5)
                .ok_or_else(|| "missing `)` in the `for` range".to_string())?;
            (end + 1, None)
        }
        Some(CTok::Field(fa))
            if module_root(&fa.path) == "pe" && fa.var_index.is_none() && fa.call.is_none() =>
        {
            (k + 5, Some(fa.path.clone()))
        }
        _ => return Ok(None),
    };
    if !matches!(toks.get(colon_at), Some(CTok::Colon)) {
        return Ok(None);
    }
    let b = colon_at + 1;
    if !matches!(toks.get(b), Some(CTok::LParen)) {
        return Ok(None);
    }
    let body_end =
        match_rparen(toks, b + 1).ok_or_else(|| "missing `)` in the `for` body".to_string())?;
    // Claim this only when the first non-paren body token is a field of THIS loop.
    let ap = array_path.as_deref();
    let first = (b + 1..=body_end).find(|&j| !matches!(toks.get(j), Some(CTok::LParen)));
    let claims = first.is_some_and(
        |j| matches!(toks.get(j), Some(CTok::Field(fa)) if body_field_wild(fa, &var, ap).is_some()),
    );
    if !claims {
        return Ok(None);
    }
    // Walk the body: collect comparison terms, note the connectives used.
    let mut terms: Vec<ForTerm> = Vec::new();
    let (mut saw_or, mut saw_and) = (false, false);
    let mut j = b;
    while j <= body_end {
        match toks.get(j) {
            Some(CTok::LParen) | Some(CTok::RParen) => j += 1,
            Some(CTok::Word(w)) if w == "or" => {
                saw_or = true;
                j += 1;
            }
            Some(CTok::Word(w)) if w == "and" => {
                saw_and = true;
                j += 1;
            }
            Some(CTok::Field(fa)) => {
                let wild = body_field_wild(fa, &var, ap).ok_or_else(|| {
                    format!("`for` body field `{}` doesn't belong to the loop", fa.path)
                })?;
                if has_call_args(fa) {
                    return Err(format!("module call `{}(...)` is not supported", fa.path));
                }
                let (key, val) = match (toks.get(j + 1), toks.get(j + 2)) {
                    (Some(CTok::Cmp(o)), Some(CTok::Int(n))) => {
                        (cmp_key(o, false)?.into(), json!(n))
                    }
                    (Some(CTok::Cmp(o)), Some(CTok::Str(s))) => {
                        (cmp_key(o, true)?.into(), json!(s))
                    }
                    (Some(CTok::Word(w)), Some(CTok::Str(s))) if w == "contains" => {
                        ("content".to_string(), json!(s))
                    }
                    _ => {
                        return Err(format!(
                            "unsupported `for` body term — expected `{} <cmp|contains> <value>`",
                            fa.path
                        ))
                    }
                };
                let leaf = leaf_of(&wild).to_string();
                terms.push(ForTerm {
                    wild,
                    leaf,
                    key,
                    val,
                });
                j += 3;
            }
            _ => return Err("unsupported term in a pe `for`-loop body".into()),
        }
    }
    if terms.is_empty() {
        return Err("empty pe `for`-loop body".into());
    }
    if saw_and && saw_or {
        return Err("mixed `and`/`or` in a pe `for` body is not supported".into());
    }

    if saw_and {
        // `∃ element: A ∧ B ∧ …` — a same-object group over the array (each field
        // bound within ONE element). Sound only for `for any`.
        if quant != "any" {
            return Err("`for all`/`for N` with an `and` body is not supported".into());
        }
        let container = wild_container(&terms[0].wild).to_string();
        if terms.iter().any(|t| wild_container(&t.wild) != container) {
            return Err("`for` body `and` spans different pe arrays — not supported".into());
        }
        let mut of = Vec::new();
        for t in &terms {
            let nm = names.allocate(format!("__pe{}", synth.len()));
            let mut m = Map::new();
            m.insert("buffer".into(), json!(t.leaf)); // scoped to the element by the group
            m.insert(t.key.clone(), t.val.clone());
            synth.push((nm.clone(), Value::Object(m)));
            of.push(nm);
        }
        let grp = names.allocate(format!("__same{}", same.len()));
        same.push(json!({"as": grp, "container": container, "of": of}));
        return Ok(Some((grp, body_end + 1)));
    }

    // Disjunction (or single): `∃i:(A∨B) = (∃i A)∨(∃i B)` is sound for `for any`;
    // `all`/`count` can't distribute over OR, so allow them only for a single term.
    if terms.len() > 1 && quant != "any" {
        return Err(
            "`for all`/`for N` over a multi-term pe body is not supported (only `for any`)".into(),
        );
    }
    let term_quant = if terms.len() > 1 {
        "any"
    } else {
        quant.as_str()
    };
    let mut term_names = Vec::new();
    for t in &terms {
        let nm = names.allocate(format!("__pe{}", synth.len()));
        let mut m = Map::new();
        m.insert("path".into(), json!(t.wild));
        m.insert(t.key.clone(), t.val.clone());
        m.insert("quantify".into(), json!(term_quant));
        synth.push((nm.clone(), Value::Object(m)));
        term_names.push(nm);
    }
    Ok(Some((
        format!("({})", term_names.join(" or ")),
        body_end + 1,
    )))
}

/// The module root of a field path (`pe.sections[0].name` → `pe`).
fn module_root(path: &str) -> &str {
    path.split(['.', '[']).next().unwrap_or("")
}

/// Parse a module call's comma-separated argument list as quoted strings
/// (`"a", "b"` → `["a","b"]`). `None` if any argument isn't a plain quoted string
/// (e.g. a regex `/re/` arg), which the caller rejects.
fn parse_call_strings(args: &str) -> Option<Vec<String>> {
    args.split(',')
        .map(|p| {
            let p = p.trim();
            p.strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .map(str::to_string)
        })
        .collect()
}

/// Lower `pe.exports("X")` / `pe.imports("dll"[, "func"])` over the injected `pe`
/// artifact: `pe.exports` is an array of export-name strings (`pe.exports[*]`),
/// `pe.imports` an array of `{dll, functions:[…]}`. One-arg forms become a
/// quantify-any membership predicate (`pe.imports[*].dll`); the two-arg
/// `pe.imports(dll, func)` becomes a SAME-OBJECT group over `pe.imports` (one
/// entry whose `dll` matches AND whose `functions` contains `func`). Returns the
/// name to reference in the condition (a synth predicate or a same-group).
fn lower_pe_call(
    names: &mut LocalNames<'_>,
    path: &str,
    args: &str,
    synth: &mut Vec<(String, Value)>,
    same: &mut Vec<Value>,
) -> Result<String, String> {
    let strs = parse_call_strings(args)
        .ok_or_else(|| format!("`{path}(...)` — only quoted-string arguments are supported"))?;
    // Two-arg pe.imports(dll, func): correlate dll + function in the SAME entry.
    if path == "pe.imports" && strs.len() == 2 {
        let dll = names.allocate(format!("__pe{}", synth.len()));
        synth.push((dll.clone(), json!({"buffer": "dll", "eq": strs[0]})));
        let func = names.allocate(format!("__pe{}", synth.len()));
        synth.push((func.clone(), json!({"buffer": "functions", "eq": strs[1]})));
        let grp = names.allocate(format!("__same{}", same.len()));
        same.push(json!({"as": grp, "container": "pe.imports", "of": [dll, func]}));
        return Ok(grp);
    }
    let (arr_path, val) = match path {
        "pe.exports" if strs.len() == 1 => ("pe.exports[*]", &strs[0]),
        "pe.exports" => return Err("`pe.exports(...)` takes one name".into()),
        "pe.imports" if strs.len() == 1 => ("pe.imports[*].dll", &strs[0]),
        "pe.imports" => return Err("`pe.imports(...)` takes one or two strings".into()),
        _ => unreachable!("lower_pe_call only handles pe.exports/pe.imports"),
    };
    let name = names.allocate(format!("__pe{}", synth.len()));
    synth.push((
        name.clone(),
        json!({"path": arr_path, "eq": val, "quantify": "any"}),
    ));
    Ok(name)
}

/// CAPE/scan-time external variables we lower (to a predicate over the injected
/// `ext` artifact). An allowlist — an unknown bare identifier still rejects, so a
/// typo or unsupported construct is never silently turned into a never-firing rule.
fn is_external_var(name: &str) -> bool {
    matches!(
        name,
        "isLNK"
            | "is_lnk"
            | "filename"
            | "file_name"
            | "filepath"
            | "file_path"
            | "filetype"
            | "file_type"
            | "extension"
            | "filemime"
            | "mime"
    )
}

/// The lowering of one `condition:`: the argon condition string, the predicates
/// synthesized from `uintN`/`pe.`/`filesize` comparisons, any same-object groups
/// (for correlated `pe.imports(dll,fn)` / `and`-over-section-fields), and whether
/// the `pe` module was referenced (so the rule gains an MZ gate + `pe` callout).
struct Lowered {
    cond: String,
    synth: Vec<(String, Value)>,
    same: Vec<Value>,
    uses_pe: bool,
}

fn translate_condition(
    sec: &[char],
    strings: &[ImportedString],
    names: &mut LocalNames<'_>,
) -> Result<Lowered, String> {
    let aliases: HashMap<_, _> = strings
        .iter()
        .filter(|s| !s.raw.is_empty())
        .map(|s| (s.raw.as_str(), s.alias.as_str()))
        .collect();
    let mut toks = tokenize_condition(sec)?;
    for tok in &mut toks {
        let (prefix, id) = match tok {
            CTok::Count(id) => ('#', id),
            CTok::Offset(id, index) => {
                *index = alias_match_index(index, &aliases)?;
                ('@', id)
            }
            CTok::Length(id, index) => {
                *index = alias_match_index(index, &aliases)?;
                ('!', id)
            }
            _ => continue,
        };
        *id = string_alias(&aliases, id, prefix)?.to_owned();
    }
    let mut out = String::new();
    let mut synth: Vec<(String, Value)> = Vec::new();
    let mut same: Vec<Value> = Vec::new();
    let mut uses_pe = false;
    let mut k = 0;
    while k < toks.len() {
        // `for <quant> <binding> : ( <body> )` — emit the header; the body `( ... )`
        // flows through this same loop. argon's `for` syntax matches YARA's.
        if matches!(&toks[k], CTok::Word(w) if w == "for") {
            // `for <quant> v in (..) : ( pe.<arr>[v].<field> <cmp> v )` collapses to
            // one quantified wildcard-path predicate — layout-independent via `[*]`.
            if let Some((name, nk)) = try_pe_for(names, &toks, k, &mut synth, &mut same)? {
                out.push_str(&name);
                uses_pe = true;
                k = nk;
                continue;
            }
            out.push_str(" for ");
            k += 1;
            match toks.get(k) {
                Some(CTok::Quant(Quant::Any)) => out.push_str("any "),
                Some(CTok::Quant(Quant::All)) => out.push_str("all "),
                Some(CTok::Int(n)) => out.push_str(&format!("{n} ")),
                _ => return Err("expected any/all/N after 'for'".into()),
            }
            k += 1;
            if matches!(toks.get(k), Some(CTok::Word(w)) if w == "of") {
                k += 1;
                let (names, nk) = parse_of_target(&toks, k, strings, &aliases)?;
                if names.is_empty() {
                    return Err("`for ... of` set matched no strings".into());
                }
                out.push_str("of (");
                out.push_str(&names.join(", "));
                out.push(')');
                k = nk;
            } else {
                let var = match toks.get(k) {
                    Some(CTok::Word(v)) => v.clone(),
                    _ => return Err("expected a loop variable after 'for <quant>'".into()),
                };
                k += 1;
                if !matches!(toks.get(k), Some(CTok::Word(w)) if w == "in") {
                    return Err("expected 'in' after the loop variable".into());
                }
                k += 1;
                if !matches!(toks.get(k), Some(CTok::LParen)) {
                    return Err("expected '(' after 'in'".into());
                }
                let (lo, nk) = emit_int_expr(&toks, k + 1, 0)?;
                if !matches!(toks.get(nk), Some(CTok::DotDot)) {
                    return Err("expected '..' in the for range".into());
                }
                let (hi, nk2) = emit_int_expr(&toks, nk + 1, 0)?;
                if !matches!(toks.get(nk2), Some(CTok::RParen)) {
                    return Err("missing ')' in the for range".into());
                }
                out.push_str(&format!("{var} in ({lo}..{hi})"));
                k = nk2 + 1;
            }
            if !matches!(toks.get(k), Some(CTok::Colon)) {
                return Err("expected ':' after the for header".into());
            }
            out.push_str(" : ");
            k += 1;
            continue;
        }
        // `uintN(<expr>) <cmp> <expr>` -> a native numeric comparison in the argon
        // condition (`uint16(0) == 0x5a4d`, `uint32(@a[1] + 4) == 0x4550`). The
        // argon condition grammar parses uintN/@/!/#/arith directly, so we just
        // reconstruct the expression text — supporting computed offsets, nested
        // uintN, and arithmetic, not only a literal offset/value.
        if let CTok::Word(w) = &toks[k] {
            if uint_spec(w).is_some() {
                let (lhs, k1) = emit_int_expr(&toks, k, 0)?;
                let op = match toks.get(k1) {
                    Some(CTok::Cmp(op)) => op.clone(),
                    _ => return Err(format!("expected a comparison after `{w}(...)`")),
                };
                let (rhs, k2) = emit_int_expr(&toks, k1 + 1, 0)?;
                out.push_str(&format!("{lhs} {op} {rhs}"));
                k = k2;
                continue;
            }
            // `filesize <cmp> <int>` -> synthesized isdataat predicate(s).
            if w == "filesize" {
                if let (Some(CTok::Cmp(op)), Some(CTok::Int(n))) =
                    (toks.get(k + 1), toks.get(k + 2))
                {
                    let frag = filesize_fragment(names, op, *n, &mut synth)?;
                    out.push_str(&frag);
                    k += 3;
                    continue;
                }
                return Err(
                    "unsupported `filesize` expression — only `filesize <cmp> <int>` is handled"
                        .into(),
                );
            }
        }
        match &toks[k] {
            CTok::Quant(q) => {
                // <quant> of <them | (set)>
                if !matches!(toks.get(k + 1), Some(CTok::Word(w)) if w == "of") {
                    return Err("expected `of` after a quantifier".into());
                }
                let (names, nk) = parse_of_target(&toks, k + 2, strings, &aliases)?;
                let op = match q {
                    Quant::Any => " or ",
                    Quant::All => " and ",
                };
                if names.is_empty() {
                    return Err("`of` set matched no strings".into());
                }
                out.push('(');
                out.push_str(&names.join(op));
                out.push(')');
                k = nk;
            }
            CTok::Word(w) => {
                match w.as_str() {
                    "and" | "or" | "not" => {
                        out.push(' ');
                        out.push_str(w);
                        out.push(' ');
                        k += 1;
                    }
                    "of" | "them" => return Err(format!("unexpected `{w}`")),
                    // A bare identifier naming another rule → a cross-rule reference:
                    // emit it bare so the engine's compile step rewrites it to a
                    // RuleRef (resolved against the verdict map at scan time).
                    other if names.rule_names.contains(other) => {
                        out.push_str(other);
                        k += 1;
                    }
                    // A known external variable (CAPE `isLNK`, `filename`, …) → a
                    // predicate over the host-injected `ext` artifact. Bare use is a
                    // boolean (`isLNK` ⟺ ext.isLNK == true); `<cmp> v` / `contains v`
                    // are also supported. Unknown identifiers still reject.
                    other if is_external_var(other) => {
                        let path = format!("ext.{other}");
                        match toks.get(k + 1) {
                            Some(CTok::Cmp(op)) => {
                                let val = match toks.get(k + 2) {
                                    Some(CTok::Int(n)) => json!(n),
                                    Some(CTok::Str(s)) => json!(s),
                                    _ => {
                                        return Err(format!(
                                            "external `{other} {op}` needs an integer or string"
                                        ))
                                    }
                                };
                                let name = synth_field_pred(names, &mut synth, &path, op, val)?;
                                out.push_str(&name);
                                k += 3;
                            }
                            Some(CTok::Word(c)) if c == "contains" => {
                                let val = match toks.get(k + 2) {
                                    Some(CTok::Str(s)) => s.clone(),
                                    _ => {
                                        return Err(format!(
                                            "`{other} contains` needs a string literal"
                                        ))
                                    }
                                };
                                let name = names.allocate(format!("__pe{}", synth.len()));
                                synth.push((name.clone(), json!({"path": path, "content": val})));
                                out.push_str(&name);
                                k += 3;
                            }
                            _ => {
                                // bare boolean external
                                let name =
                                    synth_field_pred(names, &mut synth, &path, "==", json!(true))?;
                                out.push_str(&name);
                                k += 1;
                            }
                        }
                    }
                    other => return Err(format!("unsupported identifier `{other}` in condition")),
                }
            }
            CTok::Ref(raw) => {
                let name = string_alias(&aliases, raw, '$')?;
                // `$id at N` → `name at N` (match at an absolute offset).
                if matches!(toks.get(k + 1), Some(CTok::Word(w)) if w == "at") {
                    if let Some(CTok::Int(n)) = toks.get(k + 2) {
                        out.push_str(&format!("{name} at {n}"));
                        k += 3;
                    } else {
                        return Err(format!("`{name} at` must be followed by an integer"));
                    }
                } else if matches!(toks.get(k + 1), Some(CTok::Word(w)) if w == "in") {
                    // `$id in (lo..hi)` — bounds may be COMPUTED (`@a[1]`, `filesize`,
                    // arithmetic), e.g. `$s in (@anchor[1]..filesize)` = a bounded
                    // forward search for `s` after `anchor`'s match. The engine lowers
                    // a literal range to InRange and a computed one to InRangeExpr.
                    if !matches!(toks.get(k + 2), Some(CTok::LParen)) {
                        return Err(format!("expected '(' after `{name} in`"));
                    }
                    let (lo, nk) = emit_int_expr(&toks, k + 3, 0)?;
                    if !matches!(toks.get(nk), Some(CTok::DotDot)) {
                        return Err(format!("expected '..' in `{name} in (lo..hi)`"));
                    }
                    let (hi, nk2) = emit_int_expr(&toks, nk + 1, 0)?;
                    if !matches!(toks.get(nk2), Some(CTok::RParen)) {
                        return Err(format!("missing ')' in `{name} in (lo..hi)`"));
                    }
                    out.push_str(&format!("{name} in ({lo}..{hi})"));
                    k = nk2 + 1;
                } else {
                    out.push_str(&name);
                    k += 1;
                }
            }
            CTok::Offset(id, idx) => {
                // `@id[idx] <cmp> <int>` → argon-matrix match-offset term.
                match (toks.get(k + 1), toks.get(k + 2)) {
                    (Some(CTok::Cmp(op)), Some(CTok::Int(n))) => {
                        out.push_str(&format!("@{id}[{idx}] {op} {n}"));
                        k += 3;
                    }
                    _ => {
                        return Err(format!(
                        "unsupported `@{id}` expression — only `@{id}[i]? <cmp> <int>` is handled"
                    ))
                    }
                }
            }
            CTok::Length(id, idx) => match (toks.get(k + 1), toks.get(k + 2)) {
                (Some(CTok::Cmp(op)), Some(CTok::Int(n))) => {
                    out.push_str(&format!("!{id}[{idx}] {op} {n}"));
                    k += 3;
                }
                _ => {
                    return Err(format!(
                        "unsupported `!{id}` expression — only `!{id}[i]? <cmp> <int>` is handled"
                    ))
                }
            },
            CTok::Count(id) => {
                // `#id <cmp> <int-expr>` → occurrence count vs an expression. A literal
                // RHS lowers to `Condition::Count` (prefilterable); a computed RHS
                // (`#a > #b * 4`) to a `NumCmp` (Stage-2 confirm). Both via the engine.
                match toks.get(k + 1) {
                    Some(CTok::Cmp(op)) => {
                        let op = op.clone();
                        let (rhs, nk) = emit_int_expr(&toks, k + 2, 0)?;
                        out.push_str(&format!("#{id} {op} {rhs}"));
                        k = nk;
                    }
                    _ => {
                        return Err(format!(
                            "unsupported `#{id}` expression — only `#{id} <cmp> <expr>` is handled"
                        ))
                    }
                }
            }
            CTok::LParen => {
                // A `(` may open a boolean group OR begin a parenthesized numeric LHS
                // (`(#b1 + #b2) > (filesize \ 200)`). Try the numeric comparison first;
                // a boolean group can't parse as a numeric expression, so it falls back.
                if let Some((frag, nk)) = try_numeric_comparison(&toks, k) {
                    out.push_str(&frag);
                    k = nk;
                } else {
                    out.push('(');
                    k += 1;
                }
            }
            CTok::RParen => {
                out.push(')');
                k += 1;
            }
            CTok::Int(n) => {
                // `N of them` / `N of ($set)` → argon-matrix `N of (name1, name2, ...)`.
                if matches!(toks.get(k + 1), Some(CTok::Word(w)) if w == "of") {
                    let (names, nk) = parse_of_target(&toks, k + 2, strings, &aliases)?;
                    if names.is_empty() {
                        return Err("`of` set matched no strings".into());
                    }
                    out.push_str(&format!("{n} of ("));
                    out.push_str(&names.join(", "));
                    out.push(')');
                    k = nk;
                } else {
                    return Err(format!("unexpected number `{n}` in condition"));
                }
            }
            // `pe.<field> <cmp> <int|str>` → a synthesized path: predicate over the
            // PE-parser callout's artifact (the rule gains an MZ gate + enrich block).
            CTok::Field(fa) => {
                // `math.entropy(0, filesize) <cmp> V` → the engine's entropy matcher
                // (whole-buffer band). A specific window isn't expressible here.
                if fa.path == "math.entropy" {
                    let args: String = fa
                        .call
                        .as_deref()
                        .unwrap_or("")
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    if args != "0,filesize" {
                        return Err(
                            "only whole-buffer `math.entropy(0, filesize)` is supported".into()
                        );
                    }
                    let op = match toks.get(k + 1) {
                        Some(CTok::Cmp(op)) => op.clone(),
                        _ => return Err("`math.entropy(..)` must be compared to a number".into()),
                    };
                    let v = match toks.get(k + 2) {
                        Some(CTok::Float(f)) => *f,
                        Some(CTok::Int(n)) => *n as f64,
                        _ => return Err("`math.entropy(..)` needs a numeric threshold".into()),
                    };
                    let band = match op.as_str() {
                        ">" | ">=" => json!({ "min": v }),
                        "<" | "<=" => json!({ "max": v }),
                        _ => {
                            return Err("`math.entropy` supports only < <= > >= comparisons".into())
                        }
                    };
                    let name = names.allocate(format!("__pe{}", synth.len()));
                    synth.push((name.clone(), json!({"buffer": "*", "entropy": band})));
                    out.push_str(&name);
                    k += 3;
                    continue;
                }
                let root = module_root(&fa.path);
                if root != "pe" {
                    return Err(if has_call_args(fa) {
                        format!(
                            "module call `{}(...)` with arguments is not supported",
                            fa.path
                        )
                    } else {
                        format!("module `{root}.` is not supported")
                    });
                }
                // `pe.exports("X")` / `pe.imports("dll")` → array-membership over the
                // injected artifact (`pe.exports[*]` / `pe.imports[*].dll`), quantify
                // any. (Two-arg `pe.imports(dll, func)` needs same-object → deferred.)
                if matches!(fa.path.as_str(), "pe.exports" | "pe.imports") && fa.call.is_some() {
                    let name = lower_pe_call(
                        names,
                        &fa.path,
                        fa.call.as_deref().unwrap_or(""),
                        &mut synth,
                        &mut same,
                    )?;
                    out.push_str(&name);
                    uses_pe = true;
                    k += 1;
                    continue;
                }
                if has_call_args(fa) {
                    return Err(format!(
                        "module call `{}(...)` with arguments is not supported",
                        fa.path
                    ));
                }
                if fa.var_index.is_some() {
                    return Err(format!(
                        "loop-variable index in `{}` is only supported inside \
                         `for <quant> v in (..) : ( {} <cmp> .. )`",
                        fa.path, fa.path
                    ));
                }
                match toks.get(k + 1) {
                    // `pe.<field> <cmp> <int|str>` → a compared path: predicate.
                    Some(CTok::Cmp(op)) => {
                        let op = op.clone();
                        let val = match toks.get(k + 2) {
                            Some(CTok::Int(n)) => json!(n),
                            Some(CTok::Str(s)) => json!(s),
                            _ => {
                                return Err(format!(
                                    "`{} {op}` must be followed by an integer or string",
                                    fa.path
                                ))
                            }
                        };
                        let name = synth_field_pred(names, &mut synth, &fa.path, &op, val)?;
                        out.push_str(&name);
                        k += 3;
                    }
                    // `pe.<field> contains "X"` → a substring (content) match.
                    Some(CTok::Word(w)) if w == "contains" => {
                        let val = match toks.get(k + 2) {
                            Some(CTok::Str(s)) => s.clone(),
                            _ => return Err(format!("`{} contains` needs a string", fa.path)),
                        };
                        let name = names.allocate(format!("__pe{}", synth.len()));
                        synth.push((name.clone(), json!({"path": fa.path, "content": val})));
                        out.push_str(&name);
                        k += 3;
                    }
                    // `pe.<field> & FLAG` (and other arithmetic/bitwise on a pe field)
                    // — pe fields are path predicates over the injected artifact, not
                    // numeric IntExpr terms, so a masked-flag test isn't expressible.
                    Some(
                        CTok::Amp
                        | CTok::Pipe
                        | CTok::Caret
                        | CTok::Shl
                        | CTok::Shr
                        | CTok::Plus
                        | CTok::Minus
                        | CTok::Star
                        | CTok::Backslash
                        | CTok::Percent,
                    ) => {
                        return Err(format!(
                            "arithmetic/bitwise on a pe field (`{}`) is not supported",
                            fa.path
                        ))
                    }
                    // A bare `pe.<field>` (incl. an empty-call boolean like
                    // `pe.is_dll()` folded to `pe.is_dll`) → a truthiness test.
                    _ => {
                        let name =
                            synth_field_pred(names, &mut synth, &fa.path, "==", json!(true))?;
                        out.push_str(&name);
                        k += 1;
                    }
                }
                uses_pe = true;
            }
            CTok::Str(_) => return Err("unexpected string literal in condition".into()),
            CTok::Cmp(_) => return Err("comparison on an unsupported expression".into()),
            // Bare `$` — the current string in a `for ... of` body (optionally with
            // `at N` or `in (lo..hi)`, whose bounds may be computed).
            CTok::Dollar => {
                if matches!(toks.get(k + 1), Some(CTok::Word(w)) if w == "at") {
                    if let Some(CTok::Int(n)) = toks.get(k + 2) {
                        out.push_str(&format!("$ at {n}"));
                        k += 3;
                    } else {
                        return Err("`$ at` must be followed by an integer".into());
                    }
                } else if matches!(toks.get(k + 1), Some(CTok::Word(w)) if w == "in") {
                    if !matches!(toks.get(k + 2), Some(CTok::LParen)) {
                        return Err("expected '(' after '$ in'".into());
                    }
                    let (lo, nk) = emit_int_expr(&toks, k + 3, 0)?;
                    if !matches!(toks.get(nk), Some(CTok::DotDot)) {
                        return Err("expected '..' in '$ in (lo..hi)'".into());
                    }
                    let (hi, nk2) = emit_int_expr(&toks, nk + 1, 0)?;
                    if !matches!(toks.get(nk2), Some(CTok::RParen)) {
                        return Err("missing ')' in '$ in (lo..hi)'".into());
                    }
                    out.push_str(&format!("$ in ({lo}..{hi})"));
                    k = nk2 + 1;
                } else {
                    out.push('$');
                    k += 1;
                }
            }
            // A unary-led numeric comparison (`~uint8(0) == -256`, `-x == y`).
            CTok::Tilde | CTok::Minus => {
                if let Some((frag, nk)) = try_numeric_comparison(&toks, k) {
                    out.push_str(&frag);
                    k = nk;
                } else {
                    return Err("unexpected token in condition".into());
                }
            }
            CTok::Float(_)
            | CTok::Comma
            | CTok::Star
            | CTok::DotDot
            | CTok::Plus
            | CTok::Backslash
            | CTok::Percent
            | CTok::Amp
            | CTok::Pipe
            | CTok::Caret
            | CTok::Shl
            | CTok::Shr
            | CTok::Colon => return Err("unexpected token in condition".into()),
        }
    }
    let cond = out.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(Lowered {
        cond,
        synth,
        same,
        uses_pe,
    })
}

/// Use a numeric comparison at zero, where an isdataat predicate cannot express
/// length >= 0. Other thresholds use isdataat(K), which means buffer length > K.
fn filesize_fragment(
    names: &mut LocalNames<'_>,
    op: &str,
    n: u64,
    synth: &mut Vec<(String, Value)>,
) -> Result<String, String> {
    let op = if op == "=" { "==" } else { op };
    let mut add = |offset: u64| -> String {
        let name = names.allocate(format!("__fs{}", synth.len()));
        synth.push((name.clone(), json!({"buffer": "*", "isdataat": offset})));
        name
    };
    Ok(match op {
        ">=" | "<" | "<=" | "==" if n == 0 => format!("filesize {op} 0"),
        ">" => add(n),                        // length > n
        ">=" => add(n - 1),                   // length > n-1
        "<" => format!("not {}", add(n - 1)), // !(length > n-1)
        "<=" => format!("not {}", add(n)),    // !(length > n)
        "==" => {
            let ge = add(n - 1); // length >= n
            let gt = add(n); // length > n
            format!("({ge} and not {gt})") // length >= n and length <= n
        }
        other => return Err(format!("unsupported `filesize {other}` — use < <= > >= ==")),
    })
}

/// Byte width + endianness for a YARA `uintN`/`uintNbe` accessor (unsigned only).
fn uint_spec(name: &str) -> Option<(usize, &'static str)> {
    // Only `.is_some()` is consulted (to recognize the accessor); the engine's
    // condition grammar re-parses the emitted `<name>(...)` text. Mirrors the
    // engine's set: unsigned `uintN[be]` and signed `intN[be]`, widths 1/2/4/8.
    match name {
        "uint8" | "uint8be" | "int8" | "int8be" => Some((1, "little")),
        "uint16" | "int16" => Some((2, "little")),
        "uint16be" | "int16be" => Some((2, "big")),
        "uint32" | "int32" => Some((4, "little")),
        "uint32be" | "int32be" => Some((4, "big")),
        "uint64" | "int64" => Some((8, "little")),
        "uint64be" | "int64be" => Some((8, "big")),
        _ => None,
    }
}

/// Parse the target of `of` (`them` or `(set)`) into the matched predicate names.
fn parse_of_target(
    toks: &[CTok],
    k: usize,
    strings: &[ImportedString],
    aliases: &HashMap<&str, &str>,
) -> Result<(Vec<String>, usize), String> {
    match toks.get(k) {
        Some(CTok::Word(w)) if w == "them" => Ok((
            strings.iter().map(|string| string.alias.clone()).collect(),
            k + 1,
        )),
        Some(CTok::LParen) => {
            let mut names = Vec::new();
            let mut j = k + 1;
            loop {
                match toks.get(j) {
                    Some(CTok::Ref(raw)) => {
                        if matches!(toks.get(j + 1), Some(CTok::Star)) {
                            names.extend(
                                strings
                                    .iter()
                                    .filter(|s| s.raw.starts_with(raw))
                                    .map(|s| s.alias.clone()),
                            );
                            j += 2;
                        } else {
                            names.push(string_alias(aliases, raw, '$')?.to_owned());
                            j += 1;
                        }
                    }
                    _ => return Err("expected a `$string` in the `of (..)` set".into()),
                }
                match toks.get(j) {
                    Some(CTok::Comma) => j += 1,
                    Some(CTok::RParen) => return Ok((names, j + 1)),
                    _ => return Err("expected `,` or `)` in the `of (..)` set".into()),
                }
            }
        }
        _ => Err("expected `them` or `( ... )` after `of`".into()),
    }
}

enum Quant {
    Any,
    All,
}

/// A module/struct access in a condition, e.g. `pe.number_of_sections`,
/// `pe.sections[0].name`, `pe.sections[i].name` (loop-var index), `pe.imphash()`.
/// Lowered to a `path:"<path>"` predicate over the artifact the module's enricher
/// injects (`pe` → the PE-parser callout). The matcher never parses PE itself.
struct Field {
    /// argon node path: literal indices kept (`pe.sections[0].name`), a loop-var
    /// index rendered as the `[*]` wildcard (`pe.sections[*].name`).
    path: String,
    /// The loop variable used as an array index, if any (for the `for` rewrite).
    var_index: Option<String>,
    /// A trailing `(...)` call's argument text, if present (`None` = not a call).
    /// Empty (`pe.imphash()`) folds into `path`; non-empty (`pe.imports("k","f")`)
    /// is generally unsupported, except recognized forms like `math.entropy(0,X)`.
    call: Option<String>,
}

enum CTok {
    Ref(String),            // $id → predicate name (the `$` stripped)
    Count(String),          // #id → occurrence count of string `id`
    Offset(String, String), // @id / @id[i] → match offset; index text ("1" or a var)
    Length(String, String), // !id / !id[i] → match length
    Word(String),           // keyword/identifier (and/or/not/of/them/uintN/for/in/...)
    Quant(Quant),           // any | all
    Int(u64),               // integer literal (decimal or 0x-hex)
    Float(f64),             // float literal (e.g. math.entropy threshold 7.0)
    Str(String),            // "..." string literal (an rvalue in a comparison)
    Field(Field),           // module/struct access: pe.x / pe.sections[0].name / pe.imphash()
    Cmp(String),            // comparison operator: == != < <= > >=
    LParen,
    RParen,
    Comma,
    Star,
    Plus,      // `+` in a numeric (uintN) expression
    Minus,     // `-` in a numeric expression
    Backslash, // `\` — YARA integer division
    Percent,   // `%` — modulo
    Amp,       // `&` — bitwise and
    Pipe,      // `|` — bitwise or
    Caret,     // `^` — bitwise xor
    Tilde,     // `~` — unary bitwise not
    Shl,       // `<<` — left shift
    Shr,       // `>>` — right shift
    DotDot,    // `..` range separator in `$a in (lo..hi)`
    Colon,     // `:` separating a `for` header from its body
    Dollar,    // bare `$` — the current string of a `for ... of` loop
}

/// Read a `"..."` string literal in a condition (e.g. `pe.sections[0].name == ".text"`).
/// Handles `\"` and `\\`; other escapes pass through as the escaped char.
fn read_cond_string(s: &[char], i: usize) -> Result<(String, usize), String> {
    debug_assert_eq!(s.get(i), Some(&'"'));
    let mut out = String::new();
    let mut j = i + 1;
    while j < s.len() {
        match s[j] {
            '\\' => {
                if let Some(&c) = s.get(j + 1) {
                    out.push(c);
                    j += 2;
                    continue;
                }
                return Err("dangling escape in a condition string".into());
            }
            '"' => return Ok((out, j + 1)),
            c => {
                out.push(c);
                j += 1;
            }
        }
    }
    Err("unterminated condition string".into())
}

/// Read a module/struct access whose first identifier `root` was already consumed;
/// `i` points at the following `.` or `[`. Produces the argon node path (literal
/// indices kept, a loop-var index rendered as `[*]`), the loop var used (if any),
/// and whether a `(args)` call was present. Empty calls (`pe.imphash()`) fold away.
fn read_field_access(s: &[char], root: String, mut i: usize) -> Result<(Field, usize), String> {
    let mut path = root;
    let mut var_index: Option<String> = None;
    let mut call: Option<String> = None;
    loop {
        match s.get(i) {
            Some('.') => {
                let (m, ni) = read_ident(s, i + 1);
                if m.is_empty() {
                    return Err("expected a field name after `.`".into());
                }
                path.push('.');
                path.push_str(&m);
                i = ni;
                // A `(...)` immediately after a member is a call. The arg text is
                // captured: empty calls (`imphash()`) fold to the field name; a
                // recognized call (`math.entropy(0, filesize)`) is handled by the
                // caller; other arg calls are rejected there.
                if s.get(i) == Some(&'(') {
                    let mut j = i + 1;
                    while j < s.len() && s[j] != ')' {
                        j += 1;
                    }
                    if s.get(j) != Some(&')') {
                        return Err("missing `)` in a module call".into());
                    }
                    let args: String = s[i + 1..j].iter().collect::<String>().trim().to_string();
                    call = Some(args);
                    i = j + 1;
                }
            }
            Some('[') => {
                let mut j = i + 1;
                while j < s.len() && s[j] != ']' {
                    j += 1;
                }
                if s.get(j) != Some(&']') {
                    return Err("missing `]` in a module access index".into());
                }
                let inner: String = s[i + 1..j].iter().collect::<String>().trim().to_string();
                if inner.is_empty() {
                    return Err("empty index in a module access".into());
                }
                if inner.bytes().all(|b| b.is_ascii_digit()) {
                    path.push('[');
                    path.push_str(&inner);
                    path.push(']');
                } else if inner.chars().all(is_ident)
                    && !inner.starts_with(|c: char| c.is_ascii_digit())
                {
                    // A loop-variable index → the `[*]` wildcard (the `for` rewrite
                    // checks the var matches the enclosing loop variable).
                    path.push_str("[*]");
                    var_index.get_or_insert(inner);
                } else {
                    return Err(format!("unsupported module access index `[{inner}]`"));
                }
                i = j + 1;
            }
            _ => break,
        }
    }
    Ok((
        Field {
            path,
            var_index,
            call,
        },
        i,
    ))
}

/// Whether a field's trailing call (if any) carried arguments — `pe.imphash()`
/// (empty) is fine, `pe.imports("k","f")` is not.
fn has_call_args(field: &Field) -> bool {
    matches!(&field.call, Some(a) if !a.is_empty())
}

fn tokenize_condition(s: &[char]) -> Result<Vec<CTok>, String> {
    let mut toks = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                toks.push(CTok::LParen);
                i += 1;
            }
            ')' => {
                toks.push(CTok::RParen);
                i += 1;
            }
            ',' => {
                toks.push(CTok::Comma);
                i += 1;
            }
            '.' if s.get(i + 1) == Some(&'.') => {
                toks.push(CTok::DotDot);
                i += 2;
            }
            '*' => {
                toks.push(CTok::Star);
                i += 1;
            }
            '+' => {
                toks.push(CTok::Plus);
                i += 1;
            }
            '-' => {
                toks.push(CTok::Minus);
                i += 1;
            }
            ':' => {
                toks.push(CTok::Colon);
                i += 1;
            }
            '$' => {
                let (id, ni) = read_ident(s, i + 1);
                if id.is_empty() {
                    // `$*` — the all-strings set wildcard (emit empty `Ref`, leave the
                    // `*`; `parse_of_target` expands `Ref("")` + `Star` to all). A bare
                    // `$` is the current string of an enclosing `for ... of` loop.
                    if s.get(ni) == Some(&'*') {
                        toks.push(CTok::Ref(String::new()));
                        i = ni;
                    } else {
                        toks.push(CTok::Dollar);
                        i = ni;
                    }
                } else {
                    toks.push(CTok::Ref(id));
                    i = ni;
                }
            }
            '#' => {
                let (id, ni) = read_ident(s, i + 1);
                if id.is_empty() {
                    return Err("`#` must be followed by a string identifier".into());
                }
                toks.push(CTok::Count(id));
                i = ni;
            }
            '@' => {
                let (id, ni) = read_ident(s, i + 1);
                if id.is_empty() {
                    return Err("`@` must be followed by a string identifier".into());
                }
                let (idx, ni) = read_index_text(s, ni)?;
                toks.push(CTok::Offset(id, idx));
                i = ni;
            }
            '=' if s.get(i + 1) == Some(&'=') => {
                toks.push(CTok::Cmp("==".into()));
                i += 2;
            }
            '!' if s.get(i + 1) == Some(&'=') => {
                toks.push(CTok::Cmp("!=".into()));
                i += 2;
            }
            '!' => {
                let (id, ni) = read_ident(s, i + 1);
                if id.is_empty() {
                    return Err("`!` must be followed by a string identifier".into());
                }
                let (idx, ni) = read_index_text(s, ni)?;
                toks.push(CTok::Length(id, idx));
                i = ni;
            }
            '<' | '>' => {
                // `<<` / `>>` (shifts) bind before `<`/`<=`/`>`/`>=`.
                if s.get(i + 1) == Some(&c) {
                    toks.push(if c == '<' { CTok::Shl } else { CTok::Shr });
                    i += 2;
                } else {
                    let mut op = c.to_string();
                    i += 1;
                    if s.get(i) == Some(&'=') {
                        op.push('=');
                        i += 1;
                    }
                    toks.push(CTok::Cmp(op));
                }
            }
            '\\' => {
                toks.push(CTok::Backslash);
                i += 1;
            }
            '%' => {
                toks.push(CTok::Percent);
                i += 1;
            }
            '&' => {
                toks.push(CTok::Amp);
                i += 1;
            }
            '|' => {
                toks.push(CTok::Pipe);
                i += 1;
            }
            '^' => {
                toks.push(CTok::Caret);
                i += 1;
            }
            '~' => {
                toks.push(CTok::Tilde);
                i += 1;
            }
            c if c.is_ascii_digit() => {
                let (v, ni0) = read_int(s, i)?;
                // A float literal `<digits>.<digits>` (e.g. a math.entropy threshold)
                // — but NOT a `..` range, where the dot is followed by another dot.
                if s.get(ni0) == Some(&'.') && s.get(ni0 + 1).is_some_and(|c| c.is_ascii_digit()) {
                    let mut j = ni0 + 1;
                    while j < s.len() && s[j].is_ascii_digit() {
                        j += 1;
                    }
                    let text: String = s[i..j].iter().collect();
                    let f = text
                        .parse::<f64>()
                        .map_err(|_| format!("bad float literal {text:?}"))?;
                    toks.push(CTok::Float(f));
                    i = j;
                } else {
                    let (mut v, mut ni) = (v, ni0);
                    // YARA size-unit suffixes (used with `filesize`): KB / MB / GB.
                    if let Some(mult) = size_unit(s, ni) {
                        v = v.saturating_mul(mult);
                        ni += 2;
                    }
                    toks.push(CTok::Int(v));
                    i = ni;
                }
            }
            '"' => {
                let (text, ni) = read_cond_string(s, i)?;
                toks.push(CTok::Str(text));
                i = ni;
            }
            c if is_ident(c) => {
                let (w, ni) = read_ident(s, i);
                // A `.` or `[` after an identifier is a module/struct access
                // (`pe.number_of_sections`, `pe.sections[0].name`). Lower it to a
                // path: predicate over the module enricher's artifact.
                if matches!(s.get(ni), Some('.') | Some('[')) {
                    let (field, ni) = read_field_access(s, w, ni)?;
                    toks.push(CTok::Field(field));
                    i = ni;
                    continue;
                }
                match w.as_str() {
                    "any" => toks.push(CTok::Quant(Quant::Any)),
                    "all" => toks.push(CTok::Quant(Quant::All)),
                    _ => toks.push(CTok::Word(w)), // `for`/`in`/`of`/uintN/preds → Word
                }
                i = ni;
            }
            other => return Err(format!("unexpected character {other:?} in condition")),
        }
    }
    Ok(toks)
}

/// Read an integer literal: `0x`/`0X` hex or decimal. Returns the value and the
/// index just past it.
/// A YARA size-unit suffix at `i` (`KB`/`MB`/`GB`, case-insensitive) → its byte
/// multiplier, but only when it stands alone (not part of a longer identifier).
fn size_unit(s: &[char], i: usize) -> Option<u64> {
    let u1 = *s.get(i)?;
    if !s.get(i + 1)?.eq_ignore_ascii_case(&'B') {
        return None;
    }
    if s.get(i + 2).is_some_and(|c| is_ident(*c)) {
        return None; // e.g. `KBytes` — not a unit token
    }
    if u1.eq_ignore_ascii_case(&'K') {
        Some(1024)
    } else if u1.eq_ignore_ascii_case(&'M') {
        Some(1024 * 1024)
    } else if u1.eq_ignore_ascii_case(&'G') {
        Some(1024 * 1024 * 1024)
    } else {
        None
    }
}

/// Read an optional 1-based `[index]` for `@id[i]` / `!id[i]`; defaults to 1.
/// Read an optional `[ <index> ]` after `@`/`!`, returning the raw index TEXT
/// (a literal like `1` or a `for`-loop variable like `i`/`i + 1`) — argon's
/// condition grammar parses it as an integer expression. Defaults to `"1"`.
fn read_index_text(s: &[char], i: usize) -> Result<(String, usize), String> {
    if s.get(i) != Some(&'[') {
        return Ok(("1".into(), i));
    }
    let mut j = i + 1;
    while j < s.len() && s[j] != ']' {
        j += 1;
    }
    if s.get(j) != Some(&']') {
        return Err("missing `]` after a match index".into());
    }
    let inner: String = s[i + 1..j].iter().collect::<String>().trim().to_string();
    if inner.is_empty() {
        return Err("empty match index".into());
    }
    if inner == "0" {
        return Err("match index is 1-based; [0] is invalid".into());
    }
    Ok((inner, j + 1))
}

fn read_int(s: &[char], i: usize) -> Result<(u64, usize), String> {
    if s.get(i) == Some(&'0') && matches!(s.get(i + 1), Some('x') | Some('X')) {
        let start = i + 2;
        let mut j = start;
        while j < s.len() && s[j].is_ascii_hexdigit() {
            j += 1;
        }
        let hex: String = s[start..j].iter().collect();
        let v = u64::from_str_radix(&hex, 16).map_err(|_| format!("bad hex literal 0x{hex}"))?;
        return Ok((v, j));
    }
    let start = i;
    let mut j = i;
    while j < s.len() && s[j].is_ascii_digit() {
        j += 1;
    }
    let dec: String = s[start..j].iter().collect();
    let v = dec
        .parse::<u64>()
        .map_err(|_| format!("bad number {dec}"))?;
    Ok((v, j))
}
