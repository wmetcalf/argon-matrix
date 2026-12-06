//! MITRE ATT&CK technique tagging + coverage. Rules carry ATT&CK techniques in their
//! `meta` (YARA-style `mitre`/`attack`/reference fields); this extracts the technique
//! IDs (`T1059`, `T1059.001`) and rolls them up into a coverage map — the view a
//! detection-engineering team / marketplace uses to see what a ruleset actually covers.

use std::collections::BTreeMap;

use crate::rule::{MetaValue, Rule};

/// Extract the distinct ATT&CK technique IDs referenced anywhere in a rule's `meta`
/// (matching `T####` with an optional `.###` sub-technique), ascending + deduped.
pub fn techniques(rule: &Rule) -> Vec<String> {
    let mut out = Vec::new();
    for (_, v) in &rule.meta {
        if let MetaValue::Str(s) = v {
            extract_techniques(s, &mut out);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// ATT&CK-technique-ID coverage across a ruleset: technique → how many rules cite it.
pub fn coverage(rules: &[Rule]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for r in rules {
        for t in techniques(r) {
            *map.entry(t).or_insert(0) += 1;
        }
    }
    map
}

/// Scan `s` for ATT&CK technique IDs (`T` + 4 digits, optional `.` + 3 digits), each
/// preceded by a non-alphanumeric boundary so `PORT1059` doesn't match.
fn extract_techniques(s: &str, out: &mut Vec<String>) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let boundary = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if boundary && (b[i] == b'T' || b[i] == b't') {
            let digits = b[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
            if digits == 4 {
                let mut end = i + 5; // T + 4 digits
                                     // optional `.###` sub-technique
                if b.get(end) == Some(&b'.')
                    && b[end + 1..]
                        .iter()
                        .take(3)
                        .filter(|c| c.is_ascii_digit())
                        .count()
                        == 3
                {
                    end += 4;
                }
                let mut id = s[i..end].to_string();
                id.replace_range(0..1, "T"); // normalise the `T`
                out.push(id);
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_ruleset, RuleSet};

    fn rules(json: &str) -> Vec<Rule> {
        parse_ruleset(json).unwrap()
    }

    #[test]
    fn extracts_and_normalises_techniques() {
        let mut out = Vec::new();
        extract_techniques("maps to T1059 and t1059.001, port T99 ignored", &mut out);
        assert_eq!(out, vec!["T1059", "T1059.001"]);
        // boundary: not part of a larger token
        let mut o2 = Vec::new();
        extract_techniques("PORT1059 xT1055", &mut o2);
        assert!(o2.is_empty(), "no boundary → not a technique, got {o2:?}");
    }

    #[test]
    fn coverage_rolls_up_across_rules() {
        let rs = rules(
            r#"[
              {"id":"a","name":"n","category":"c","severity":50,
               "meta":{"mitre":"T1059.001 PowerShell","ref":"see T1027"},
               "strings":{"s":{"buffer":"*","content":"x"}},"condition":"s"},
              {"id":"b","name":"n","category":"c","severity":50,
               "meta":{"attack":"T1059"},
               "strings":{"s":{"buffer":"*","content":"y"}},"condition":"s"}
            ]"#,
        );
        // ensure they compile too
        RuleSet::compile(rs.clone()).unwrap();
        let cov = coverage(&rs);
        assert_eq!(cov.get("T1059").copied(), Some(1));
        assert_eq!(cov.get("T1059.001").copied(), Some(1));
        assert_eq!(cov.get("T1027").copied(), Some(1));
        assert_eq!(techniques(&rs[0]), vec!["T1027", "T1059.001"]);
    }
}
