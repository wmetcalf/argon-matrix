//! YARA→argon-matrix importer coverage harness.
//!
//! Usage: `yara_check <file.yar> [<file.yar> ...]`
//! Splits each file into top-level `rule { ... }` blocks and tries to import each
//! via `argon_matrix::import_yara`, printing one tab-separated line per rule:
//!   `OK\t<name>`            — imported into a argon-matrix rule
//!   `ERR\t<name>\t<reason>` — rejected (first line of the error)
//! Aggregate with shell to measure how much of a real corpus the subset covers.

use std::fs;

fn main() {
    for path in std::env::args().skip(1) {
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        for block in split_rules(&strip_comments(&src)) {
            let name = rule_name(&block);
            match argon_matrix::import_yara(&block) {
                Ok(_) => println!("OK\t{name}"),
                Err(e) => {
                    let reason = e.lines().next().unwrap_or("").replace('\t', " ");
                    println!("ERR\t{name}\t{reason}");
                }
            }
        }
    }
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Strip `//` and `/* */` comments, respecting `"..."` strings.
fn strip_comments(src: &str) -> String {
    let s: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    while i < s.len() {
        let c = s[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < s.len() {
                out.push(s[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        // Escaped char outside a string = a `/regex/` `\/` delimiter; copy the pair
        // so `\/\/` isn't mistaken for a `//` comment (mirrors src/yara.rs).
        if c == '\\' && i + 1 < s.len() {
            out.push(c);
            out.push(s[i + 1]);
            i += 2;
            continue;
        }
        if c == '/' && i + 1 < s.len() && s[i + 1] == '/' {
            while i < s.len() && s[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < s.len() && s[i + 1] == '*' {
            i += 2;
            while i + 1 < s.len() && !(s[i] == '*' && s[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Extract each top-level `rule ... { ... }` block (comments already stripped).
fn split_rules(src: &str) -> Vec<String> {
    let s: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= s.len() {
        let word = &s[i..i + 4] == ['r', 'u', 'l', 'e'].as_slice()
            && (i == 0 || !is_ident(s[i - 1]))
            && (i + 4 == s.len() || !is_ident(s[i + 4]));
        if word {
            if let Some(end) = rule_end(&s, i) {
                out.push(s[i..=end].iter().collect());
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// From the `rule` keyword, find the `{` then its matching `}` (skip `"..."`/`/.../`).
fn rule_end(s: &[char], kw: usize) -> Option<usize> {
    let mut i = kw + 4;
    while i < s.len() && s[i] != '{' {
        i += 1;
    }
    if i >= s.len() {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut in_re = false;
    while i < s.len() {
        let c = s[i];
        if in_str {
            if c == '\\' {
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
        } else if in_re {
            if c == '\\' {
                i += 2;
                continue;
            }
            if c == '/' {
                in_re = false;
            }
        } else {
            match c {
                '"' => in_str = true,
                '/' => in_re = true,
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn rule_name(block: &str) -> String {
    let after = block.trim_start_matches("rule").trim_start();
    after
        .chars()
        .take_while(|c| is_ident(*c))
        .collect::<String>()
}
