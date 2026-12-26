//! `argon-matrix` CLI — the detection-engineering front door.
//!
//!   argon-matrix scan    <rules> <input>            scan a file, print detections JSON
//!   argon-matrix explain <rules> <rule_id> <input>  structured "why" trace (JSON)
//!   argon-matrix test    <rules.json>               run inline detection-as-code fixtures
//!   argon-matrix check   <rules>                    compile-validate; print the rule count
//!
//! `<rules>` format is auto-detected by extension: `.yar`/`.yara` → YARA importer,
//! `.yml`/`.yaml` → Sigma importer (needs `--features sigma`), else the JSON DSL.
//! `<input>` ending in `.json` is a structured document; anything else is raw bytes.

use std::process::ExitCode;

use argon_matrix::{Config, Document, RuleSet};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let rest = &args[2.min(args.len())..];
    match cmd {
        "scan" => cmd_scan(rest),
        "explain" => cmd_explain(rest),
        "test" => cmd_test(rest),
        "check" => cmd_check(rest),
        "coverage" => cmd_coverage(rest),
        "-h" | "--help" | "help" | "" => {
            usage(&args[0]);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand `{other}`\n");
            usage(&args[0]);
            ExitCode::from(2)
        }
    }
}

fn usage(bin: &str) {
    eprintln!(
        "usage:\n  \
         {bin} scan    [--grouped-regex-prefilter] <rules> <input>\n  \
         {bin} explain <rules> <rule_id> <input>\n  \
         {bin} test    <rules.json>\n  \
         {bin} check   <rules>\n  \
         {bin} coverage <rules>                        ATT&CK technique coverage\n\n\
         rules: .yar/.yara (YARA), .yml/.yaml (Sigma; --features sigma), else JSON DSL"
    );
}

/// Parse a ruleset into rules, auto-detecting the source format by extension.
fn load_rules(path: &str) -> Result<Vec<argon_matrix::rule::Rule>, String> {
    let src = std::fs::read_to_string(path).map_err(|e| format!("reading rules '{path}': {e}"))?;
    if path.ends_with(".yar") || path.ends_with(".yara") {
        argon_matrix::import_yara(&src)
    } else if path.ends_with(".yml") || path.ends_with(".yaml") {
        import_sigma(&src)
    } else {
        argon_matrix::parse_ruleset(&src).map_err(|e| e.to_string())
    }
}

/// Load + compile a ruleset.
fn load_ruleset(path: &str) -> Result<RuleSet, String> {
    RuleSet::compile(load_rules(path)?).map_err(|e| e.to_string())
}

fn load_ruleset_with_grouped_regex(path: &str) -> Result<RuleSet, String> {
    let config = Config {
        grouped_regex_prefilter: true,
        ..Config::default()
    };
    let src = std::fs::read_to_string(path).map_err(|e| format!("reading rules '{path}': {e}"))?;
    if path.ends_with(".yar") || path.ends_with(".yara") {
        return RuleSet::from_yara_with(&src, &config);
    }
    if path.ends_with(".yml") || path.ends_with(".yaml") {
        #[cfg(feature = "sigma")]
        return RuleSet::from_sigma_with(&src, &config);
        #[cfg(not(feature = "sigma"))]
        return Err("Sigma rules require a build with `--features sigma`".into());
    }
    RuleSet::from_json_with(&src, &config).map_err(|e| e.to_string())
}

#[cfg(feature = "sigma")]
fn import_sigma(src: &str) -> Result<Vec<argon_matrix::rule::Rule>, String> {
    argon_matrix::sigma::import(src)
}
#[cfg(not(feature = "sigma"))]
fn import_sigma(_src: &str) -> Result<Vec<argon_matrix::rule::Rule>, String> {
    Err("Sigma rules require a build with `--features sigma`".into())
}

fn load_doc(path: &str) -> Result<Document, String> {
    if path.ends_with(".json") {
        let s = std::fs::read_to_string(path).map_err(|e| format!("reading '{path}': {e}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&s).map_err(|e| format!("parsing input JSON '{path}': {e}"))?;
        Ok(Document::from_json(&v))
    } else {
        let bytes = std::fs::read(path).map_err(|e| format!("reading '{path}': {e}"))?;
        Ok(Document::from_bytes(
            argon_matrix::testkit::DEFAULT_BYTE_PATH,
            bytes,
        ))
    }
}

fn fail(e: impl std::fmt::Display) -> ExitCode {
    eprintln!("error: {e}");
    ExitCode::FAILURE
}

fn cmd_scan(a: &[String]) -> ExitCode {
    let grouped_regex_prefilter = a.first().is_some_and(|x| x == "--grouped-regex-prefilter");
    let a = if grouped_regex_prefilter { &a[1..] } else { a };
    let (Some(rules), Some(input)) = (a.first(), a.get(1)) else {
        eprintln!("usage: argon-matrix scan [--grouped-regex-prefilter] <rules> <input>");
        return ExitCode::from(2);
    };
    let loaded = if grouped_regex_prefilter {
        load_ruleset_with_grouped_regex(rules)
    } else {
        load_ruleset(rules)
    };
    let rs = match loaded {
        Ok(rs) => rs,
        Err(e) => return fail(e),
    };
    let doc = match load_doc(input) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let detections = rs.scan(&doc);
    println!("{}", serde_json::to_string_pretty(&detections).unwrap());
    eprintln!(
        "scanned {} rules over {} nodes -> {} detection(s)",
        rs.len(),
        doc.nodes.len(),
        detections.len()
    );
    ExitCode::SUCCESS
}

fn cmd_explain(a: &[String]) -> ExitCode {
    let (Some(rules), Some(id), Some(input)) = (a.first(), a.get(1), a.get(2)) else {
        eprintln!("usage: argon-matrix explain <rules> <rule_id> <input>");
        return ExitCode::from(2);
    };
    let rs = match load_ruleset(rules) {
        Ok(rs) => rs,
        Err(e) => return fail(e),
    };
    let doc = match load_doc(input) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    match argon_matrix::explain_rule(&rs, id, &doc) {
        Some(ex) => {
            println!("{}", serde_json::to_string_pretty(&ex.to_json()).unwrap());
            ExitCode::SUCCESS
        }
        None => fail(format!("no rule with id '{id}'")),
    }
}

fn cmd_test(a: &[String]) -> ExitCode {
    let Some(rules) = a.first() else {
        eprintln!("usage: argon-matrix test <rules.json>");
        return ExitCode::from(2);
    };
    let src = match std::fs::read_to_string(rules) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let report = match argon_matrix::testkit::run(&src) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    for c in &report.cases {
        let mark = if c.passed { "ok  " } else { "FAIL" };
        let detail = c.error.clone().unwrap_or_else(|| {
            format!(
                "expected match={}, got {}",
                c.expected_match, c.actual_match
            )
        });
        println!(
            "{mark}  {} :: {}{}",
            c.rule_id,
            c.name,
            if c.passed {
                String::new()
            } else {
                format!("  ({detail})")
            }
        );
    }
    println!(
        "\n{} passed, {} failed ({} total)",
        report.passed, report.failed, report.total
    );
    if report.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_check(a: &[String]) -> ExitCode {
    let Some(rules) = a.first() else {
        eprintln!("usage: argon-matrix check <rules>");
        return ExitCode::from(2);
    };
    match load_ruleset(rules) {
        Ok(rs) => {
            println!("ok: {} rule(s) compiled", rs.len());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn cmd_coverage(a: &[String]) -> ExitCode {
    let Some(rules) = a.first() else {
        eprintln!("usage: argon-matrix coverage <rules>");
        return ExitCode::from(2);
    };
    let rules = match load_rules(rules) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let cov = argon_matrix::attack::coverage(&rules);
    if cov.is_empty() {
        println!("no ATT&CK techniques found in rule metadata");
    } else {
        for (technique, count) in &cov {
            println!("{technique}\t{count} rule(s)");
        }
        println!(
            "\n{} technique(s) across {} rule(s)",
            cov.len(),
            rules.len()
        );
    }
    ExitCode::SUCCESS
}
