//! A guided tour of `scope`. Run with:  cargo run --example scope_tour
//!
//! Mental model in one line:
//!   `scope` answers "these predicates must all be true about the SAME thing —
//!    which thing?"  No scope = anywhere. scope:"X" = one element of array X.
//!    scope:{from,back:record} = the same entry. back:list = a sibling in that
//!    list. distinct = a DIFFERENT sibling.
//!
//! IMPORTANT: `scope` is OPT-IN. With no `scope`, every predicate matches
//! INDEPENDENTLY anywhere in the document — and that is the right default for
//! most rules (IOC presence, single-buffer content, cross-cutting facts).
//! Reach for `scope` only when a rule's facts are meaningless apart, so that
//! "anywhere" over-fires. You can also MIX: localize just the group that must
//! co-occur with `same:[...]`, and leave document-global predicates plain.

use argon_matrix::explain::explain_rule;
use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::{json, Value};

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

fn run(title: &str, question: &str, rule: &str, label: &str, doc: &Value, explain: bool) {
    let engine = rs(rule);
    let document = Document::from_json(doc);
    let hits = engine.scan(&document);
    let id = parse_ruleset(rule).unwrap()[0].id.clone();
    println!("\n━━━ {title} ━━━");
    println!("ask:  {question}");
    println!("doc ({label}): {}", serde_json::to_string(doc).unwrap());
    println!(
        "→ {}",
        if hits.is_empty() {
            "no match".to_string()
        } else {
            format!("MATCH ({} detection)", hits.len())
        }
    );
    if explain {
        let e = explain_rule(&engine, &id, &document).unwrap();
        for line in e.render().lines() {
            println!("    {line}");
        }
    }
}

fn main() {
    // ───────────────────────────────────────────────────────────────────────
    // A0. NO SCOPE is the DEFAULT — and usually correct. "Anywhere" is a
    //     feature: an IOC sweep wants presence, not co-location.
    // ───────────────────────────────────────────────────────────────────────
    let rule_a0 = r#"[{
      "id":"ioc","name":"known-bad hash AND known-bad domain present","category":"ioc","severity":80,
      "strings":{
        "hash":{"buffer":"*","content":"e3b0c44298fc1c14"},
        "domain":{"buffer":"*","content":"evil.example"}
      },
      "condition":"hash and domain"
    }]"#;
    // The two IOCs live in totally different parts of the report — and we DON'T
    // care: presence anywhere is the signal.
    let report = json!({
        "static":  { "sha256_prefix": "e3b0c44298fc1c14" },
        "network": { "dns": [ { "request": "evil.example" } ] }
    });
    run(
        "A0. No scope (the default) — 'anywhere' is correct here",
        "the report contains a known-bad hash AND a known-bad domain (anywhere)",
        rule_a0,
        "hash in static, domain in network",
        &report,
        false,
    );
    println!("    ✓ fires, and that's RIGHT — co-location is irrelevant for an IOC sweep.");

    // ───────────────────────────────────────────────────────────────────────
    // A. ...but "anywhere" OVER-FIRES when the facts are only meaningful
    //    TOGETHER. Same default, a rule whose meaning needs co-location.
    // ───────────────────────────────────────────────────────────────────────
    let rule_a = r#"[{
      "id":"c2","name":"host talked to paste.ee AND ran powershell","category":"c","severity":70,
      "strings":{
        "host":{"buffer":"hostname","content":"paste.ee"},
        "ps":{"buffer":"name","re":"(?i)powershell\\.exe$"}
      },
      "condition":"host and ps"
    }]"#;
    // Two hosts: paste.ee ran only chrome; powershell ran under a DIFFERENT host.
    let trap = json!({ "network": { "hosts": [
        { "hostname": "paste.ee",   "processes": [ { "name": "chrome.exe" } ] },
        { "hostname": "benign.com", "processes": [ { "name": "powershell.exe" } ] }
    ]}});
    run(
        "A. Same default — but here 'anywhere' over-fires",
        "a host that talked to paste.ee AND ran powershell",
        rule_a,
        "paste.ee→chrome, benign→powershell",
        &trap,
        false,
    );
    println!("    ⚠ fires, but paste.ee and powershell are DIFFERENT hosts — THIS rule's");
    println!("      meaning needs co-location, so here we DO want a scope (see B).");

    // ───────────────────────────────────────────────────────────────────────
    // B. scope:"network.hosts" — both predicates must hold under ONE host.
    // ───────────────────────────────────────────────────────────────────────
    let rule_b = r#"[{
      "id":"c2","name":"one host: paste.ee + powershell","category":"c","severity":70,
      "strings":{
        "host":{"buffer":"hostname","content":"paste.ee"},
        "ps":{"buffer":"name","re":"(?i)powershell\\.exe$"}
      },
      "condition":"host and ps",
      "scope":"network.hosts"
    }]"#;
    run(
        "B. scope:\"network.hosts\" — localize to one host (trap doc)",
        "same question, but the two facts must describe the SAME host",
        rule_b,
        "paste.ee→chrome, benign→powershell",
        &trap,
        false,
    );
    println!("    ✓ no longer fires — no single host has both.");
    let real = json!({ "network": { "hosts": [
        { "hostname": "paste.ee", "processes": [ { "name": "powershell.exe" } ] }
    ]}});
    run(
        "B. scope:\"network.hosts\" — the real hit",
        "same rule, a host that truly did both",
        rule_b,
        "paste.ee→powershell",
        &real,
        false,
    );
    println!("    ✓ fires: powershell is nested anywhere under the paste.ee host.");

    // ───────────────────────────────────────────────────────────────────────
    // C. THE SIBLING GAP — a flat key/value list. scope:"<list>" is too fine.
    // ───────────────────────────────────────────────────────────────────────
    let flat = json!({ "host_process_maps": [
        { "key": "host",    "value": "paste.ee" },
        { "key": "process", "value": "powershell.exe" }
    ]});
    let rule_c_container = r#"[{
      "id":"kvpair","name":"paste.ee + powershell in the map","category":"c","severity":70,
      "strings":{
        "host":{"buffer":"value","content":"paste.ee"},
        "ps":{"buffer":"value","re":"(?i)powershell\\.exe$"}
      },
      "condition":"host and ps",
      "scope":"host_process_maps"
    }]"#;
    run(
        "C. The sibling gap — scope:\"host_process_maps\" (element granularity)",
        "host=paste.ee and process=powershell, in a FLAT key/value list",
        rule_c_container,
        "two sibling pairs",
        &flat,
        true,
    );
    println!("    ✗ does NOT fire: each LIST ELEMENT holds only one value; the");
    println!("      explainer shows host in [0], proc in [1] — different records.");

    // ───────────────────────────────────────────────────────────────────────
    // D. scope:{from,back:"list"} — walk UP to the list, bind the siblings.
    // ───────────────────────────────────────────────────────────────────────
    let rule_d = r#"[{
      "id":"kvpair","name":"paste.ee + powershell in the map","category":"c","severity":70,
      "strings":{
        "host":{"buffer":"value","content":"paste.ee"},
        "ps":{"buffer":"value","re":"(?i)powershell\\.exe$"}
      },
      "condition":"host and ps",
      "scope":{"from":"host","back":"list"}
    }]"#;
    run(
        "D. scope:{from:\"host\", back:\"list\"} — bind siblings",
        "host=paste.ee, and a SIBLING entry process=powershell",
        rule_d,
        "two sibling pairs",
        &flat,
        true,
    );
    println!("    ✓ fires: anchor at host's entry, walk up to the list, find the sibling.");
    // And it still rejects siblings split across SEPARATE lists:
    let two_lists = json!({ "analyses": [
        { "host_process_maps": [ {"key":"host","value":"paste.ee"}, {"key":"process","value":"chrome.exe"} ] },
        { "host_process_maps": [ {"key":"host","value":"benign.com"}, {"key":"process","value":"powershell.exe"} ] }
    ]});
    run(
        "D. …still rejects cross-list pairs",
        "paste.ee in one map, powershell in ANOTHER map",
        rule_d,
        "two separate maps",
        &two_lists,
        false,
    );
    println!("    ✓ no match: the anchor's list doesn't contain powershell.");

    // ───────────────────────────────────────────────────────────────────────
    // E. back:"record" — bind two FIELDS of ONE entry (the key/value pair).
    // ───────────────────────────────────────────────────────────────────────
    let rule_e = r#"[{
      "id":"kv","name":"key=host paired with value=paste.ee","category":"c","severity":50,
      "strings":{
        "k":{"buffer":"key","content":"host"},
        "v":{"buffer":"value","content":"paste.ee"}
      },
      "condition":"k and v",
      "scope":{"from":"v","back":"record"}
    }]"#;
    run(
        "E. scope:{from:\"v\", back:\"record\"} — key+value of ONE entry",
        "an entry whose key is 'host' AND value is 'paste.ee' (same pair)",
        rule_e,
        "two sibling pairs",
        &flat,
        false,
    );
    println!("    ✓ fires: key and value bind within the same entry.");
    let mismatched = json!({ "host_process_maps": [
        { "key": "host",   "value": "benign.com" },
        { "key": "domain", "value": "paste.ee" }
    ]});
    run(
        "E. …rejects a cross-entry pairing",
        "key=host is one entry, value=paste.ee is a different entry",
        rule_e,
        "host→benign, domain→paste.ee",
        &mismatched,
        false,
    );
    println!("    ✓ no match: 'host' and 'paste.ee' are not the same entry.");

    // ───────────────────────────────────────────────────────────────────────
    // F. distinct — the matched sibling must be a DIFFERENT record.
    // ───────────────────────────────────────────────────────────────────────
    let rule_f = r#"[{
      "id":"twoenc","name":"two -enc flags in one cmdline","category":"c","severity":60,
      "strings":{
        "enc1":{"buffer":"flag","content":"-enc"},
        "enc2":{"buffer":"flag","content":"-enc"}
      },
      "condition":"enc1 and enc2",
      "scope":{"from":"enc1","back":"list","distinct":true}
    }]"#;
    let one = json!({ "args": [ { "flag": "-enc" } ] });
    let two = json!({ "args": [ { "flag": "-enc" }, { "flag": "-enc" } ] });
    run(
        "F. distinct:true — needs TWO separate entries",
        "a cmdline containing -enc TWICE (two distinct args)",
        rule_f,
        "one -enc",
        &one,
        false,
    );
    println!("    ✓ no match: only one -enc; the anchor's own entry is excluded.");
    run(
        "F. distinct:true — two -enc",
        "same rule",
        rule_f,
        "two -enc",
        &two,
        false,
    );
    println!("    ✓ fires: the second -enc is a distinct sibling.");
    println!("\n(without distinct, back:list would fire on a SINGLE -enc — both");
    println!(" predicates collapse onto the same node.)");

    // ───────────────────────────────────────────────────────────────────────
    // G. MIX — localize ONLY the group that must co-occur (`same`), and leave a
    //    document-global predicate plain ("anywhere"). The pattern that trips
    //    people up: whole-rule `scope` would wrongly force the global one inside.
    // ───────────────────────────────────────────────────────────────────────
    // A CAPE-ish report: a big sample whose behavior spawned cmd in one call. The
    // file size lives in target.file — NOWHERE near the calls array.
    let report_g = json!({
        "target":   { "file": { "size": 9_000_000 } },
        "behavior": { "calls": [
            { "api": "CreateProcessW",
              "arguments": [ { "name": "command", "value": "cmd.exe /c whoami" } ] }
        ]}
    });
    // RIGHT: `same` binds api+cmd within ONE call; `big` is a plain predicate that
    // matches anywhere (it's true of the whole sample, not of a call).
    let rule_g_mixed = r#"[{
      "id":"spawn_big","name":"big sample that spawned cmd in one call","category":"c","severity":75,
      "strings":{
        "api":{"buffer":"api","content":"CreateProcessW"},
        "cmd":{"buffer":"value","content":"cmd.exe"},
        "big":{"buffer":"size","gt":5000000}
      },
      "same":[{"as":"spawn","container":"calls","of":["api","cmd"]}],
      "condition":"spawn and big"
    }]"#;
    run(
        "G. Mix — `same` group (co-located) + a global predicate (anywhere)",
        "a >5MB sample whose behavior spawned cmd.exe within one call",
        rule_g_mixed,
        "size in target.file, cmd in behavior.calls",
        &report_g,
        true,
    );
    println!("    ✓ fires: api+cmd bound within one call; `big` matched anywhere (target.file).");

    // WRONG: whole-rule scope:"calls" forces EVERY predicate under a call — but the
    // file size isn't under a call, so `big` can't match and the rule never fires.
    let rule_g_naive = r#"[{
      "id":"spawn_big","name":"(naive) everything under calls","category":"c","severity":75,
      "strings":{
        "api":{"buffer":"api","content":"CreateProcessW"},
        "cmd":{"buffer":"value","content":"cmd.exe"},
        "big":{"buffer":"size","gt":5000000}
      },
      "condition":"api and cmd and big",
      "scope":"calls"
    }]"#;
    run(
        "G. …why whole-rule scope is WRONG here",
        "same facts, but scope:\"calls\" forces `big` inside a call too",
        rule_g_naive,
        "size in target.file, cmd in behavior.calls",
        &report_g,
        true,
    );
    println!("    ✗ no match: the breakdown shows ✓api ✓cmd ✗big — the file size isn't");
    println!("      under a call, so localizing the WHOLE rule breaks the global fact.");
    println!("      Lesson: scope the part that must co-occur, not the whole rule.");
}
