//! Sigma importer — realistic rules imported and run over JSON event documents.
//! Requires `--features sigma`.
#![cfg(feature = "sigma")]

use argon_matrix::{sigma, Document, RuleSet};

fn engine(yaml: &str) -> RuleSet {
    RuleSet::compile(sigma::import(yaml).expect("sigma import")).expect("compile")
}
fn ev(v: serde_json::Value) -> Document {
    Document::from_json(&v)
}

const PS_ENC: &str = r#"
title: Suspicious PowerShell Encoded Command
id: t-ps-enc
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  filter:
    User: 'SYSTEM'
  condition: selection and not filter
"#;

#[test]
fn selection_and_not_filter() {
    let e = engine(PS_ENC);
    // powershell + -enc by a normal user → fires
    assert_eq!(
        e.scan(&ev(serde_json::json!({
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgA",
            "User": "alice"
        })))
        .len(),
        1
    );
    // same, but User=SYSTEM → filtered out
    assert!(e
        .scan(&ev(serde_json::json!({
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgA",
            "User": "SYSTEM"
        })))
        .is_empty());
    // cmd.exe (not powershell) → selection fails
    assert!(e
        .scan(&ev(serde_json::json!({
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd.exe -enc",
            "User": "bob"
        })))
        .is_empty());
    // powershell but no encoded flag → CommandLine contains fails
    assert!(e
        .scan(&ev(serde_json::json!({
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -Command Get-Process",
            "User": "bob"
        })))
        .is_empty());
}

#[test]
fn one_of_them_and_wildcards() {
    let yaml = r#"
title: Recon Tools
id: t-recon
level: medium
detection:
  whoami:
    CommandLine|contains: 'whoami'
  netscan:
    CommandLine|re: 'net\s+(view|user)'
  susp_path:
    Image: 'C:\Users\\*\AppData\\*'
  condition: 1 of them
"#;
    let e = engine(yaml);
    assert_eq!(
        e.scan(&ev(serde_json::json!({"CommandLine":"whoami /all"})))
            .len(),
        1
    );
    assert_eq!(
        e.scan(&ev(serde_json::json!({"CommandLine":"net view"})))
            .len(),
        1
    );
    // wildcard path match (default field with * -> regex .*)
    assert_eq!(
        e.scan(&ev(
            serde_json::json!({"Image":"C:\\Users\\bob\\AppData\\Local\\x.exe"})
        ))
        .len(),
        1
    );
    assert!(e
        .scan(&ev(serde_json::json!({"CommandLine":"ping 8.8.8.8"})))
        .is_empty());
}

#[test]
fn unsupported_forms_are_rejected_cleanly() {
    // numeric N-of is flagged, not silently mis-imported
    let n_of = r#"
title: t
detection:
  a: { f: 'x' }
  b: { f: 'y' }
  c: { f: 'z' }
  condition: 2 of them
"#;
    assert!(sigma::import(n_of).unwrap_err().contains("2 of"));
    // an unsupported modifier is flagged
    let bad_mod = r#"
title: t
detection:
  sel: { Field|base64: 'x' }
  condition: sel
"#;
    assert!(sigma::import(bad_mod).unwrap_err().contains("base64"));
}

#[test]
fn cased_preserves_exact_and_shaped_string_matching() {
    for (field, pattern, hit, miss) in [
        ("Field|cased", "Alpha", "Alpha", "alpha"),
        (
            "Field|cased|contains",
            "Alpha",
            "prefix Alpha suffix",
            "prefix alpha suffix",
        ),
        (
            "Field|contains|cased",
            "Alpha",
            "prefix Alpha suffix",
            "prefix alpha suffix",
        ),
        (
            "Field|startswith|cased",
            "Al?ha",
            "Alpha suffixed",
            "prefix Alpha",
        ),
        (
            "Field|endswith|cased",
            "Al*ha",
            "prefix Alpha",
            "prefix alpha",
        ),
    ] {
        let yaml =
            format!("title: t\ndetection:\n  sel: {{ {field}: '{pattern}' }}\n  condition: sel");
        let e = engine(&yaml);
        assert_eq!(
            e.scan(&ev(serde_json::json!({"Field":hit}))).len(),
            1,
            "{field}"
        );
        assert!(
            e.scan(&ev(serde_json::json!({"Field":miss}))).is_empty(),
            "{field}"
        );
    }
}

#[test]
fn sigma_backslash_escapes_literals_and_wildcards() {
    for (field, pattern, hit, miss) in [
        (
            "Field",
            r#"C:\docs\name\?.txt"#,
            r#"C:\docs\name?.txt"#,
            r#"C:\docs\name1.txt"#,
        ),
        (
            "Field",
            r#"C:\docs\\*.txt"#,
            r#"C:\docs\a.txt"#,
            r#"C:\docsa.txt"#,
        ),
        (
            "Field",
            r#"C:\docs\\\*.txt"#,
            r#"C:\docs\*.txt"#,
            r#"C:\docs\a.txt"#,
        ),
        (
            "Field|contains|cased",
            r#"Alpha\*"#,
            "prefix Alpha* suffix",
            "prefix AlphaX suffix",
        ),
        (
            "Field|contains",
            r#"C:\\docs"#,
            r#"prefix c:\Docs suffix"#,
            "prefix C:Docs suffix",
        ),
    ] {
        let yaml =
            format!("title: t\ndetection:\n  sel: {{ {field}: '{pattern}' }}\n  condition: sel");
        let e = engine(&yaml);
        assert_eq!(
            e.scan(&ev(serde_json::json!({"Field":hit}))).len(),
            1,
            "{pattern}"
        );
        assert!(
            e.scan(&ev(serde_json::json!({"Field":miss}))).is_empty(),
            "{pattern}"
        );
    }
}
