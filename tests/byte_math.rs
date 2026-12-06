//! Bitwise / shift / integer-division-and-modulo operators in numeric conditions
//! (YARA `byte_math`-style arithmetic): `& | ^ ~ << >> \ %`, with YARA's operator
//! precedence (`|` < `^` < `&` < shifts < `+ -` < `* \ %` < unary). Exercised both
//! engine-native (the DSL parser) and through the YARA importer, plus an end-to-end
//! `filesize \ N` count-vs-expression that unlocks the obfuscated-JS family.

use argon_matrix::{import_yara, parse_ruleset, Document, RuleSet};

fn native(cond: &str) -> RuleSet {
    let j = format!(
        r#"[{{"id":"r","name":"n","category":"c","severity":50,"strings":{{}},"condition":{}}}]"#,
        serde_json::Value::String(cond.to_string())
    );
    RuleSet::compile(parse_ruleset(&j).unwrap()).unwrap()
}

fn imported(cond: &str) -> RuleSet {
    RuleSet::compile(import_yara(&format!("rule r {{ condition: {cond} }}")).unwrap()).unwrap()
}

fn d(bytes: Vec<u8>) -> Document {
    Document::from_bytes("f", bytes)
}

/// A 1-byte document whose value is `v`, for `uint8(0)`-style tests.
fn byte(v: u8) -> Document {
    d(vec![v])
}

#[test]
fn bitwise_and() {
    // 0x80 high bit set → uint8(0) & 0x80 == 0x80.
    for rs in [
        native("uint8(0) & 0x80 == 0x80"),
        imported("uint8(0) & 0x80 == 0x80"),
    ] {
        assert_eq!(rs.scan(&byte(0xF0)).len(), 1, "high bit set");
        assert!(rs.scan(&byte(0x7F)).is_empty(), "high bit clear");
    }
}

#[test]
fn bitwise_or_xor() {
    for rs in [
        native("uint8(0) | 0x0f == 0xff"),
        imported("uint8(0) | 0x0f == 0xff"),
    ] {
        assert_eq!(rs.scan(&byte(0xf0)).len(), 1);
        assert!(rs.scan(&byte(0xe0)).is_empty());
    }
    for rs in [
        native("uint8(0) ^ 0xff == 0x00"),
        imported("uint8(0) ^ 0xff == 0x00"),
    ] {
        assert_eq!(rs.scan(&byte(0xff)).len(), 1);
        assert!(rs.scan(&byte(0xfe)).is_empty());
    }
}

#[test]
fn shifts() {
    // 1 << 4 == 16; 0x80 >> 3 == 0x10.
    for rs in [
        native("uint8(0) << 4 == 16"),
        imported("uint8(0) << 4 == 16"),
    ] {
        assert_eq!(rs.scan(&byte(1)).len(), 1);
    }
    for rs in [
        native("uint8(0) >> 3 == 16"),
        imported("uint8(0) >> 3 == 16"),
    ] {
        assert_eq!(rs.scan(&byte(0x80)).len(), 1);
    }
}

#[test]
fn integer_division_and_modulo() {
    // YARA `\` is integer division; `%` is modulo.
    for rs in [
        native("uint8(0) \\ 7 == 14"),
        imported("uint8(0) \\ 7 == 14"),
    ] {
        assert_eq!(rs.scan(&byte(100)).len(), 1, "100 \\ 7 == 14");
        assert!(rs.scan(&byte(90)).is_empty(), "90 \\ 7 == 12");
    }
    for rs in [native("uint8(0) % 7 == 2"), imported("uint8(0) % 7 == 2")] {
        assert_eq!(rs.scan(&byte(100)).len(), 1, "100 % 7 == 2");
    }
}

#[test]
fn unary_bitnot() {
    // ~0xff over i64 == -256; the low byte read is 0xff.
    for rs in [native("~uint8(0) == -256"), imported("~uint8(0) == -256")] {
        assert_eq!(rs.scan(&byte(0xff)).len(), 1);
    }
}

#[test]
fn division_by_zero_is_undefined() {
    // No panic, no match: dividing by zero yields an undefined value.
    assert!(native("uint8(0) \\ 0 == 0").scan(&byte(5)).is_empty());
    assert!(native("uint8(0) % 0 == 0").scan(&byte(5)).is_empty());
}

#[test]
fn precedence_matches_yara() {
    // `*`/`\`/`%` bind tighter than `+`/`-`; shifts looser than `+`; `&` looser than
    // shifts; `^` looser than `&`; `|` loosest. Pin each boundary with a doc-free
    // constant comparison (filesize is the only buffer-dependent term, kept out).
    // 2 + 3 * 4 == 14 (not 20).
    assert_eq!(native("uint8(0) + 3 * 4 == 14").scan(&byte(2)).len(), 1);
    // 1 << 2 + 1 == 1 << 3 == 8 (shift looser than +).
    assert_eq!(native("uint8(0) << 2 + 1 == 8").scan(&byte(1)).len(), 1);
    // 0x0f & 0x06 == 0x06; but 0x0f & 0x04 | 0x02 == 0x06 (| looser than &).
    assert_eq!(
        native("uint8(0) & 0x04 | 0x02 == 0x06")
            .scan(&byte(0x0f))
            .len(),
        1
    );
    // parentheses override: (2 + 3) * 4 == 20.
    assert_eq!(native("(uint8(0) + 3) * 4 == 20").scan(&byte(2)).len(), 1);
}

#[test]
fn count_vs_filesize_division() {
    // A count directly on the LHS compared to a `filesize \ N` expression.
    // doc "ababab" → #m == 3, filesize == 6, 6\4 == 1, 3 > 1 → fires.
    let yar = r#"rule r {
        strings: $m = "ab"
        condition: #m > (filesize \ 4)
    }"#;
    let rs = RuleSet::compile(import_yara(yar).unwrap()).unwrap();
    assert_eq!(rs.scan(&d(b"ababab".to_vec())).len(), 1);
    // doc "abxxxxxxxx" → #m == 1, filesize == 10, 10\4 == 2, 1 > 2 false → no fire.
    assert!(rs.scan(&d(b"abxxxxxxxx".to_vec())).is_empty());
}

#[test]
fn obfuscated_js_condition_imports_and_matches() {
    // The exact troublesome shape from SUSP_obfuscated_JS: a parenthesized count-sum
    // LHS compared to a `filesize \ N` RHS, OR'd with simpler count thresholds, all
    // under a `filesize < N and (...)` guard.
    let yar = r#"rule r {
        strings:
            $b1 = "AA"
            $b2 = "BB"
            $b3 = "CC"
        condition:
            filesize < 1000000 and (
                (#b1 + #b2) > (filesize \ 4) or
                #b3 > 1
            )
    }"#;
    let rs = RuleSet::compile(import_yara(yar).unwrap()).unwrap();

    // doc: "AABBxx" → #b1=1, #b2=1, sum=2; filesize=6; 6\4==1; 2 > 1 → fires.
    assert_eq!(rs.scan(&d(b"AABBxx".to_vec())).len(), 1, "count-sum branch");

    // doc with #b3 > 1 → "CCCCzz" → #b3=2 → second branch fires.
    assert_eq!(
        rs.scan(&d(b"CCCCzz".to_vec())).len(),
        1,
        "count-threshold branch"
    );

    // benign: nothing repeated enough → no fire.
    assert!(rs.scan(&d(b"AAzz".to_vec())).is_empty(), "neither branch");
}
