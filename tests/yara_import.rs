//! YARA → argon-matrix importer (subset) — punch-list P4.
//!
//! Each test imports real-ish YARA source, compiles the resulting argon-matrix rules,
//! and asserts end-to-end detection via `RuleSet::scan` — the importer reuses
//! the engine's matchers/validation, so a passing scan proves the lowering.

use argon_matrix::{import_yara, Document, RuleSet};

fn engine(src: &str) -> RuleSet {
    RuleSet::compile(import_yara(src).expect("import")).expect("compile")
}

fn d(bytes: &[u8]) -> Document {
    Document::from_bytes("f", bytes.to_vec())
}

// A text string with the `nocase` modifier matches case-insensitively anywhere.
#[test]
fn text_string_nocase() {
    let e = engine(
        r#"
        rule cred_theft {
            meta:
                author = "test"
            strings:
                $a = "EvilCorp" nocase
            condition:
                $a
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"... evilcorp toolkit ...")).len(), 1);
    assert_eq!(e.scan(&d(b"... EVILCORP ...")).len(), 1);
    assert!(e.scan(&d(b"... goodcorp ...")).is_empty());
}

// The `wide` modifier matches the UTF-16LE form of the literal.
#[test]
fn text_string_wide() {
    let e = engine(
        r#"
        rule wide_pass {
            strings:
                $w = "PASS" wide
            condition:
                $w
        }
    "#,
    );
    // "PASS" as UTF-16LE: 50 00 41 00 53 00 53 00
    assert_eq!(
        e.scan(&d(&[0x50, 0x00, 0x41, 0x00, 0x53, 0x00, 0x53, 0x00]))
            .len(),
        1
    );
    // The plain ASCII form does not satisfy a wide-only string.
    assert!(e.scan(&d(b"PASS")).is_empty());
}

// `fullword` requires the literal to be bounded by non-word bytes.
#[test]
fn text_string_fullword() {
    let e = engine(
        r#"
        rule fw {
            strings:
                $a = "cat" fullword
            condition:
                $a
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"the cat sat")).len(), 1);
    assert!(e.scan(&d(b"concatenate")).is_empty());
}

// A hex string exercising `??` (any byte), a `[m-n]` jump, and an alternation.
#[test]
fn hex_string_wildcards_jump_alternation() {
    let e = engine(
        r#"
        rule mz_stub {
            strings:
                $h = { 4D 5A ?? 90 [2-4] ( C3 | CC ) }
            condition:
                $h
        }
    "#,
    );
    // MZ <any> 90 <3 filler> C3
    assert_eq!(
        e.scan(&d(&[0x4D, 0x5A, 0xAA, 0x90, 0x11, 0x22, 0x33, 0xC3]))
            .len(),
        1
    );
    // The other alternation branch (CC) also matches.
    assert_eq!(
        e.scan(&d(&[0x4D, 0x5A, 0xAA, 0x90, 0x11, 0x22, 0xCC]))
            .len(),
        1
    );
    // Jump too short (1 byte < min 2 between 90 and the terminator).
    assert!(e.scan(&d(&[0x4D, 0x5A, 0xAA, 0x90, 0x11, 0xC3])).is_empty());
}

// A regex string with the inline `i` flag, and `\/` unescaped to `/`.
#[test]
fn regex_string_with_flag() {
    let e = engine(
        r#"
        rule url_re {
            strings:
                $r = /https?:\/\/evil[0-9]+/i
            condition:
                $r
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"go to HTTP://EVIL42 now")).len(), 1);
    assert!(e.scan(&d(b"go to http://good now")).is_empty());
}

// Boolean condition: `$a and not $b`.
#[test]
fn boolean_and_not() {
    let e = engine(
        r#"
        rule gated {
            strings:
                $a = "needle"
                $b = "allowlisted"
            condition:
                $a and not $b
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"a needle in here")).len(), 1);
    assert!(e.scan(&d(b"a needle, but allowlisted")).is_empty());
}

// `any of them` → OR over all strings.
#[test]
fn any_of_them() {
    let e = engine(
        r#"
        rule any3 {
            strings:
                $a = "alpha"
                $b = "bravo"
                $c = "charlie"
            condition:
                any of them
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"only bravo present")).len(), 1);
    assert!(e.scan(&d(b"none of the words")).is_empty());
}

// `all of them` → AND over all strings.
#[test]
fn all_of_them() {
    let e = engine(
        r#"
        rule all2 {
            strings:
                $a = "alpha"
                $b = "bravo"
            condition:
                all of them
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"alpha and bravo")).len(), 1);
    assert!(e.scan(&d(b"alpha only")).is_empty());
}

// `any of ($a*)` → OR over the prefix-matched subset only.
#[test]
fn any_of_wildcard_set() {
    let e = engine(
        r#"
        rule subset {
            strings:
                $a1 = "foo"
                $a2 = "bar"
                $b  = "baz"
            condition:
                any of ($a*)
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"has bar")).len(), 1); // $a2 in the set
    assert!(e.scan(&d(b"has baz")).is_empty()); // only $b, not in $a*
}

// Multiple rules in one source each compile and fire independently.
#[test]
fn multiple_rules() {
    let e = engine(
        r#"
        rule one { strings: $a = "uno" condition: $a }
        rule two { strings: $a = "dos" condition: $a }
    "#,
    );
    assert_eq!(e.scan(&d(b"uno")).len(), 1);
    assert_eq!(e.scan(&d(b"dos")).len(), 1);
    assert_eq!(e.scan(&d(b"uno y dos")).len(), 2);
    assert!(e.scan(&d(b"tres")).is_empty());
}

// --- unsupported features must return a clear Err, never miscompile ---

// `$s in (@anchor[1]..filesize)` — a string match bounded to a COMPUTED byte
// range (after another match). Real ordering rules (CVE_2015_2545, EITest) need it.
#[test]
fn string_in_computed_range_imports() {
    let e = engine(
        r#"rule ordered {
            strings: $a = "ANCHOR" $s = "PAYLOAD"
            condition: $a and $s in (@a[1]..filesize)
        }"#,
    );
    assert_eq!(e.scan(&d(b"xx ANCHOR yy PAYLOAD")).len(), 1); // payload after anchor
    assert!(e.scan(&d(b"PAYLOAD yy ANCHOR")).is_empty()); // payload before anchor
                                                          // a literal range still imports.
    assert!(import_yara(r#"rule r { strings: $s = "x" condition: $s in (0..100) }"#).is_ok());
}

// A bare identifier naming another rule imports as a cross-rule reference.
// A regex with escaped slashes (`\/\/`) must not be eaten by comment stripping
// (the `//` inside `\/\/` is NOT a line comment). Real shape: BlitzGrabber $s1.
#[test]
fn regex_with_escaped_slashes_not_a_comment() {
    let e = engine(
        r#"rule r {
            strings: $s1 = /;\/\/(SCREENSHOT|FORKBOMB)\/\// ascii wide
            condition: $s1
        }"#,
    );
    assert_eq!(e.scan(&d(b"x;//SCREENSHOT// y")).len(), 1);
    assert!(e.scan(&d(b"x;//OTHER// y")).is_empty());
    // a genuine `//` line comment is still stripped.
    assert!(import_yara("rule c { // cmt\n strings: $a=\"z\" condition: $a }").is_ok());
}

// `#a <cmp> <expr>` — an occurrence count compared to an expression (another count),
// not just a literal. Real shape: `#fref > (#fdso * 4)`.
#[test]
fn count_compared_to_expression() {
    let e = engine(r#"rule r { strings: $a = "X" $b = "Y" condition: #a > (#b * 2) }"#);
    assert_eq!(e.scan(&d(b"X X X Y")).len(), 1); // 3 > 1*2
    assert!(e.scan(&d(b"X X Y")).is_empty()); // 2 > 2 false
                                              // a literal RHS still imports (and prefilters).
    assert!(import_yara(r#"rule r { strings: $a = "X" condition: #a >= 2 }"#).is_ok());
}

#[test]
fn private_rule_matches_without_emitting_detection() {
    let e = engine(
        r#"
        private rule IsZip { strings: $z = "PK" condition: $z }
        rule ZipMacro { strings: $m = "vbaProject" condition: IsZip and $m }
    "#,
    );
    let fired = |b: &[u8]| {
        let mut v: Vec<String> = e.scan(&d(b)).into_iter().map(|x| x.rule_id).collect();
        v.sort();
        v
    };
    assert!(fired(b"PK\x03\x04").is_empty());
    assert_eq!(fired(b"PK\x03\x04 vbaProject"), vec!["ZipMacro"]);
    assert_eq!(fired(b"vbaProject but no zip"), Vec::<String>::new()); // IsZip didn't fire
}

#[test]
fn unsupported_module_access() {
    // `pe.<field> <cmp> <v>` now lowers to the pe-enrichment route (see yara_pe.rs);
    // the still-unsupported forms must Err rather than miscompile.
    for bad in [
        r#"rule m { condition: cuckoo.network.dns_lookup(/evil/) }"#, // unknown module
        r#"rule m { condition: pe.dataaa(1, 2, 3) }"#,                // unknown pe call
        r#"rule m { condition: pe.characteristics & 0x2000 }"#,       // bitwise
    ] {
        let err = import_yara(bad).unwrap_err();
        assert!(
            err.contains("module") || err.contains("supported") || err.contains("character"),
            "{err}"
        );
    }
}

// `N of them` now imports to a argon-matrix `N of (...)` count quantifier (Y4).
#[test]
fn n_of_them_imports_and_detects() {
    let e = engine(r#"rule n { strings: $a = "x9" $b = "y9" $c = "z9" condition: 2 of them }"#);
    assert_eq!(e.scan(&d(b"x9 and y9 here")).len(), 1); // 2 of 3
    assert_eq!(e.scan(&d(b"x9 y9 z9")).len(), 1); // 3 of 3
    assert!(e.scan(&d(b"only x9 here")).is_empty()); // 1 of 3
}

// A YARA string named with a leading digit (`$10`) — the argon condition lexer
// would read `10` as a number, so the importer sanitizes it (→ `_10`) in both the
// predicate map and every reference. This is the real `5 of them` + `$10` shape.
#[test]
fn digit_leading_string_id() {
    let e = engine(
        r#"rule dig {
            strings: $s1 = "aa" $s2 = "bb" $10 = "cc"
            condition: 2 of them
        }"#,
    );
    assert_eq!(e.scan(&d(b"aa and cc")).len(), 1); // 2 of 3 ($s1, $10)
    assert!(e.scan(&d(b"only aa")).is_empty()); // 1 of 3
                                                // explicit reference + count to the digit id
    let e2 = engine(r#"rule d2 { strings: $10 = "z" condition: $10 and #10 == 2 }"#);
    assert_eq!(e2.scan(&d(b"z z")).len(), 1);
    assert!(e2.scan(&d(b"z")).is_empty()); // only 1 occurrence
}

// `@a`/`@a[i]` (offset), `!a` (length), and `$a at N` now import (offset family).
#[test]
fn offset_length_at_imported() {
    // $a = "MZ" at offset 0, and its 1st match offset is < 1024.
    let e = engine(
        r#"
        rule pe_at_start {
            strings:
                $a = "MZ"
            condition:
                $a at 0 and @a[1] < 1024
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"MZ\x90\x00 rest")).len(), 1, "MZ at offset 0");
    assert!(e.scan(&d(b"\x00MZ")).is_empty(), "MZ not at offset 0");

    // `!a == 4` length gate.
    let len = engine(r#"rule l { strings: $a = /A+/ condition: $a and !a[1] == 3 }"#);
    assert_eq!(len.scan(&d(b"..AAA..")).len(), 1);
    assert!(len.scan(&d(b"..AA..")).is_empty());
}

// `for` iterators now import — string-set, integer-range with a computed offset,
// and the nested `$ in (computed range)` Flash-exploit shape.
#[test]
fn for_loops_import_and_detect() {
    // for all of (s1,s2): $  — every set member present.
    let setf = engine(
        r#"rule sf { strings: $s1 = "aa" $s2 = "bb"
           condition: for all of ($s*) : ( $ ) }"#,
    );
    assert_eq!(setf.scan(&d(b"aa and bb")).len(), 1);
    assert!(setf.scan(&d(b"aa only")).is_empty());

    // for any i in (1..#m): uint32(@m[i] + 4) == 16 — match-relative computed read.
    let rangef = engine(
        r#"rule rf { strings: $m = "MARK"
           condition: for any i in (1..#m) : ( uint32(@m[i] + 4) == 16 ) }"#,
    );
    let mut buf = b"MARK".to_vec();
    buf.extend_from_slice(&9u32.to_le_bytes());
    buf.extend_from_slice(b"MARK");
    buf.extend_from_slice(&16u32.to_le_bytes());
    assert_eq!(rangef.scan(&d(&buf)).len(), 1);

    // Nested: for any i over hdr, all set members within a computed window — the
    // Flash-exploit `$ in (@hdr[i]..@hdr[i] + N)` shape.
    let nested = engine(
        r#"rule nf { strings: $hdr = "HDR" $a = "alpha" $b = "beta"
           condition: for any i in (1..#hdr) : ( for all of ($a,$b) : ( $ in (@hdr[1]..@hdr[1] + 32) ) ) }"#,
    );
    assert_eq!(nested.scan(&d(b"HDR alpha beta")).len(), 1);
}

// `filesize <cmp> N` now imports to an isdataat-based length gate (Y7).
#[test]
fn filesize_gate() {
    // small file: $s present AND length < 32.
    let lt = engine(r#"rule fs { strings: $s = "tag" condition: $s and filesize < 32 }"#);
    assert_eq!(lt.scan(&d(b"tag here")).len(), 1); // 8 bytes < 32
    let mut big = b"tag".to_vec();
    big.extend(std::iter::repeat_n(b'.', 64)); // 67 bytes >= 32
    assert!(lt.scan(&d(&big)).is_empty());

    // large file: $s present AND length > 32.
    let gt = engine(r#"rule fs2 { strings: $s = "tag" condition: $s and filesize > 32 }"#);
    assert!(gt.scan(&d(b"tag here")).is_empty()); // 8 bytes, not > 32
    assert_eq!(gt.scan(&d(&big)).len(), 1); // 67 bytes > 32

    // YARA size-unit suffix: `filesize < 1KB` (= 1024 bytes).
    let kb = engine(r#"rule fs3 { strings: $s = "tag" condition: $s and filesize < 1KB }"#);
    assert_eq!(kb.scan(&d(b"tag here")).len(), 1); // 8 bytes < 1024
    let mut over = b"tag".to_vec();
    over.extend(std::iter::repeat_n(b'.', 2000)); // > 1024 bytes
    assert!(kb.scan(&d(&over)).is_empty());
}

#[test]
fn missing_condition_is_err() {
    let err = import_yara(r#"rule bad { strings: $a = "x" }"#).unwrap_err();
    assert!(err.contains("condition"), "{err}");
}

#[test]
fn empty_input_is_err() {
    assert!(import_yara("   // just a comment\n").is_err());
}

// --- uintN(off) <cmp> val -> synthesized byte_test predicate (Y1) ---

// The classic `uint16(0) == 0x5A4D` MZ gate, combined with a string.
#[test]
fn uint16_mz_gate_and_string() {
    let e = engine(
        r#"
        rule mz_marker {
            strings:
                $s = "marker"
            condition:
                uint16(0) == 0x5A4D and $s
        }
    "#,
    );
    // MZ header + the string -> fires.
    let mut mz = vec![0x4D, 0x5A];
    mz.extend_from_slice(b"....marker....");
    assert_eq!(e.scan(&d(&mz)).len(), 1);
    // string present but not an MZ file -> the byte_test gate rejects it.
    assert!(e.scan(&d(b"....marker....")).is_empty());
    // MZ but no string -> no fire.
    assert!(e.scan(&d(&[0x4D, 0x5A, 0x00, 0x01])).is_empty());
}

// A bare `uint16(0)==0x5A4D` (no strings) imports to a single byte_test rule.
#[test]
fn uint16_gate_only() {
    let e = engine(r#"rule mz { condition: uint16(0) == 0x5A4D }"#);
    assert_eq!(e.scan(&d(&[0x4D, 0x5A, 0x90, 0x00])).len(), 1);
    assert!(e.scan(&d(&[0x7F, 0x45, 0x4C, 0x46])).is_empty()); // ELF, not MZ
}

// uint8 equality and the `!=` / big-endian forms.
#[test]
fn uint8_and_be_and_ne() {
    // uint8(0) == 0x4D matches a leading 'M'.
    let e = engine(r#"rule u8 { condition: uint8(0) == 0x4D }"#);
    assert_eq!(e.scan(&d(b"Mxyz")).len(), 1);
    assert!(e.scan(&d(b"xyz")).is_empty());

    // uint16be(0) == 0x4D5A reads big-endian (so the bytes are 4D 5A in order).
    let be = engine(r#"rule u16be { condition: uint16be(0) == 0x4D5A }"#);
    assert_eq!(be.scan(&d(&[0x4D, 0x5A])).len(), 1);
    assert!(be.scan(&d(&[0x5A, 0x4D])).is_empty());

    // `!=` gate: fires when the first byte is NOT 0x00.
    let ne = engine(r#"rule nz { condition: uint8(0) != 0x00 }"#);
    assert_eq!(ne.scan(&d(b"A")).len(), 1);
    assert!(ne.scan(&d(&[0x00])).is_empty());
}

// `N of ($set*)` imports to a count over the prefix-matched members (Y4).
#[test]
fn n_of_wildcard_set_imports_and_detects() {
    let e = engine(
        r#"rule s { strings: $s1="aa" $s2="bb" $s3="cc" $other="dd" condition: 2 of ($s*) }"#,
    );
    assert_eq!(e.scan(&d(b"aa bb")).len(), 1); // 2 of the $s* set
    assert!(e.scan(&d(b"aa dd")).is_empty()); // only $s1 + $other (not in set)
}

// `N of ($*)` — the all-strings set wildcard — counts over every declared string.
#[test]
fn n_of_all_wildcard_imports_and_detects() {
    let e = engine(r#"rule s { strings: $a="aa" $b="bb" $c="cc" condition: 2 of ($*) }"#);
    assert_eq!(e.scan(&d(b"aa bb")).len(), 1); // 2 of all 3
    assert!(e.scan(&d(b"aa only")).is_empty()); // only 1
                                                // `$*` mixed with prefix sets and a uintN gate, as real CAPE rules write it.
    let e2 = engine(
        r#"rule m { strings: $s1="x1" $s2="x2" $f1="y1"
           condition: uint16(0)==0x4949 and (2 of ($*) or all of ($f*)) }"#,
    );
    let mut hdr = vec![0x49u8, 0x49];
    hdr.extend_from_slice(b" x1 x2");
    assert_eq!(e2.scan(&d(&hdr)).len(), 1);
}

// Computed offsets: nested `uintN`, arithmetic, and match-position reads now import
// (the PE-header walk and the @-relative read). Evaluated per buffer.
#[test]
fn computed_offset_uintn_imports_and_detects() {
    // The classic PE check: the dword at the e_lfanew offset (uint32 @ 0x3C) is the
    // "PE\0\0" signature. Build MZ ... e_lfanew=0x40 ... "PE\0\0" at 0x40.
    let e =
        engine(r#"rule pe { condition: uint16(0)==0x5A4D and uint32(uint32(0x3C))==0x00004550 }"#);
    let mut buf = vec![0u8; 0x44];
    buf[0] = 0x4D; // 'M'
    buf[1] = 0x5A; // 'Z'
    buf[0x3C] = 0x40; // e_lfanew = 0x40 (LE dword)
    buf[0x40..0x44].copy_from_slice(&[0x50, 0x45, 0x00, 0x00]); // "PE\0\0"
    assert_eq!(e.scan(&d(&buf)).len(), 1, "MZ + PE signature at e_lfanew");
    // Break the PE signature -> no match.
    let mut bad = buf.clone();
    bad[0x40] = 0x00;
    assert!(e.scan(&d(&bad)).is_empty());

    // A `uintN` read at a match-relative, computed offset: the 4-byte dword
    // immediately after a "SIZE" marker (at @m[1] + 4, since the marker is 4 bytes)
    // equals 16.
    let r = engine(r#"rule sz { strings: $m = "SIZE" condition: $m and uint32(@m[1] + 4) == 16 }"#);
    let mut s = b"SIZE".to_vec();
    s.extend_from_slice(&16u32.to_le_bytes()); // size dword at offset 4 == 16
    assert_eq!(r.scan(&d(&s)).len(), 1, "size dword at @m+4 == 16");
    let mut s2 = s.clone();
    s2[4] = 0x09; // change the size to 9
    assert!(r.scan(&d(&s2)).is_empty());
}

// --- anonymous `$` strings (Y2) ---

// Anonymous strings get synthetic names and participate in `any of them`.
#[test]
fn anonymous_strings_any_of_them() {
    let e = engine(
        r#"
        rule anon {
            strings:
                $ = "alpha"
                $ = "bravo"
            condition:
                any of them
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"has bravo")).len(), 1);
    assert!(e.scan(&d(b"nothing here")).is_empty());
}

// Named and anonymous strings coexist; `all of them` covers both.
#[test]
fn mixed_named_and_anonymous() {
    let e = engine(
        r#"
        rule mixed {
            strings:
                $named = "one"
                $ = "two"
            condition:
                all of them
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"one and two")).len(), 1);
    assert!(e.scan(&d(b"only one")).is_empty());
}

// The real CAPE AutoIT_Compiled rule now imports VERBATIM (anonymous strings +
// `uint16(0)==0x5A4D` gate from Y1) — no hand-port needed.
#[test]
fn real_autoit_compiled_imports_and_detects() {
    let e = engine(
        r##"
        rule AutoIT_Compiled
        {
            strings:
                $ = "#OnAutoItStartRegister" ascii wide
                $ = "#pragma compile" ascii wide
                $ = "/AutoIt3ExecuteLine" ascii wide
                $ = "/AutoIt3ExecuteScript" ascii wide
                $ = "/AutoIt3OutputDebug" ascii wide
                $ = ">>>AUTOIT NO CMDEXECUTE<<<" ascii wide
                $ = ">>>AUTOIT SCRIPT<<<" ascii wide
                $ = "This is a third-party compiled AutoIt script." ascii wide
            condition:
                uint16(0)==0x5A4D and any of them
        }
    "##,
    );
    // MZ header + an AutoIt marker -> fires.
    let mut mz = vec![0x4D, 0x5A];
    mz.extend_from_slice(b"....>>>AUTOIT SCRIPT<<<....");
    assert_eq!(e.scan(&d(&mz)).len(), 1);
    // marker but no MZ gate -> no fire.
    assert!(e.scan(&d(b"....>>>AUTOIT SCRIPT<<<....")).is_empty());
}

// --- strings-section modifier gaps after /regex/ and {hex} (Y3) ---

// `nocase` after a regex folds into a case-insensitive match (no parse desync).
#[test]
fn regex_with_trailing_nocase() {
    let e = engine(
        r#"
        rule rn {
            strings:
                $re = /malware[0-9]+/ nocase
                $b  = "tail"
            condition:
                $re and $b
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"MALWARE42 ... tail")).len(), 1);
    assert!(e.scan(&d(b"benign99 ... tail")).is_empty());
}

// A regex with `wide` matches the UTF-16LE form (the importer widens the pattern),
// NOT the ascii form — previously `wide` was silently ignored (the High finding).
#[test]
fn regex_wide_matches_utf16le_not_ascii() {
    let e = engine(
        r#"
        rule rw {
            strings:
                $re = /abc[0-9]/ wide
                $n  = "next"
            condition:
                $re and $n
        }
    "#,
    );
    // wide "abc7" = 61 00 62 00 63 00 37 00, then the ascii literal " next".
    let mut buf = vec![b'a', 0, b'b', 0, b'c', 0, b'7', 0];
    buf.extend_from_slice(b" next");
    assert_eq!(
        e.scan(&d(&buf)).len(),
        1,
        "wide regex matches the UTF-16LE form"
    );
    // The plain ASCII form must NOT satisfy a wide-only regex.
    assert!(
        e.scan(&d(b"abc7 next")).is_empty(),
        "wide-only regex must not match ascii"
    );
}

#[test]
fn regex_wide_fullword_respects_wide_stride() {
    // An imported `/MZ/ wide fullword` must NOT match inside wide "XMZ": the previous
    // wide char ('X', a word byte) is 2 bytes back. Regression — widening now flows
    // through the DSL (not baked in the importer), so the wide-stride `fullword`
    // boundary applies on the import path too.
    let e = engine(r#"rule r { strings: $s = /MZ/ wide fullword condition: $s }"#);
    let xmz = vec![b'X', 0, b'M', 0, b'Z', 0];
    assert!(
        e.scan(&d(&xmz)).is_empty(),
        "wide word neighbor must block fullword"
    );
    let mz = vec![b'M', 0, b'Z', 0];
    assert_eq!(e.scan(&d(&mz)).len(), 1, "cleanly bounded wide match");
}

// `ascii wide` on a regex matches EITHER form (YARA semantics → an alternation).
#[test]
fn regex_ascii_wide_matches_both() {
    let e = engine(
        r#"
        rule aw {
            strings:
                $re = /M[A-Z]/ ascii wide
            condition:
                $re
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"MZ")).len(), 1, "ascii form matches");
    assert_eq!(
        e.scan(&d(&[b'M', 0, b'Z', 0])).len(),
        1,
        "wide form matches"
    );
}

// `fullword` on a regex is a post-match boundary check: the match must be bounded by
// non-word bytes. `/cat/ fullword` hits "a cat." but not "category".
#[test]
fn regex_fullword_boundary() {
    let e = engine(
        r#"
        rule fw {
            strings:
                $re = /c.t/ fullword
            condition:
                $re
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"a cot.")).len(), 1, "bounded match fires");
    assert!(
        e.scan(&d(b"category")).is_empty(),
        "embedded match is rejected by fullword"
    );
}

// `private` after a hex string (and on a text string) is accepted (ignored).
#[test]
fn private_modifier_accepted() {
    let e = engine(
        r#"
        rule pv {
            strings:
                $h = { AA BB CC } private
                $t = "tok" private
            condition:
                $h and $t
        }
    "#,
    );
    let mut buf = vec![0xAA, 0xBB, 0xCC];
    buf.extend_from_slice(b" tok ");
    assert_eq!(e.scan(&d(&buf)).len(), 1);
    assert!(e.scan(&d(&[0xAA, 0xBB, 0xCC])).is_empty()); // missing $t
}

// `#a <op> N` occurrence count imports to argon-matrix's `#` count term.
#[test]
fn occurrence_count_imported() {
    let e = engine(
        r#"
        rule many_calls {
            strings:
                $a = "VirtualAlloc"
            condition:
                #a > 2
        }
    "#,
    );
    assert_eq!(
        e.scan(&d(b"VirtualAlloc VirtualAlloc VirtualAlloc")).len(),
        1,
        "3 occurrences > 2"
    );
    assert!(
        e.scan(&d(b"VirtualAlloc VirtualAlloc")).is_empty(),
        "2 is not > 2"
    );
}

// `#a` combined with a boolean and an exact count.
#[test]
fn occurrence_count_with_boolean() {
    let e = engine(
        r#"
        rule combo {
            strings:
                $a = "AAAA"
                $b = "magic"
            condition:
                $b and #a == 2
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"magic AAAA AAAA")).len(), 1);
    assert!(e.scan(&d(b"magic AAAA")).is_empty(), "count 1 != 2");
    assert!(e.scan(&d(b"AAAA AAAA")).is_empty(), "no magic anchor");
}

// `$a in (lo..hi)` imports to a argon-matrix byte-range term.
#[test]
fn in_range_imported() {
    let e = engine(
        r#"
        rule near_start {
            strings:
                $a = "MZ"
            condition:
                $a in (0..16)
        }
    "#,
    );
    assert_eq!(
        e.scan(&d(b"MZ at the front")).len(),
        1,
        "MZ at 0 within [0,16]"
    );
    assert!(
        e.scan(&d(b"................................MZ")).is_empty(),
        "MZ at 32, outside [0,16]"
    );
}

// `base64("ALPHABET")` imports with a custom alphabet (full base64 parity).
#[test]
fn base64_custom_alphabet_imported() {
    // reverse-standard alphabet; encode "SECRET" under it for the haystack.
    const CUSTOM: &[u8; 64] = b"/+9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA";
    let enc = {
        let data = b"SECRET";
        let mut out = Vec::new();
        for chunk in data.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(CUSTOM[((n >> 18) & 63) as usize]);
            out.push(CUSTOM[((n >> 12) & 63) as usize]);
            if chunk.len() > 1 {
                out.push(CUSTOM[((n >> 6) & 63) as usize]);
            }
            if chunk.len() > 2 {
                out.push(CUSTOM[(n & 63) as usize]);
            }
        }
        out
    };
    let e = engine(
        r#"rule b64 { strings: $a = "SECRET" base64("/+9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA") condition: $a }"#,
    );
    let mut hay = b"junk....".to_vec();
    hay.extend_from_slice(&enc);
    assert_eq!(e.scan(&d(&hay)).len(), 1, "custom-alphabet base64 matched");
    // standard base64 of SECRET must NOT be what this rule looks for.
    assert!(e.scan(&d(b"junk aGVsbG8 more")).is_empty());
}

#[test]
fn global_rules_are_explicitly_rejected() {
    for prefix in [
        "global",
        "global private",
        "private global",
        "private/* about */global",
    ] {
        let source = format!(
            "rule first {{ condition: filesize > 1 }} {prefix} rule scoped {{ condition: filesize > 2 }}"
        );
        let result = import_yara(&source);
        assert!(
            matches!(result, Err(ref err) if err.contains("global") && err.contains("scoped")),
            "{prefix}: {result:?}"
        );
    }
}

#[test]
fn section_headers_inside_literals_are_ignored() {
    let e = engine(
        r#"
        rule text {
            meta : description = "has condition: and strings:"
            strings : $label = "label: condition: strings: meta:"
            condition : $label
        }
        rule expression {
            strings: $label = /condition:|strings:|meta:/
            condition: $label
        }
    "#,
    );
    let hits = e.scan(&d(b"label: condition: strings: meta:"));
    assert_eq!(hits.len(), 2);
    let text = hits.iter().find(|hit| hit.rule_id == "text").unwrap();
    assert!(text.meta.iter().any(|(key, value)| {
        key == "description"
            && value == &argon_matrix::rule::MetaValue::Str("has condition: and strings:".into())
    }));
}

#[test]
fn quote_inside_regex_does_not_change_comment_handling() {
    let e = engine(
        r#"
        rule label {
            strings: $quoted = /"hello/
            /* docs start with a brace } */
            condition: $quoted
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"say \"hello")).len(), 1);
}

#[test]
fn filesize_comparisons_at_zero_include_empty_input() {
    let e = engine(
        r#"
        rule ge { condition: filesize >= 0 }
        rule lt { condition: filesize < 0 }
        rule le { condition: filesize <= 0 }
        rule gt { condition: filesize > 0 }
        rule eq { condition: filesize == 0 }
    "#,
    );
    let hits = |bytes: &[u8]| {
        let mut ids: Vec<_> = e
            .scan(&d(bytes))
            .into_iter()
            .map(|hit| hit.rule_id)
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(hits(b""), ["eq", "ge", "le"]);
    assert_eq!(hits(b"x"), ["ge", "gt"]);
}

#[test]
fn numeric_expressions_resolve_digit_leading_string_ids() {
    let e = engine(
        r#"
        rule counted {
            strings: $source = "S" $10 = "T"
            condition: #source == (#10 + @10[1] - !10[1])
        }
    "#,
    );
    assert_eq!(e.scan(&d(b"T S T")).len(), 1);
    assert!(e.scan(&d(b"S T")).is_empty());
}

#[test]
fn numeric_expression_rejects_undefined_string_id() {
    let error = import_yara(
        r#"
        rule counted {
            strings: $source = "S"
            condition: #source > (#absent + 1)
        }
    "#,
    )
    .unwrap_err();
    assert!(
        error.contains("`#absent` references an undefined string"),
        "{error}"
    );
}

#[test]
fn digit_leading_and_underscore_string_ids_resolve_independently() {
    let hits = |condition: &str, input: &[u8]| {
        let src = format!(
            r#"rule labels {{ strings: $10 = "Alpha" $_10 = "Beta" condition: {condition} }}"#
        );
        !engine(&src).scan(&d(input)).is_empty()
    };
    for (condition, hit, miss) in [
        ("$10", b"Alpha".as_slice(), b"Beta".as_slice()),
        ("$_10", b"Beta".as_slice(), b"Alpha".as_slice()),
        ("any of ($1*)", b"Alpha".as_slice(), b"Beta".as_slice()),
        ("any of ($_1*)", b"Beta".as_slice(), b"Alpha".as_slice()),
        (
            "for any of ($1*) : ($)",
            b"Alpha".as_slice(),
            b"Beta".as_slice(),
        ),
        ("#10 > #_10", b"Alpha".as_slice(), b"Beta".as_slice()),
        (
            "$10 and @10[#10] == 0",
            b"Alpha".as_slice(),
            b"Beta".as_slice(),
        ),
        ("$10 and $10 at 0", b"Alpha".as_slice(), b"Beta".as_slice()),
    ] {
        assert!(hits(condition, hit), "{condition}");
        assert!(!hits(condition, miss), "{condition}");
    }
}

#[test]
fn a_local_string_can_share_the_name_of_a_referenced_rule() {
    let e = engine(
        r#"
        private rule Helper { strings: $x = "Alpha" condition: $x }
        rule Public { strings: $Helper = "Beta" condition: Helper and $Helper }
    "#,
    );
    assert!(e.scan(&d(b"Alpha")).is_empty());
    assert!(e.scan(&d(b"Beta")).is_empty());
    assert_eq!(e.scan(&d(b"Alpha Beta")).len(), 1);
}

#[test]
fn string_ids_can_use_dsl_keywords_in_any_case() {
    for id in ["AND", "Or", "NoT", "oF", "At", "IN"] {
        let src = format!(r#"rule label {{ strings: ${id} = "Alpha" condition: ${id} }}"#);
        let e = engine(&src);
        assert_eq!(e.scan(&d(b"Alpha")).len(), 1, "{id}");
        assert!(e.scan(&d(b"Beta")).is_empty(), "{id}");
    }
}

#[test]
fn synthesized_predicate_cannot_shadow_a_private_rule() {
    let e = engine(
        r#"
        private rule __fs0 { strings: $x = "Alpha" condition: $x }
        rule Public { strings: $__fs0_ = "Beta" condition: __fs0 and filesize > 0 and $__fs0_ }
    "#,
    );
    assert!(e.scan(&d(b"Beta")).is_empty());
    assert!(e.scan(&d(b"Alpha")).is_empty());
    assert_eq!(e.scan(&d(b"Alpha Beta")).len(), 1);
}

#[test]
fn pe_gate_and_same_object_group_cannot_shadow_private_rules() {
    let e = engine(
        r#"
        private rule __pe_mz { strings: $x = "Alpha" condition: $x }
        private rule __same0 { strings: $x = "Beta" condition: $x }
        private rule __pe0 { strings: $x = "Gamma" condition: $x }
        rule Public {
            condition: pe.imports("example.dll", "Demo") and __same0 and __pe0 and __pe_mz
        }
    "#,
    );
    let hits = |bytes: &[u8]| {
        let mut doc = d(bytes);
        doc.push_json_buffer(
            "pe",
            &serde_json::json!({"imports":[{"dll":"example.dll","functions":["Demo"]}]}),
        );
        e.scan(&doc).len()
    };
    assert_eq!(hits(b"MZ Alpha Beta Gamma"), 1);
    for partial in [
        b"MZ Beta Gamma".as_slice(),
        b"MZ Alpha Gamma",
        b"MZ Alpha Beta",
    ] {
        assert_eq!(hits(partial), 0);
    }
}
